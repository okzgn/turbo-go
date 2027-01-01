//go:build windows

/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package server

// The accounts of the users of the sites (a.turbo.main.root.users.go), and that of the web process, on Windows: local
// accounts, that Turbo makes. Each one gets another password at each start, a random one that Turbo keeps nowhere: with
// it, it starts a session of the account, whose token starts its programs until Turbo ends. The one that the panel gives
// to an account is kept instead, encrypted, in the list of users.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procNetUserAdd           = lazySystemProc("netapi32.dll", "NetUserAdd")
	procNetUserSetInfo       = lazySystemProc("netapi32.dll", "NetUserSetInfo")
	procNetUserEnum          = lazySystemProc("netapi32.dll", "NetUserEnum")
	procNetLocalGroupGetInfo = lazySystemProc("netapi32.dll", "NetLocalGroupGetInfo")
	procNetServerGetInfo     = lazySystemProc("netapi32.dll", "NetServerGetInfo")

	procLogonUser             = lazySystemProc("advapi32.dll", "LogonUserW")
	procDuplicateTokenEx      = lazySystemProc("advapi32.dll", "DuplicateTokenEx")
	procCreateRestrictedToken = lazySystemProc("advapi32.dll", "CreateRestrictedToken")

	procLsaOpenPolicy          = lazySystemProc("advapi32.dll", "LsaOpenPolicy")
	procLsaAddAccountRights    = lazySystemProc("advapi32.dll", "LsaAddAccountRights")
	procLsaRemoveAccountRights = lazySystemProc("advapi32.dll", "LsaRemoveAccountRights")
	procLsaClose               = lazySystemProc("advapi32.dll", "LsaClose")
	procLsaNtStatusToWinError  = lazySystemProc("advapi32.dll", "LsaNtStatusToWinError")

	procRegCreateKeyEx = lazySystemProc("advapi32.dll", "RegCreateKeyExW")
	procRegSetValueEx  = lazySystemProc("advapi32.dll", "RegSetValueExW")
	procRegDeleteValue = lazySystemProc("advapi32.dll", "RegDeleteValueW")

	procCryptProtectData   = lazySystemProc("crypt32.dll", "CryptProtectData")
	procCryptUnprotectData = lazySystemProc("crypt32.dll", "CryptUnprotectData")

	procCreateWindowStation     = lazySystemProc("user32.dll", "CreateWindowStationW")
	procGetProcessWindowStation = lazySystemProc("user32.dll", "GetProcessWindowStation")
	procSetProcessWindowStation = lazySystemProc("user32.dll", "SetProcessWindowStation")
	procCreateDesktop           = lazySystemProc("user32.dll", "CreateDesktopW")
	procCloseWindowStation      = lazySystemProc("user32.dll", "CloseWindowStation")
)

var desktopTurn sync.Mutex // Held by ownDesktop

// systemUser is an account of the system.
type systemUser struct {
	name string
	id   securityID
}

// siteUsersSystem is what siteUsers needs only on Windows.
type siteUsersSystem struct {
	sessions map[string]*accountSession // Of the accounts looked at since the start, by site. Guarded by mutex
}

// accountSession is what starts programs with an account.
type accountSession struct {
	user    systemUser
	token   syscall.Handle
	desktop string // Its own, invisible: "window station\desktop"
	asUser  bool   // This process is the system: createAsUser
}

// ---------------------------------------------------------------- Accounts

const (
	errorNameTaken      = 2224 // NERR_UserExists
	errorGroupExists    = 2223 // NERR_GroupExists
	errorNoSuchUser     = 2221 // NERR_UserNotFound
	errorNotOfNobody    = 1332 // ERROR_NONE_MAPPED
	errorLogonFailure   = 1326
	errorLockedOut      = 1909 // ERROR_ACCOUNT_LOCKED_OUT
	webAccountComment   = "Turbo web process"
	accountFlags        = 0x1 | 0x40 | 0x10000 // UF_SCRIPT, which has to be, UF_PASSWD_CANT_CHANGE and UF_DONT_EXPIRE_PASSWD
	lowestAccountNumber = 1000                 // Below, those that Windows makes
)

// userInfo3 is USER_INFO_3.
type userInfo3 struct {
	name, password                              *uint16
	passwordAge, privilege                      uint32
	home, comment                               *uint16
	flags                                       uint32
	script                                      *uint16
	authFlags                                   uint32
	fullName, userComment, parameters, stations *uint16
	lastLogon, lastLogoff, expires, storage     uint32
	unitsPerWeek                                uint32
	logonHours                                  *byte
	badPasswords, logons                        uint32
	logonServer                                 *uint16
	country, codePage, number, group            uint32
	profile, homeDrive                          *uint16
	passwordExpired                             uint32
}

// localAccount is an account of this machine.
type localAccount struct {
	name, comment, home string
	number              uint32
}

func readLocalAccount(info *userInfo3) localAccount {
	return localAccount{name: textAt(info.name), comment: textAt(info.comment), home: textAt(info.home), number: info.number}
}

// textAt copies a text of the system.
func textAt(text *uint16) string {
	if text == nil {
		return ""
	}
	size := 0
	for at := unsafe.Pointer(text); *(*uint16)(at) != 0; at = unsafe.Add(at, 2) { // #nosec G103 -- a text that ends in a 0
		size++
	}
	return syscall.UTF16ToString(unsafe.Slice(text, size)) // #nosec G103 -- as above
}

func utf16Text(text string) *uint16 {
	pointer, err := syscall.UTF16PtrFromString(text)
	if err != nil { // It has a zero: Turbo's own texts, and those that it checks, don't
		return new(uint16)
	}
	return pointer
}

// findAccount finds an account of this machine by its name.
func findAccount(name string) (account localAccount, found bool, err error) {
	var buffer *byte
	switch err := syscall.NetUserGetInfo(nil, utf16Text(name), 3, &buffer); err {
	case nil:
	case syscall.Errno(errorNoSuchUser):
		return account, false, nil
	default:
		return account, false, err
	}
	defer syscall.NetApiBufferFree(buffer)                                   // #nosec G104 -- what NetUserGetInfo gave
	return readLocalAccount((*userInfo3)(unsafe.Pointer(buffer))), true, nil // #nosec G103 -- the structure of level 3
}

// makeLocalAccount makes an account that no one can use until it is given a password.
func makeLocalAccount(name string, comment string, home string) error {
	info := struct { // USER_INFO_1
		name, password         *uint16
		passwordAge, privilege uint32
		home, comment          *uint16
		flags                  uint32
		script                 *uint16
	}{name: utf16Text(name), password: utf16Text(randomPassword()), privilege: 1, home: utf16Text(filepath.FromSlash(home)), comment: utf16Text(comment), flags: accountFlags}
	// #nosec G103 -- NetUserAdd takes the structure by address
	if code, _, _ := procNetUserAdd.Call(0, 1, uintptr(unsafe.Pointer(&info)), 0); code != 0 {
		return accountError(code)
	}
	return nil
}

// accountError is the error of a function of NetUser, some of which the system has no text for.
func accountError(code uintptr) error {
	switch code {
	case errorNameTaken, errorGroupExists:
		return errUserNameTaken
	case 2245:
		return errors.New("the password policy of the system refuses it (error 2245)")
	}
	return syscall.Errno(code)
}

// randomPassword is one that nobody knows, with the kinds of characters that the system may ask for.
func randomPassword() string {
	random := make([]byte, 24)
	_, _ = rand.Read(random) // Never fails
	return "aA1!" + base64.StdEncoding.EncodeToString(random)
}

func setAccountPassword(name string, password string) error {
	info := struct{ password *uint16 }{utf16Text(password)} // USER_INFO_1003
	// #nosec G103 -- NetUserSetInfo takes the structure by address
	if code, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(utf16Text(name))), 1003, uintptr(unsafe.Pointer(&info)), 0); code != 0 {
		return accountError(code)
	}
	return nil
}

// unlockAccount lets an account start sessions again. Windows locks one for some minutes after ten wrong passwords,
// which anyone can try from the network.
func unlockAccount(name string) error {
	info := struct{ flags uint32 }{accountFlags} // USER_INFO_1008, without UF_LOCKOUT
	// #nosec G103 -- NetUserSetInfo takes the structure by address
	if code, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(utf16Text(name))), 1008, uintptr(unsafe.Pointer(&info)), 0); code != 0 {
		return accountError(code)
	}
	return nil
}

// startSession starts a session of an account, as one from the network: it is the only kind that these accounts can have.
func startSession(name string, password string) (syscall.Handle, error) {
	var session, primary syscall.Handle
	// #nosec G103 -- the functions of the system take their arguments by address
	if ok, _, err := procLogonUser.Call(uintptr(unsafe.Pointer(utf16Text(name))), uintptr(unsafe.Pointer(utf16Text("."))), uintptr(unsafe.Pointer(utf16Text(password))),
		3 /* LOGON32_LOGON_NETWORK */, 0, uintptr(unsafe.Pointer(&session))); ok == 0 {
		return 0, err
	}
	defer syscall.CloseHandle(session)
	// Without its rights, but for that of going through a folder: those of every user let it turn the machine off
	const noRights, maximumAllowed, impersonation, primaryToken = 0x1, 0x02000000, 2, 1
	var without syscall.Handle
	// #nosec G103 -- as above
	if ok, _, err := procCreateRestrictedToken.Call(uintptr(session), noRights, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&without))); ok == 0 {
		return 0, err
	}
	defer syscall.CloseHandle(without)
	// #nosec G103 -- as above
	if ok, _, err := procDuplicateTokenEx.Call(uintptr(without), maximumAllowed, 0, impersonation, primaryToken, uintptr(unsafe.Pointer(&primary))); ok == 0 {
		return 0, err
	}
	return primary, nil
}

// accountID is the SID of an account of this machine.
func accountID(name string) (securityID, error) {
	machine, err := os.Hostname()
	if err != nil {
		return "", err
	}
	short := make([]uint16, syscall.MAX_COMPUTERNAME_LENGTH+1)
	if size := uint32(len(short)); syscall.GetComputerName(&short[0], &size) == nil { // #nosec G115 -- 16. The one that accounts go by, of 15 characters at most
		machine = syscall.UTF16ToString(short[:size])
	}
	sid, _, _, err := syscall.LookupSID("", machine+`\`+name)
	if err != nil {
		return "", err
	}
	return copySecurityID(sid), nil
}

// accountName is the name of the account that has a SID.
func accountName(id securityID) (name string, found bool, err error) {
	if !id.valid() {
		return "", false, errAccessList
	}
	bytes := []byte(id)
	name, _, _, err = (*syscall.SID)(unsafe.Pointer(&bytes[0])).LookupAccount("") // #nosec G103 -- a whole SID, checked above
	if errors.Is(err, syscall.Errno(errorNotOfNobody)) {
		return "", false, nil
	}
	return name, err == nil, err
}

// The rights to start a session that these accounts don't have. A session from the network needs none.
const (
	denyLocalLogon  = "SeDenyInteractiveLogonRight"
	denyRemoteLogon = "SeDenyRemoteInteractiveLogonRight"
)

type lsaText struct {
	length, maximum uint16
	text            *uint16
}

// setAccountRights gives an account some of the rights above and takes away the others.
func setAccountRights(id securityID, give []string, take []string) error {
	status := func(result uintptr) error {
		if int32(result) >= 0 { // #nosec G115 -- the sign of an NTSTATUS says that it is an error
			return nil
		}
		code, _, _ := procLsaNtStatusToWinError.Call(result)
		return syscall.Errno(code)
	}
	attributes := make([]uintptr, 6) // LSA_OBJECT_ATTRIBUTES, all zeros
	var policy uintptr
	const createAccount, lookupNames = 0x10, 0x800
	// #nosec G103 -- the functions of the system take their arguments by address
	if result, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attributes[0])), createAccount|lookupNames, uintptr(unsafe.Pointer(&policy))); status(result) != nil {
		return status(result)
	}
	defer procLsaClose.Call(policy) // #nosec G104 -- just opened
	sid := []byte(id)
	texts := func(rights []string) (list []lsaText) {
		for _, right := range rights {
			size := uint16(2 * len(right)) // #nosec G115 -- one of the two above
			list = append(list, lsaText{length: size, maximum: size + 2, text: utf16Text(right)})
		}
		return list
	}
	if given := texts(give); len(given) > 0 {
		// #nosec G103 -- as above
		if result, _, _ := procLsaAddAccountRights.Call(policy, uintptr(unsafe.Pointer(&sid[0])), uintptr(unsafe.Pointer(&given[0])), uintptr(len(given))); status(result) != nil {
			return status(result)
		}
	}
	if taken := texts(take); len(taken) > 0 {
		// #nosec G103 -- as above
		result, _, _ := procLsaRemoveAccountRights.Call(policy, uintptr(unsafe.Pointer(&sid[0])), 0, uintptr(unsafe.Pointer(&taken[0])), uintptr(len(taken)))
		if err := status(result); err != nil && !errors.Is(err, fs.ErrNotExist) { // It had none
			return err
		}
	}
	return nil
}

const hiddenAccountsKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`

// hideAccount leaves an account out of the screen to sign in, or not any more.
func hideAccount(name string, hidden bool) error {
	return setMachineValue(hiddenAccountsKey, name, 0, !hidden)
}

// setMachineValue sets a number in the registry of the machine, or deletes it.
func setMachineValue(path string, name string, value uint32, remove bool) error {
	return changeMachineValue(path, name, syscall.REG_DWORD, binary.LittleEndian.AppendUint32(nil, value), remove)
}

// setMachineText sets a text, which may have variables between "%".
func setMachineText(path string, name string, value string) error {
	var content []byte
	characters, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	for _, character := range characters {
		content = binary.LittleEndian.AppendUint16(content, character)
	}
	return changeMachineValue(path, name, syscall.REG_EXPAND_SZ, content, false)
}

func changeMachineValue(path string, name string, kind uintptr, value []byte, remove bool) error {
	key, err := openMachineKey(path)
	if err != nil {
		return err
	}
	defer syscall.RegCloseKey(key)
	if remove {
		code, _, _ := procRegDeleteValue.Call(uintptr(key), uintptr(unsafe.Pointer(utf16Text(name)))) // #nosec G103 -- the name goes by address
		if code != 0 && syscall.Errno(code) != syscall.ERROR_FILE_NOT_FOUND {
			return syscall.Errno(code)
		}
		return nil
	}
	// #nosec G103 -- RegSetValueEx takes its arguments by address
	if code, _, _ := procRegSetValueEx.Call(uintptr(key), uintptr(unsafe.Pointer(utf16Text(name))), 0, kind, uintptr(unsafe.Pointer(&value[0])), uintptr(len(value))); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}

// openMachineKey opens a key of the registry of the machine to change it, made if it isn't there.
func openMachineKey(path string) (key syscall.Handle, err error) {
	const setValue, all64 = 0x2, 0x100
	// #nosec G103 -- RegCreateKeyEx takes its arguments by address
	if code, _, _ := procRegCreateKeyEx.Call(syscall.HKEY_LOCAL_MACHINE, uintptr(unsafe.Pointer(utf16Text(path))), 0, 0, 0, setValue|all64, 0, uintptr(unsafe.Pointer(&key)), 0); code != 0 {
		return 0, syscall.Errno(code)
	}
	return key, nil
}

// ---------------------------------------------------------------- What is kept encrypted

type dataBlob struct {
	size uint32
	data *byte
}

// encryptForMachine encrypts a password so that only this machine can read it (DPAPI): the file where it is kept can
// only be read by administrators, and a copy of it elsewhere is of no use.
func encryptForMachine(text string) (string, error) {
	const machine, silent = 0x4, 0x1
	encrypted, err := throughDPAPI(procCryptProtectData, []byte(text), machine|silent)
	return base64.StdEncoding.EncodeToString(encrypted), err
}

func decryptForMachine(text string) (string, error) {
	encrypted, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(encrypted) == 0 {
		return "", errors.New("it isn't a password that Turbo kept")
	}
	const silent = 0x1
	plain, err := throughDPAPI(procCryptUnprotectData, encrypted, silent)
	return string(plain), err
}

func throughDPAPI(function *syscall.LazyProc, data []byte, flags uintptr) ([]byte, error) {
	if len(data) == 0 {
		return nil, syscall.EINVAL
	}
	in, out := dataBlob{size: uint32(len(data)), data: &data[0]}, dataBlob{} // #nosec G115 -- a password
	// #nosec G103 -- the functions of DPAPI take their arguments by address
	if ok, _, err := function.Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, flags, uintptr(unsafe.Pointer(&out))); ok == 0 {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(out.data)))    // #nosec G103 G104 -- what the function gave
	return append([]byte(nil), unsafe.Slice(out.data, out.size)...), nil // #nosec G103 -- as above, copied
}

// ---------------------------------------------------------------- Sessions

// ownDesktop makes a window station with a desktop, both invisible, in which only an account, the administrators and the
// system enter: a program can't start without one, and in that of whoever started Turbo it could see its windows. They
// last as long as this process.
func ownDesktop(id securityID) (string, error) {
	// In the order that the system wants: a label lets in who has less integrity than an administrator
	descriptor, err := descriptorOf("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + id.String() + ")S:(ML;;NW;;;ME)")
	if err != nil {
		return "", err
	}
	attributes := &syscall.SecurityAttributes{SecurityDescriptor: uintptr(unsafe.Pointer(&descriptor[0]))} // #nosec G103 -- kept until the end of the function
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	defer runtime.KeepAlive(descriptor)
	random := make([]byte, 6)
	_, _ = rand.Read(random) // Never fails
	name := "turbo-" + hex.EncodeToString(random)
	const all, allOfDesktop = 0x37f, 0x1ff

	desktopTurn.Lock() // The window station of this process changes for a moment
	defer desktopTurn.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// #nosec G103 -- the functions of the system take their arguments by address
	station, _, err := procCreateWindowStation.Call(uintptr(unsafe.Pointer(utf16Text(name))), 0, all, uintptr(unsafe.Pointer(attributes)))
	if station == 0 {
		return "", errors.New("CreateWindowStation: " + err.Error())
	}
	previous, _, _ := procGetProcessWindowStation.Call()
	if ok, _, err := procSetProcessWindowStation.Call(station); ok == 0 {
		_, _, _ = procCloseWindowStation.Call(station)
		return "", errors.New("SetProcessWindowStation: " + err.Error())
	}
	// #nosec G103 -- as above
	desktop, _, err := procCreateDesktop.Call(uintptr(unsafe.Pointer(utf16Text("site"))), 0, 0, 0, allOfDesktop, uintptr(unsafe.Pointer(attributes)))
	_, _, _ = procSetProcessWindowStation.Call(previous)
	if desktop == 0 {
		_, _, _ = procCloseWindowStation.Call(station)
		return "", errors.New("CreateDesktop: " + err.Error())
	}
	return name + `\site`, nil
}

// newAccountSession gives an account a password, "" for a random one, and starts its session.
func newAccountSession(user systemUser, password string) (*accountSession, error) {
	given := password != ""
	if !given {
		password = randomPassword()
		if err := setAccountPassword(user.name, password); err != nil {
			return nil, errors.New("the password of the account " + user.name + " can't be changed: " + err.Error())
		}
	}
	token, err := startSession(user.name, password)
	if errors.Is(err, syscall.Errno(errorLockedOut)) && !given { // Nobody guesses a random one: the lock protects nothing
		if err = unlockAccount(user.name); err == nil {
			token, err = startSession(user.name, password)
		}
	}
	if errors.Is(err, syscall.Errno(errorLogonFailure)) && given {
		return nil, errOtherPassword
	}
	if err != nil {
		return nil, errors.New("the account " + user.name + " can't start a session: " + err.Error())
	}
	desktop, err := ownDesktop(user.id)
	if err != nil {
		_ = syscall.CloseHandle(token)
		return nil, errors.New("there can't be a desktop for the account " + user.name + ": " + err.Error())
	}
	return &accountSession{user: user, token: token, desktop: desktop, asUser: ownID() == systemID}, nil
}

// closeToOthers takes from an account the sessions that it has no use for. What fails is only said.
func closeToOthers(user systemUser, localLogon bool) {
	give, take := []string{denyRemoteLogon, denyLocalLogon}, []string(nil)
	if localLogon {
		give, take = give[:1], give[1:]
	}
	if err := setAccountRights(user.id, give, take); err != nil {
		slog.Warn("The rights of an account of Turbo's can't be set: with its password, it could start a session in this machine", "user", user.name, "error", err)
	}
	if err := hideAccount(user.name, true); err != nil {
		slog.Warn("An account of Turbo's can't be taken out of the screen to sign in", "user", user.name, "error", err)
	}
}

// webSession is that of the account of the web process, made if it isn't there: "turbo" or, if that is someone else's or
// another Turbo's, one that also has a hash of the data folder.
func webSession(data string) (*accountSession, error) {
	home := data + "/" + webHomeName
	sum := sha256.Sum256([]byte(folderKey(data)))
	for _, name := range []string{webAccountName, webAccountName + "-" + hex.EncodeToString(sum[:6])} {
		existing, found, err := findAccount(name)
		if err != nil {
			return nil, errors.New("the accounts of this machine can't be read: " + err.Error())
		}
		if found && (existing.comment != webAccountComment || !sameName(filepath.ToSlash(existing.home), home)) {
			continue
		}
		if !found {
			if err := makeLocalAccount(name, webAccountComment, home); err != nil {
				return nil, errors.New("the account " + name + " can't be made: " + err.Error())
			}
			slog.Info("Account made for the web process", "user", name)
		}
		id, err := accountID(name)
		if err != nil {
			return nil, errors.New("the account " + name + " can't be found: " + err.Error())
		}
		user := systemUser{name: name, id: id}
		closeToOthers(user, false)
		return newAccountSession(user, "")
	}
	return nil, errors.New("the account " + webAccountName + " isn't Turbo's")
}

// onDomainController says whether this machine keeps the accounts of a domain: it has none of its own.
func onDomainController() bool {
	var info *struct { // SERVER_INFO_101
		platform     uint32
		name         *uint16
		major, minor uint32
		kind         uint32
		comment      *uint16
	}
	// #nosec G103 -- NetServerGetInfo gives the structure by address
	if code, _, _ := procNetServerGetInfo.Call(0, 101, uintptr(unsafe.Pointer(&info))); code != 0 || info == nil {
		return false // Without the service that answers, a domain controller doesn't work
	}
	defer syscall.NetApiBufferFree((*byte)(unsafe.Pointer(info))) // #nosec G103 G104 -- what the function gave
	const domainController, backupController = 0x8, 0x10
	return info.kind&(domainController|backupController) != 0
}

// ---------------------------------------------------------------- The list

// openSiteUsers opens the data folder, which has to be ready (readyDataFolder), and reads the list. Its error is why the
// sites can't have users.
func openSiteUsers(data string, web systemUser) (*siteUsers, error) {
	unusable := func(err error) error {
		return errors.New("the data folder " + filepath.FromSlash(data) + " can't be used (" + withoutPath(err).Error() + ")")
	}
	inside, err := os.OpenRoot(data)
	if err != nil {
		return nil, unusable(err)
	}
	// No one else can open it meanwhile
	lock, err := syscall.CreateFile(utf16Text(data+"/"+lockFileName), syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, errorSharingViolation) {
		err = errors.New("another Turbo is using it, and each one needs its own: STATE_DIRECTORY names it")
	}
	if err != nil {
		_ = inside.Close()
		return nil, unusable(err)
	}
	users := &siteUsers{data: data, inside: inside, lock: os.NewFile(uintptr(lock), lockFileName), web: web, made: map[string]bool{}}
	users.sessions = map[string]*accountSession{}
	if err := users.read(); err != nil {
		_, _ = inside.Close(), users.lock.Close()
		return nil, unusable(err)
	}
	return users, nil
}

const errorSharingViolation = syscall.Errno(32)

// folderKey is a folder as the names of the users take it: the same one, however its name is written.
func folderKey(folder string) string { return strings.ToLower(filepath.ToSlash(folder)) }

// validNumber says whether an account of the list can have a number.
func (users *siteUsers) validNumber(number uint32) bool {
	return number >= lowestAccountNumber && number != users.web.id.number()
}

// idOf is the SID of an account of the list.
func (users *siteUsers) idOf(account siteUser) securityID { return users.web.id.withNumber(account.ID) }

// madeFor says whether Turbo made an account for a site.
func (users *siteUsers) madeFor(account localAccount, site string) bool {
	return account.comment == siteUserComment+site && sameName(filepath.ToSlash(account.home), users.home(site))
}

// systemAccounts are the accounts of the system that say that they are of a site of this Turbo.
func (users *siteUsers) systemAccounts() (found []listedAccount) {
	const normal, whole = 0x2, 0xffffffff
	var resume uintptr
	for {
		var buffer *byte
		var read, total uint32
		// #nosec G103 -- NetUserEnum takes its arguments by address
		code, _, _ := procNetUserEnum.Call(0, 3, normal, uintptr(unsafe.Pointer(&buffer)), whole, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if buffer != nil {
			for _, info := range unsafe.Slice((*userInfo3)(unsafe.Pointer(buffer)), read) { // #nosec G103 -- as many as it says
				account := readLocalAccount(&info)
				if site, isSite := strings.CutPrefix(account.comment, siteUserComment); isSite && users.madeFor(account, site) {
					found = append(found, listedAccount{site: site, account: siteUser{Name: account.name, ID: account.number}})
				}
			}
			_ = syscall.NetApiBufferFree(buffer)
		}
		if syscall.Errno(code) != syscall.ERROR_MORE_DATA {
			return found
		}
	}
}

// newAccount makes the account of a site that has none in the list: the system gives it its number. One that a list that
// was lost had is taken.
func (users *siteUsers) newAccount(site string, name string) (siteUser, error) {
	existing, found, err := findAccount(name)
	if err != nil {
		return siteUser{}, err
	}
	if !found {
		if err := makeLocalAccount(name, siteUserComment+site, users.home(site)); err != nil {
			return siteUser{}, errors.New("the account " + name + " can't be made: " + err.Error())
		}
		if existing, found, err = findAccount(name); err != nil || !found {
			return siteUser{}, errors.Join(errors.New("the account "+name+", just made, can't be found"), err)
		}
	}
	if !users.madeFor(existing, site) {
		return siteUser{}, errors.New("there is an account " + name + " that Turbo didn't make for the site")
	}
	return siteUser{Name: name, ID: existing.number}, nil
}

var errOtherPassword = errors.New("its password was changed out of Turbo: write it in the panel too, or leave it empty there for a random one")

// makeAccount has the account and the home folder of a user of the list as they should be, and its session. Callers hold
// accounts.
func (users *siteUsers) makeAccount(site string, entry *siteUser) error {
	name, found, err := accountName(users.idOf(*entry))
	if err != nil {
		return errors.New("the accounts of this machine can't be read: " + err.Error())
	}
	before := *entry
	if found {
		existing, _, err := findAccount(name)
		if err != nil {
			return err
		}
		if !users.madeFor(existing, site) {
			return errors.New("the account of the site in the list is " + name + ", which Turbo didn't make for it")
		}
		entry.Name = name // It may have been renamed out of Turbo
	} else { // Deleted: another one takes its place
		if *entry, err = users.newAccount(site, entry.Name); err != nil {
			return err
		}
	}
	if *entry != before {
		if err := users.set(site, *entry); err != nil {
			return err
		}
	}
	session, err := users.startOf(*entry)
	if err != nil {
		return err
	}
	closeToOthers(session.user, entry.Password != "")
	if err := readyHome(users.data+"/"+users.defaultName(site), session.user.id); err != nil {
		return errors.New("its home folder can't be made: " + err.Error())
	}
	users.keepSession(site, session)
	return nil
}

// startOf starts the session of an account of the list, with the password that the panel gave it or a new random one.
func (users *siteUsers) startOf(account siteUser) (*accountSession, error) {
	password := ""
	if account.Password != "" {
		var err error
		if password, err = decryptForMachine(account.Password); err != nil {
			return nil, errors.New("the password of its account can't be read, and has to be written in the panel again: " + err.Error())
		}
	}
	return newAccountSession(systemUser{name: account.Name, id: users.idOf(account)}, password)
}

// renamed gives the user of a site a new session: in the one that it had, the system goes on saying the previous name.
func (users *siteUsers) renamed(site string, account siteUser) {
	session, err := users.startOf(account)
	if err != nil {
		slog.Warn("The user of a site has another name, but its scripts see the previous one until Turbo starts again", "site", siteOfFolder(site), "user", account.Name, "error", err)
		return
	}
	users.keepSession(site, session)
}

func (users *siteUsers) keepSession(site string, session *accountSession) {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	users.sessions[site] = session // The one before may be starting a program: its token isn't closed
}

// sessionOf is that of the user of a site.
func (users *siteUsers) sessionOf(site string) (*accountSession, error) {
	users.mutex.Lock()
	defer users.mutex.Unlock()
	if session := users.sessions[site]; session != nil {
		return session, nil
	}
	return nil, errors.New("the account of the site has no session")
}

// ofSites says whether a SID is that of an account that Turbo made for a site, of this Turbo or another one.
func (users *siteUsers) ofSites(id securityID) bool {
	if !id.valid() || len(id) != len(users.web.id) || id[:len(id)-4] != users.web.id[:len(id)-4] || id == users.web.id || id.number() < lowestAccountNumber {
		return false
	}
	users.mutex.Lock()
	for _, account := range users.list.Users {
		if account.ID == id.number() {
			users.mutex.Unlock()
			return true
		}
	}
	users.mutex.Unlock()
	name, found, err := accountName(id)
	return err == nil && found && strings.HasPrefix(name, siteUserPrefix)
}

// nameInSystem says whether an account or a group of the system has a name.
func nameInSystem(name string) bool {
	if _, found, err := findAccount(name); err != nil || found {
		return true
	}
	var buffer *byte
	// #nosec G103 -- NetLocalGroupGetInfo takes its arguments by address
	code, _, _ := procNetLocalGroupGetInfo.Call(0, uintptr(unsafe.Pointer(utf16Text(name))), 1, uintptr(unsafe.Pointer(&buffer)))
	if buffer != nil {
		_ = syscall.NetApiBufferFree(buffer)
	}
	return code == 0
}

// renameAccount gives another name to an account.
func renameAccount(from string, to string) error {
	info := struct{ name *uint16 }{utf16Text(to)} // USER_INFO_0
	// #nosec G103 -- NetUserSetInfo takes the structure by address
	if code, _, _ := procNetUserSetInfo.Call(0, uintptr(unsafe.Pointer(utf16Text(from))), 0, uintptr(unsafe.Pointer(&info)), 0); code != 0 {
		return accountError(code)
	}
	if err := errors.Join(hideAccount(to, true), hideAccount(from, false)); err != nil {
		slog.Warn("An account of Turbo's can't be taken out of the screen to sign in", "user", to, "error", err)
	}
	return nil
}

// hasPassword says whether an account has the password that the panel gave it, and not a random one.
func hasPassword(account siteUser) bool { return account.Password != "" }

// changePassword gives an account a password with which it can start a local session, as runas does; "" makes it a random
// one again, and takes that away.
func (users *siteUsers) changePassword(site string, account siteUser, password string) error {
	kept := ""
	if password != "" {
		var err error
		if kept, err = encryptForMachine(password); err != nil {
			return errors.New("the password can't be kept: " + err.Error())
		}
		if err := setAccountPassword(account.Name, password); err != nil {
			return refusedPassword(account, err)
		}
	}
	user := systemUser{name: account.Name, id: users.idOf(account)}
	session, err := newAccountSession(user, password)
	if err != nil {
		return err
	}
	account.Password = kept
	if err := users.set(site, account); err != nil {
		return err
	}
	closeToOthers(user, password != "")
	users.keepSession(site, session)
	return nil
}

// ---------------------------------------------------------------- What an account has running

// accountTask does something that only concerns the user of a site: "end" ends all that it runs, also what left its
// group; "clean" deletes the old temporaries of its home folder, and "empty" all of it. No link leads it out of there.
func (server *rootServer) accountTask(account siteUser, site string, task string) error {
	switch task {
	case "end":
		return endProcessesOf(server.users.idOf(account))
	case "clean", "empty":
		limit := time.Now().Add(-temporariesAge)
		if task == "empty" {
			limit = time.Now().Add(time.Hour)
		}
		home, err := server.users.openHome(site)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer home.Close()
		return unlessHeldUp(heldUpLimit, func() error {
			cleanHome(home, limit)
			return nil
		})
	}
	return nil
}

// openHome opens the home folder of the user of a site through the data folder. Its account can make it, once empty, a
// junction to another folder, whose content this process would delete: a link isn't followed.
func (users *siteUsers) openHome(site string) (*os.Root, error) {
	name := users.defaultName(site)
	info, err := users.inside.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("its home folder is a link, or not a folder: delete it, and Turbo makes it again")
	}
	home, err := users.inside.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if opened, err := home.Stat("."); err != nil || !os.SameFile(info, opened) {
		_ = home.Close()
		return nil, errors.New("its home folder changed while it was opened")
	}
	return home, nil
}
