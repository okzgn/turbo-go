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

// The two processes of a Turbo started as administrator (a.turbo.main.root.go), on Windows. The administrator process
// also sets the permissions of the sites directory, and runs Certbot, which needs an administrator. The web process has
// a local account of its own, "turbo", which Turbo makes, and opens the ports itself: any account can.

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procCheckTokenMembership     = lazySystemProc("advapi32.dll", "CheckTokenMembership")
	procLookupPrivilegeValue     = lazySystemProc("advapi32.dll", "LookupPrivilegeValueW")
	procAdjustTokenPrivileges    = lazySystemProc("advapi32.dll", "AdjustTokenPrivileges")
	procConvertDescriptor        = lazySystemProc("advapi32.dll", "ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procSetDefaultDllDirectories = lazySystemProc("kernel32.dll", "SetDefaultDllDirectories")
	procResumeThread             = lazySystemProc("kernel32.dll", "ResumeThread")
	procGetDriveType             = lazySystemProc("kernel32.dll", "GetDriveTypeW")
)

// maxRootMessage bounds a message: the description of a program goes in one, as base64.
const maxRootMessage = 12 << 20

// systemRequest is what a request has only on Windows. What each Do needs:
//
//	run           Program and Files: programRequest
//	whose         From and To, the addresses of a connection: whether the user of a site opened it
//	certbot       Folder, that of its certificate, and Names, Email and Adapter, or none: rootServer.certbot
//	certbot-stop  Cancels it
type systemRequest struct {
	Program []byte   `json:"program,omitempty"`
	Files   []uint64 `json:"files,omitempty"`
	From    string   `json:"from,omitempty"`
	To      string   `json:"to,omitempty"`
	Names   []string `json:"names,omitempty"`
	Email   string   `json:"email,omitempty"`
	Adapter string   `json:"adapter,omitempty"`
}

func (request *rootRequest) validForSystem() bool {
	switch request.Do {
	case "whose":
		return request.From != "" && request.To != ""
	case "certbot":
		return request.validCertbot()
	}
	return request.Do == "certbot-stop"
}

// systemMessage is what an answer has only on Windows.
type systemMessage struct {
	Script bool `json:"script,omitempty"` // To "whose"

	// To "certbot"
	Chain []byte `json:"chain,omitempty"`
	Key   []byte `json:"key,omitempty"`
}

func (server *rootServer) doForSystem(request rootRequest) (answer rootMessage, err error) {
	switch request.Do {
	case "whose":
		answer.Script, err = server.openedByAccount(request.From, request.To)
	case "certbot":
		return server.certbot(request)
	case "certbot-stop":
		server.stopCertbotRun()
	}
	return answer, err
}

// pipeChannel is a rootChannel: two pipes. Each message goes after its length.
type pipeChannel struct {
	from    *os.File
	reader  *bufio.Reader
	message []byte // What receive reads into

	turn sync.Mutex // Held to write a message
	to   *os.File
}

func newPipeChannel(from *os.File, to *os.File) *pipeChannel {
	return &pipeChannel{from: from, reader: bufio.NewReaderSize(from, 1<<16), to: to}
}

func (channel *pipeChannel) send(message []byte, _ []*os.File) error {
	if len(message) > maxRootMessage {
		return errors.New("a request too long for the administrator process")
	}
	whole := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+len(message)), uint32(len(message))) // #nosec G115 -- checked above
	channel.turn.Lock()
	defer channel.turn.Unlock()
	_, err := channel.to.Write(append(whole, message...))
	if errors.Is(err, syscall.ERROR_BROKEN_PIPE) || errors.Is(err, errorNoData) {
		return syscall.EPIPE
	}
	return err
}

const errorNoData = syscall.Errno(232) // ERROR_NO_DATA: the other end is closing

func (channel *pipeChannel) receive() (message []byte, files []*os.File, err error) {
	var length [4]byte
	if _, err := io.ReadFull(channel.reader, length[:]); err != nil {
		return nil, nil, err
	}
	size := int(binary.LittleEndian.Uint32(length[:]))
	if size > maxRootMessage {
		return nil, nil, errors.New("a message too long")
	}
	if size > cap(channel.message) || cap(channel.message) > 1<<20 && size < 1<<16 { // A long one isn't kept for ever
		channel.message = make([]byte, max(size, 1<<12))
	}
	message = channel.message[:size]
	_, err = io.ReadFull(channel.reader, message)
	return message, nil, err
}

func (channel *pipeChannel) Close() error {
	return errors.Join(channel.to.Close(), channel.from.Close())
}

// webHello is the first message to the web process, which comes through its standard input.
type webHello struct {
	Answers      uint64 `json:"answers"`      // The number, in that process, of the pipe to write to
	Certificates string `json:"certificates"` // The folder of what Certbot issues, which it can only read
}

// cantSplit is why a Turbo started as administrator is a single process, or "".
var cantSplit string

// splitProcesses makes Turbo two processes if it was started as administrator: it returns only in the web process.
// Otherwise, or where Turbo can't have accounts, it does nothing, and Turbo is a single process.
func splitProcesses() {
	const system32 = 0x800 // LOAD_LIBRARY_SEARCH_SYSTEM32: a library next to this program is never loaded in its place
	if procSetDefaultDllDirectories.Find() == nil {
		_, _, _ = procSetDefaultDllDirectories.Call(system32)
	}
	if len(os.Args) == 2 && os.Args[1] == webProcessArgument {
		connection, err := connectToRootProcess()
		if err != nil {
			slog.Error("The argument "+webProcessArgument+" is only for Turbo itself: Turbo does not start", "error", err)
			os.Exit(1)
		}
		rootProcess = connection
		return
	}
	if len(os.Args) == 2 && os.Args[1] == siteAccountArgument {
		os.Exit(siteAccountTask())
	}
	if !isAdministrator() {
		return
	}
	if cantSplit = splitProblem(); cantSplit != "" {
		return // isolationProblem says it
	}
	os.Exit(asServiceOrNot(runRootProcess))
}

// isAdministrator says whether this process is of an administrator with all their rights: started with "Run as
// administrator", or as SYSTEM.
var isAdministrator = sync.OnceValue(func() bool {
	group := []byte(administratorsID)
	var member uint32
	// #nosec G103 -- CheckTokenMembership takes its arguments by address
	ok, _, _ := procCheckTokenMembership.Call(0, uintptr(unsafe.Pointer(&group[0])), uintptr(unsafe.Pointer(&member)))
	return ok != 0 && member != 0
})

// splitProblem is why this process, of an administrator, can't start others with accounts of Turbo's, or "".
func splitProblem() string {
	if onDomainController() {
		return "this machine is a domain controller, which has no accounts of its own"
	}
	if secondaryLogonDisabled() {
		return "the service Secondary Logon (seclogon) is disabled, and without it an administrator can't start programs with other accounts"
	}
	if _, dir := startSitesDir(); onNetwork(dir) {
		return sitesOnNetwork
	}
	return ""
}

const sitesOnNetwork = "the sites directory is on the network, where the accounts of this machine have no access"

func secondaryLogonDisabled() bool {
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, utf16Text(`SYSTEM\CurrentControlSet\Services\seclogon`), 0, syscall.KEY_READ, &key); err != nil {
		return false // The first program will say it
	}
	defer syscall.RegCloseKey(key)
	const disabled = 4
	var start, size uint32 = 0, 4
	// #nosec G103 -- a number of the registry, by address
	err := syscall.RegQueryValueEx(key, utf16Text("Start"), nil, nil, (*byte)(unsafe.Pointer(&start)), &size)
	return err == nil && start == disabled
}

// onNetwork says whether a whole path is, or may be, in a disk of the network: one without the letter of a disk is taken
// for one ("\\server\share", also as "\\?\UNC\server\share").
func onNetwork(path string) bool {
	disk := filepath.VolumeName(strings.TrimPrefix(filepath.FromSlash(path), `\\?\`))
	if len(disk) != 2 {
		return true
	}
	const remote = 4
	kind, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(utf16Text(disk + `\`)))) // #nosec G103 -- the name goes by address
	return kind == remote
}

// isolationProblem is why the sites can't have users of their own, and which user would run their scripts ("", none).
func isolationProblem() (reason string, account string) {
	switch {
	case rootProcess != nil:
		return rootProcess.useDir(sitesDir.Get()), "the user " + ownName()
	case isAdministrator():
		return "Turbo runs as administrator, but " + cantSplit, ""
	default:
		return "Turbo isn't running as administrator", "the user that started Turbo"
	}
}

// openPort opens a port, "http" or "https", at its address.
func openPort(_ string, address string) (net.Listener, error) { return net.Listen("tcp", address) } // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR narrow it

// ---------------------------------------------------------------- The administrator process

// runRootProcess starts the web process, calls started, and does what the web process asks for until it ends, which is
// also what it is told when something arrives in stop. It returns the exit code of Turbo.
func runRootProcess(stop chan os.Signal, started func()) int {
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM) // Before there is a web process that it would leave behind
	doesntStart := func(why string, attributes ...any) int {
		slog.Error(why+": Turbo does not start", attributes...)
		return 1
	}
	enablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege")
	if ownID() == systemID {
		enablePrivileges("SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege") // createAsUser
	}
	readListenAddresses()
	data, err := dataFolder()
	if err == nil {
		err = readyDataFolder(data)
	}
	if err != nil {
		return doesntStart("The data folder can't be used", "folder", filepath.FromSlash(data), "error", err)
	}
	session, err := webSession(data)
	if err != nil {
		return doesntStart("There is no account for the web process", "error", err)
	}
	server := &rootServer{web: session.user, runs: map[uint64]*rootRun{}}
	server.data = data
	home, certificates := data+"/"+webHomeName, data+"/"+issuedName
	if err := errors.Join(readyHome(home, session.user.id), readyFolder(certificates, allow(session.user.id, accessRead, allBelow))); err != nil {
		return doesntStart("The folders of the web process can't be made in the data folder", "folder", filepath.FromSlash(data), "error", err)
	}
	certificatesOfRoot = certificates
	var usersErr error
	if server.users, usersErr = openSiteUsers(data, session.user); usersErr != nil {
		server.withoutUsers = usersErr.Error()
	}

	dir, named, err := startDirOfRoot(data, session.user)
	if err != nil {
		return doesntStart("There is no sites directory", "error", err)
	}
	server.startDir = dir
	if err := server.takeDir(dir); errors.Is(err, errWithoutLists) {
		slog.Debug("The sites directory has no permissions to set", "reason", err) // The web process says it
	} else if err != nil {
		return doesntStart(err.Error())
	}
	if changed := server.programOfOthers(); changed != "" {
		slog.Warn("Users that aren't administrators can put another program in the place of this one, which runs as administrator: it has to be in a folder that only administrators can change", "what they can change", changed, "a folder", filepath.FromSlash(putSlash(os.Getenv("ProgramFiles"))+"Turbo"))
	}
	variables := webVariables(session.user.name, home)
	if named {
		variables = append(variables, "TURBO_DIR="+dir)
	}
	web, err := server.startWebProcess(session, dir, variables, certificates)
	if err != nil {
		return doesntStart("Can't start the web process", "user", session.user.name, "error", err)
	}
	slog.Info("Running as administrator: this process only runs the scripts of each site with its user, sets their permissions, and runs Certbot. The web process has an account of its own", "user", session.user.name, "web process", web.number)
	started()
	go server.serve()
	go server.cleanTemporaries()
	go server.reviewFolders()
	for {
		select {
		case received := <-stop:
			number, _ := received.(syscall.Signal)
			server.send(rootMessage{Stop: int(number)})
		case <-web.ended:
			server.endRuns()
			web.waitOutput()
			if web.code != 0 {
				slog.Error("The web process has ended: Turbo exits", "code", web.code)
			}
			return int(web.code)
		}
	}
}

// enablePrivileges enables rights that an administrator has but has to ask for. Without them, what they are for says it.
func enablePrivileges(names ...string) {
	self, _ := syscall.GetCurrentProcess()
	var token syscall.Token
	const adjust = 0x20 // TOKEN_ADJUST_PRIVILEGES
	if err := syscall.OpenProcessToken(self, adjust|syscall.TOKEN_QUERY, &token); err != nil {
		slog.Warn("This process can't have all the rights of an administrator", "error", err)
		return
	}
	defer token.Close()
	for _, name := range names {
		privileges := struct { // TOKEN_PRIVILEGES, of one
			count      uint32
			id         [2]uint32
			attributes uint32
		}{count: 1, attributes: 2 /* SE_PRIVILEGE_ENABLED */}
		// #nosec G103 -- the functions of the system take their arguments by address
		ok, _, err := procLookupPrivilegeValue.Call(0, uintptr(unsafe.Pointer(utf16Text(name))), uintptr(unsafe.Pointer(&privileges.id)))
		if ok != 0 {
			// #nosec G103 -- as above
			ok, _, err = procAdjustTokenPrivileges.Call(uintptr(token), 0, uintptr(unsafe.Pointer(&privileges)), 0, 0, 0)
		}
		const notAllAssigned = syscall.Errno(1300)
		if ok == 0 || errors.Is(err, notAllAssigned) {
			slog.Warn("This process can't have a right of the administrators", "right", name, "error", err)
		}
	}
}

// startDirOfRoot is the sites directory that this process starts with, and whether the web process has to be told
// (named). Windows starts what is opened as administrator, and the services, in a folder of its own, which is never the
// sites directory: then it is the folder of this program, if it has a turbo.config, or one of the data folder.
func startDirOfRoot(data string, web systemUser) (dir string, named bool, err error) {
	if _, dir = startSitesDir(); neverSites(dir, "") == "a folder of Windows" {
		if value, given := os.LookupEnv("TURBO_DIR"); given {
			return "", false, errors.New("TURBO_DIR names " + value + ", a folder of Windows")
		}
		dir, named = data+"/"+dataSitesName+"/", true
		if program, err := os.Executable(); err == nil && pathExists(filepath.Dir(program)+"/"+configFileName) {
			dir = putSlash(filepath.ToSlash(filepath.Dir(program)))
		} else if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", false, err
		}
		slog.Info("Turbo was started in a folder of Windows, which can't be the sites directory: another one is used. TURBO_DIR names one", "directory", dir)
	}
	last := sitesDirOfRoot(dir, func(dir string) bool {
		list, err := fileAccess(filepath.FromSlash(dir))
		return err == nil && !list.givenTo(web.id) // Once it is, the web process follows its turbo.config
	})
	if last != dir {
		slog.Info("The turbo.config of the start directory leads to another sites directory", "directory", last)
	}
	working, err := resolveSitesDir("{" + currentDirPlaceholder + "}")
	return last, named || last != dir || err != nil || !sameDir(working, last), nil
}

// webVariables is the environment of the web process: that of this one, but for what is of the user that started it.
func webVariables(name string, home string) []string {
	home = filepath.FromSlash(home)
	own := []string{"USERNAME=" + name, "USERPROFILE=" + home, "HOMEDRIVE=" + filepath.VolumeName(home), "HOMEPATH=" + strings.TrimPrefix(home, filepath.VolumeName(home)),
		"APPDATA=" + home, "LOCALAPPDATA=" + home, "TEMP=" + home, "TMP=" + home}
	variables := slices.DeleteFunc(os.Environ(), func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		return slices.ContainsFunc(own, func(variable string) bool {
			other, _, _ := strings.Cut(variable, "=")
			return sameVariable(name, other)
		})
	})
	return append(variables, own...)
}

// webProcess is the web process as the administrator process has it.
type webProcess struct {
	number  uint32
	ended   chan struct{}
	code    uint32 // Once it has ended
	copying sync.WaitGroup
}

// startWebProcess starts this program again with the account of the web process, in the sites directory. If that account
// can't run the file of this one, as in the folders of a user, it starts a copy.
func (server *rootServer) startWebProcess(session *accountSession, dir string, variables []string, certificates string) (*webProcess, error) {
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	variables = lastOfEach(variables)
	var ours, theirs [4]*os.File // Its input, its output, its standard error, and what it says to this process
	defer func() { closeAll(theirs[:]...) }()
	for i := range ours {
		read, write, err := os.Pipe()
		if err != nil {
			closeAll(ours[:]...)
			return nil, err
		}
		if ours[i], theirs[i] = read, write; i == 0 {
			ours[i], theirs[i] = write, read
		}
	}
	launch := launch{path: program, folder: dir, variables: variables, files: [3]*os.File{theirs[0], theirs[1], theirs[2]}}
	start := func() (syscall.ProcessInformation, error) {
		launch.order = syscall.EscapeArg(launch.path) + " " + webProcessArgument
		return session.start(launch)
	}
	process, err := start()
	if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		if launch.path, err = server.copyOfProgram(); err == nil {
			process, err = start()
		}
		if err == nil {
			slog.Info("The account of the web process can't run the file of this program: it runs a copy, for which the firewall needs a rule of its own", "program", launch.path, "to let it, instead", readOrder(filepath.Dir(program)))
		}
	}
	if err != nil {
		closeAll(ours[:]...)
		return nil, err
	}
	defer syscall.CloseHandle(process.Thread)
	self, _ := syscall.GetCurrentProcess()
	var answers syscall.Handle
	channel := newPipeChannel(ours[3], ours[0])
	if err = syscall.DuplicateHandle(self, syscall.Handle(theirs[3].Fd()), process.Process, &answers, 0, false, syscall.DUPLICATE_SAME_ACCESS); err == nil {
		var hello []byte
		if hello, err = json.Marshal(webHello{Answers: uint64(answers), Certificates: certificates}); err == nil {
			err = channel.send(hello, nil)
		}
	}
	if err == nil {
		if result, _, callErr := procResumeThread.Call(uintptr(process.Thread)); uint32(result) == 0xffffffff { // #nosec G115 -- a DWORD
			err = callErr
		}
	}
	if err != nil {
		_ = syscall.TerminateProcess(process.Process, 1)
		_ = syscall.CloseHandle(process.Process)
		closeAll(ours[:]...)
		return nil, err
	}
	server.channel, server.webProcess = channel, process.Process
	web := &webProcess{number: process.ProcessId, ended: make(chan struct{})}
	for i, to := range rootOutputs { // Not theirs: a console isn't of another account
		web.copying.Go(func() {
			_, _ = io.Copy(to, ours[1+i])
			_, _ = io.Copy(io.Discard, ours[1+i]) // If it can't be written, the web process goes on
		})
	}
	go func() {
		_, _ = syscall.WaitForSingleObject(process.Process, syscall.INFINITE)
		_ = syscall.GetExitCodeProcess(process.Process, &web.code)
		close(web.ended)
	}()
	return web, nil
}

// waitOutput waits for the last things that the web process wrote.
func (web *webProcess) waitOutput() {
	copied := make(chan struct{})
	go func() {
		web.copying.Wait()
		close(copied)
	}()
	select {
	case <-copied:
	case <-time.After(time.Second): // Something that it started may keep it open
	}
}

// lastOfEach leaves the last value of each variable.
func lastOfEach(variables []string) (kept []string) {
	at := map[string]int{}
	for _, variable := range variables {
		name, _, _ := strings.Cut(variable, "=")
		if i, seen := at[strings.ToLower(name)]; seen && name != "" {
			kept[i] = variable
			continue
		}
		at[strings.ToLower(name)] = len(kept)
		kept = append(kept, variable)
	}
	return kept
}

// copyOfProgram is a copy of this program in the data folder, which every account can run. Its name has its hash: that
// of another version, which may be running, isn't touched, and is deleted by a later start.
func (server *rootServer) copyOfProgram() (string, error) {
	program, err := os.Executable()
	if err != nil {
		return "", err
	}
	content, err := os.ReadFile(program) // #nosec G304 -- this same program
	if err != nil {
		return "", err
	}
	folder := server.data + "/" + programCopyName
	if err := readyFolder(folder, allow(usersID, accessRead, allBelow)); err != nil {
		return "", err
	}
	sum := sha256.Sum256(content)
	name := "turbo-" + hex.EncodeToString(sum[:8]) + ".exe"
	path := folder + "/" + name
	if there, err := os.ReadFile(path); err != nil || sha256.Sum256(there) != sum { // #nosec G304 G703 -- in the data folder, which only administrators can change
		if err := os.WriteFile(path+".new", content, 0o600); err != nil { // #nosec G703 -- as above
			return "", err
		}
		if err := os.Rename(path+".new", path); err != nil { // #nosec G703 -- as above
			return "", err
		}
	}
	others, _ := os.ReadDir(folder)
	for _, other := range others {
		if other.Name() != name {
			_ = os.Remove(folder + "/" + other.Name())
		}
	}
	return filepath.FromSlash(path), nil
}

// programForAll is a file of this program that the users of the sites can run.
func (server *rootServer) programForAll() (string, error) {
	server.programMutex.Lock()
	defer server.programMutex.Unlock()
	if server.program != "" {
		return server.program, nil
	}
	program, err := os.Executable()
	if err != nil {
		return "", err
	}
	list, err := fileAccess(program)
	if err != nil || !list.readByAll() {
		if program, err = server.copyOfProgram(); err != nil {
			return "", err
		}
	}
	server.program = program
	return program, nil
}

// readByAll says whether every user can read and run a file.
func (list accessList) readByAll() bool {
	return list.open || slices.ContainsFunc(list.entries, func(entry accessEntry) bool {
		return entry.kind == entryAllow && entry.flags&onlyBelow == 0 && (entry.who == usersID || entry.who == everyoneID || entry.who == authenticatedID) && specificAccess(entry.mask)&accessRead == accessRead
	})
}

// ---------------------------------------------------------------- The web process

// connectToRootProcess takes the pipes that the administrator process gave this one.
func connectToRootProcess() (*rootConnection, error) {
	notStarted := errors.New("it wasn't started by a Turbo that runs as administrator")
	if kind, err := syscall.GetFileType(syscall.Handle(os.Stdin.Fd())); err != nil || kind != syscall.FILE_TYPE_PIPE {
		return nil, notStarted
	}
	channel := newPipeChannel(os.Stdin, nil)
	message, _, err := channel.receive()
	var hello webHello
	if err != nil || json.Unmarshal(message, &hello) != nil || hello.Answers == 0 || hello.Answers > 1<<31 {
		return nil, notStarted
	}
	channel.to = os.NewFile(uintptr(hello.Answers), "administrator process")
	certificatesOfRoot, certbotOfRoot = hello.Certificates, askForCertbot
	if os.Stdin, err = os.Open(os.DevNull); err != nil { // Nothing else reads what the administrator process says
		return nil, err
	}
	root := newRootConnection(channel)
	go root.read()
	return root, nil
}

// descriptorOf is a security descriptor from its text (SDDL).
func descriptorOf(text string) ([]byte, error) {
	var descriptor *byte
	var size uint32
	const revision = 1
	// #nosec G103 -- ConvertStringSecurityDescriptorToSecurityDescriptor takes its arguments by address
	if ok, _, err := procConvertDescriptor.Call(uintptr(unsafe.Pointer(utf16Text(text))), revision, uintptr(unsafe.Pointer(&descriptor)), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(descriptor))) // #nosec G103 G104 -- what the function gave
	return slices.Clone(unsafe.Slice(descriptor, size)), nil            // #nosec G103 -- as many as it says
}
