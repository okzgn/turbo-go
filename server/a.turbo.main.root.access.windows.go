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

// The permissions of files on Windows: reading and changing their access lists, and giving everything in a folder what
// it inherits from it.
//
// Windows works out what a file inherits only when it is made: one moved from another folder of the same disk keeps the
// list that it had. The functions of the system that give it again go by the paths, where who has a folder inside could
// put a link meanwhile. accessWalk does it by handles, each opened from the one of its folder, and follows no links.

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// lazySystemProc is a function of a library of Windows, which is only looked for in the folder of the system
// (splitProcesses).
func lazySystemProc(library string, name string) *syscall.LazyProc {
	return syscall.NewLazyDLL(library).NewProc(name)
}

var (
	procGetFileSecurity            = lazySystemProc("advapi32.dll", "GetFileSecurityW")
	procGetKernelObjectSecurity    = lazySystemProc("advapi32.dll", "GetKernelObjectSecurity")
	procSetKernelObjectSecurity    = lazySystemProc("advapi32.dll", "SetKernelObjectSecurity")
	procNtCreateFile               = lazySystemProc("ntdll.dll", "NtCreateFile")
	procRtlNtStatusToDosError      = lazySystemProc("ntdll.dll", "RtlNtStatusToDosError")
	procGetFinalPathNameByHandle   = lazySystemProc("kernel32.dll", "GetFinalPathNameByHandleW")
	procGetFileInformationByHandle = lazySystemProc("kernel32.dll", "GetFileInformationByHandleEx")
	procSetFileInformationByHandle = lazySystemProc("kernel32.dll", "SetFileInformationByHandle")
)

// Access rights (winnt.h)
const (
	accessDelete      = 0x00010000
	accessReadControl = 0x00020000
	accessWriteList   = 0x00040000 // WRITE_DAC
	accessWriteOwner  = 0x00080000
	accessDeleteBelow = 0x00000040 // FILE_DELETE_CHILD

	accessAll     = 0x001f01ff
	accessModify  = 0x001301bf // To read, write, run and delete it, but not its permissions
	accessRead    = 0x001200a9 // To read and run it
	accessThrough = 0x001200a0 // To go through a folder and see what it is, but not to list it

	accessGenericAll     = 0x10000000
	accessGenericExecute = 0x20000000
	accessGenericWrite   = 0x40000000
	accessGenericRead    = 0x80000000
)

// Of an entry of an access list, and of the list
const (
	entryAllow   = 0
	entryDeny    = 1
	filesBelow   = 0x01 // OBJECT_INHERIT_ACE
	foldersBelow = 0x02 // CONTAINER_INHERIT_ACE
	onlyNext     = 0x04 // NO_PROPAGATE_INHERIT_ACE
	onlyBelow    = 0x08 // INHERIT_ONLY_ACE
	inherited    = 0x10 // INHERITED_ACE
	allBelow     = filesBelow | foldersBelow

	ownerSecurity = 0x1 // OWNER_SECURITY_INFORMATION
	listSecurity  = 0x4 // DACL_SECURITY_INFORMATION

	controlListPresent = 0x0004 // SE_DACL_PRESENT
	controlInheritAsk  = 0x0100 // SE_DACL_AUTO_INHERIT_REQ: without it, the next one isn't kept
	controlInherited   = 0x0400 // SE_DACL_AUTO_INHERITED: the list says which of its entries are inherited
	controlProtected   = 0x1000 // SE_DACL_PROTECTED: it inherits none
	controlSelf        = 0x8000 // SE_SELF_RELATIVE
)

// securityID is a SID as Windows keeps it, or "".
type securityID string

// securityIDOf makes one: authority 5, NT, and its numbers, or another authority.
func securityIDOf(authority byte, numbers ...uint32) securityID {
	sid := []byte{1, byte(len(numbers)), 0, 0, 0, 0, 0, authority} // #nosec G115 -- a few
	for _, number := range numbers {
		sid = binary.LittleEndian.AppendUint32(sid, number)
	}
	return securityID(sid)
}

var (
	everyoneID       = securityIDOf(1, 0)
	authenticatedID  = securityIDOf(5, 11)
	ownerRightsID    = securityIDOf(3, 4) // Who owns a file, in its list: it replaces what an owner can always do
	systemID         = securityIDOf(5, 18)
	administratorsID = securityIDOf(5, 32, 544)
	usersID          = securityIDOf(5, 32, 545) // With whoever has started a session
	creatorOwnerID   = securityIDOf(3, 0)       // Who makes each thing, in the list of its folder
	creatorGroupID   = securityIDOf(3, 1)
)

// valid says whether it has the bytes that it says.
func (sid securityID) valid() bool { return len(sid) >= 8 && len(sid) == 8+4*int(sid[1]) }

// authority and numbers are its parts.
func (sid securityID) authority() byte { return sid[7] }

func (sid securityID) numbers() (numbers []uint32) {
	for i := 8; i+4 <= len(sid); i += 4 {
		numbers = append(numbers, binary.LittleEndian.Uint32([]byte(sid[i:i+4])))
	}
	return numbers
}

func (sid securityID) String() string {
	if !sid.valid() {
		return ""
	}
	text := "S-1-" + strconv.Itoa(int(sid.authority()))
	for _, number := range sid.numbers() {
		text += "-" + strconv.FormatUint(uint64(number), 10)
	}
	return text
}

// ofAccount says whether it is that of an account or a group of this machine, of a domain or of Microsoft's, but not of
// one that everyone is in: "None" and "Domain Users", with the number 513.
func (sid securityID) ofAccount() bool {
	if !sid.valid() {
		return false
	}
	numbers := sid.numbers()
	switch {
	case sid.authority() == 5 && len(numbers) == 5 && numbers[0] == 21:
		return numbers[4] != 513
	case sid.authority() == 12:
		return true
	case sid.authority() == 5 && len(numbers) > 1 && (numbers[0] == 80 || numbers[0] == 82): // Of a service, as TrustedInstaller, or a pool of IIS
		return true
	}
	return false
}

// ofApp says whether it is that of an app of the store, or of something that apps can do: they also need their user to
// have the right.
func (sid securityID) ofApp() bool { return sid.valid() && sid.authority() == 15 }

// withNumber is the account of the same machine that has another number.
func (sid securityID) withNumber(number uint32) securityID {
	if len(sid) < 12 {
		return ""
	}
	return securityID(binary.LittleEndian.AppendUint32([]byte(sid[:len(sid)-4]), number))
}

func (sid securityID) number() uint32 {
	if len(sid) < 12 {
		return 0
	}
	return binary.LittleEndian.Uint32([]byte(sid[len(sid)-4:]))
}

func copySecurityID(sid *syscall.SID) securityID {
	if sid == nil {
		return ""
	}
	return securityID(unsafe.Slice((*byte)(unsafe.Pointer(sid)), sid.Len())) // #nosec G103 -- the bytes of a SID of the system, copied
}

// ---------------------------------------------------------------- Access lists

// accessEntry is an entry of an access list.
type accessEntry struct {
	kind  byte
	flags byte
	mask  uint32
	who   securityID
	rest  string // Of the kinds that Turbo doesn't use: all that follows the header
}

// accessList is the list of a file, with its owner.
type accessList struct {
	owner     securityID
	protected bool
	entries   []accessEntry
	open      bool // It has no list: anyone can do anything
}

func allow(who securityID, mask uint32, flags byte) accessEntry {
	return accessEntry{kind: entryAllow, flags: flags, mask: mask, who: who}
}

var errAccessList = errors.New("its permissions can't be understood")

// parseSecurity reads a security descriptor in a single piece (winnt.h, SECURITY_DESCRIPTOR_RELATIVE).
func parseSecurity(descriptor []byte) (list accessList, err error) {
	if len(descriptor) < 20 || descriptor[0] != 1 {
		return list, errAccessList
	}
	control := binary.LittleEndian.Uint16(descriptor[2:])
	owner, acl := binary.LittleEndian.Uint32(descriptor[4:]), binary.LittleEndian.Uint32(descriptor[16:])
	if owner != 0 {
		if list.owner, err = parseSecurityID(descriptor, int64(owner)); err != nil {
			return list, err
		}
	}
	list.protected = control&controlProtected != 0
	if control&controlListPresent == 0 || acl == 0 {
		list.open = true
		return list, nil
	}
	if int64(acl)+8 > int64(len(descriptor)) {
		return list, errAccessList
	}
	rest := descriptor[acl:]
	size, count := int(binary.LittleEndian.Uint16(rest[2:])), int(binary.LittleEndian.Uint16(rest[4:]))
	if size < 8 || size > len(rest) {
		return list, errAccessList
	}
	rest = rest[8:size]
	for range count {
		if len(rest) < 4 {
			return list, errAccessList
		}
		size := int(binary.LittleEndian.Uint16(rest[2:]))
		if size < 4 || size > len(rest) {
			return list, errAccessList
		}
		entry := accessEntry{kind: rest[0], flags: rest[1]}
		if entry.kind == entryAllow || entry.kind == entryDeny {
			if size < 16 {
				return list, errAccessList
			}
			entry.mask = binary.LittleEndian.Uint32(rest[4:])
			if entry.who, err = parseSecurityID(rest[:size], 8); err != nil {
				return list, err
			}
		} else {
			entry.rest = string(rest[4:size])
		}
		list.entries = append(list.entries, entry)
		rest = rest[size:]
	}
	return list, nil
}

func parseSecurityID(from []byte, at int64) (securityID, error) {
	if at < 0 || at+8 > int64(len(from)) {
		return "", errAccessList
	}
	size := 8 + 4*int64(from[at+1])
	if from[at+1] > 15 || at+size > int64(len(from)) {
		return "", errAccessList
	}
	return securityID(from[at : at+size]), nil
}

// security writes a list as a security descriptor, with its owner if it has one.
func (list accessList) security() []byte {
	control := uint16(controlSelf | controlListPresent | controlInheritAsk | controlInherited)
	if list.protected {
		control |= controlProtected
	}
	descriptor := make([]byte, 20)
	descriptor[0] = 1
	binary.LittleEndian.PutUint16(descriptor[2:], control)
	if list.owner != "" {
		binary.LittleEndian.PutUint32(descriptor[4:], 20)
		descriptor = append(descriptor, list.owner...)
	}
	start := len(descriptor)
	binary.LittleEndian.PutUint32(descriptor[16:], uint32(start)) // #nosec G115 -- after a SID at most
	descriptor = append(descriptor, 2, 0, 0, 0, 0, 0, 0, 0)       // ACL_REVISION
	for _, entry := range list.entries {
		body := entry.rest
		if entry.kind == entryAllow || entry.kind == entryDeny {
			body = string(binary.LittleEndian.AppendUint32(nil, entry.mask)) + string(entry.who)
		} else {
			descriptor[start] = 4 // ACL_REVISION_DS: with entries of other kinds
		}
		descriptor = append(descriptor, entry.kind, entry.flags)
		descriptor = binary.LittleEndian.AppendUint16(descriptor, uint16(4+len(body))) // #nosec G115 -- the size of an entry that was read, or of a SID
		descriptor = append(descriptor, body...)
	}
	binary.LittleEndian.PutUint16(descriptor[start+2:], uint16(len(descriptor)-start)) // #nosec G115 -- checked by fits
	binary.LittleEndian.PutUint16(descriptor[start+4:], uint16(len(list.entries)))     // #nosec G115 -- as above
	return descriptor
}

// fits says whether Windows can keep the list: at most 64 KiB.
func (list accessList) fits() bool {
	size := 8
	for _, entry := range list.entries {
		size += 8 + len(entry.who) + len(entry.rest)
	}
	return size < 1<<16
}

// below is what a file, or a folder, inherits from the list of the folder that it is in.
func (list accessList) below(folder bool) (entries []accessEntry) {
	for _, entry := range list.entries {
		flags := byte(0)
		switch {
		case !folder:
			if entry.flags&filesBelow == 0 {
				continue
			}
		case entry.flags&foldersBelow != 0:
			if entry.flags&onlyNext == 0 {
				flags = entry.flags & allBelow
			}
		case entry.flags&filesBelow != 0 && entry.flags&onlyNext == 0:
			flags = filesBelow | onlyBelow
		default:
			continue
		}
		if entry.who == creatorOwnerID || entry.who == creatorGroupID { // Windows adds another one for who it is. Turbo doesn't: it changes who owns things
			if flags == 0 {
				continue
			}
			flags |= onlyBelow
		}
		entry.flags = flags | inherited
		entry.mask = specificAccess(entry.mask)
		if !slices.ContainsFunc(entries, func(before accessEntry) bool { // As Windows does
			return before.kind == entry.kind && before.who == entry.who && before.flags == entry.flags && before.rest == entry.rest && before.mask|entry.mask == before.mask
		}) {
			entries = append(entries, entry)
		}
	}
	return entries
}

// specificAccess is an access without generic rights, which only an entry for what is below may have.
func specificAccess(mask uint32) uint32 {
	for _, generic := range []struct{ generic, specific uint32 }{{accessGenericAll, accessAll}, {accessGenericRead, 0x00120089}, {accessGenericWrite, 0x00120116}, {accessGenericExecute, 0x001200a0}} {
		if mask&generic.generic != 0 {
			mask = mask&^generic.generic | generic.specific
		}
	}
	return mask
}

// ofItsOwn are the entries that aren't inherited.
func (list accessList) ofItsOwn() []accessEntry {
	return slices.DeleteFunc(slices.Clone(list.entries), func(entry accessEntry) bool { return entry.flags&inherited != 0 })
}

// inOrder puts the entries as Windows expects them: those of its own first and, of each, those that deny.
func inOrder(entries []accessEntry) []accessEntry {
	place := func(entry accessEntry) int {
		order := 0
		if entry.flags&inherited != 0 {
			order = 2
		}
		if entry.kind != entryDeny {
			order++
		}
		return order
	}
	slices.SortStableFunc(entries, func(a accessEntry, b accessEntry) int { return place(a) - place(b) })
	return entries
}

// has says whether the list has all of some entries, inherited or not.
func (list accessList) has(wanted ...accessEntry) bool {
	return !list.open && !slices.ContainsFunc(wanted, func(entry accessEntry) bool { return !slices.Contains(list.entries, entry) })
}

// forMany says whether an entry lets in a group that isn't Turbo's to let in: one of everyone, or of all the users. The
// one that only lets them go through a folder is Turbo's own.
func (entry accessEntry) forMany() bool {
	if entry.kind != entryAllow {
		return entry.kind != entryDeny
	}
	switch entry.who {
	case systemID, administratorsID, ownerRightsID:
		return false
	}
	return !entry.who.ofAccount() && entry != throughForAll
}

// throughForAll lets every user go through a folder, and nothing else.
var throughForAll = allow(usersID, accessThrough, 0)

// fileAccess is the list of a file, by its path.
func fileAccess(path string) (accessList, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return accessList{}, err
	}
	return readSecurity(func(buffer []byte, needed *uint32) (bool, error) {
		// #nosec G103 -- GetFileSecurity takes its arguments by address
		ok, _, err := procGetFileSecurity.Call(uintptr(unsafe.Pointer(name)), ownerSecurity|listSecurity, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(needed)))
		return ok != 0, err
	})
}

func handleAccess(handle syscall.Handle) (accessList, error) {
	return readSecurity(func(buffer []byte, needed *uint32) (bool, error) {
		// #nosec G103 -- GetKernelObjectSecurity takes its arguments by address
		ok, _, err := procGetKernelObjectSecurity.Call(uintptr(handle), ownerSecurity|listSecurity, uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), uintptr(unsafe.Pointer(needed)))
		return ok != 0, err
	})
}

func readSecurity(read func(buffer []byte, needed *uint32) (bool, error)) (accessList, error) {
	buffer, needed := make([]byte, 1024), uint32(0)
	for range 3 {
		ok, err := read(buffer, &needed)
		if ok {
			return parseSecurity(buffer)
		}
		if !errors.Is(err, syscall.ERROR_INSUFFICIENT_BUFFER) || needed > 1<<20 {
			return accessList{}, err
		}
		buffer = make([]byte, needed)
	}
	return accessList{}, errAccessList
}

// setHandleAccess gives a file a list and, if the list has one, an owner.
func setHandleAccess(handle syscall.Handle, list accessList) error {
	if !list.fits() {
		return errors.New("its permissions are too long")
	}
	what := uintptr(listSecurity)
	if list.owner != "" {
		what |= ownerSecurity
	}
	descriptor := list.security()
	// #nosec G103 -- SetKernelObjectSecurity takes the descriptor by address
	if ok, _, err := procSetKernelObjectSecurity.Call(uintptr(handle), what, uintptr(unsafe.Pointer(&descriptor[0]))); ok == 0 {
		if errors.Is(err, syscall.ERROR_OPERATION_ABORTED) { // unlessHeldUp
			return errors.New("a program has it open and doesn't let go of it")
		}
		return err
	}
	return nil
}

// ---------------------------------------------------------------- Files by their handles

const (
	fileOpenReparsePoint  = 0x00200000 // FILE_OPEN_REPARSE_POINT: a link itself, and not what it leads to
	fileOpenForBackup     = 0x00004000 // FILE_OPEN_FOR_BACKUP_INTENT: with the privileges of an administrator, whatever its permissions are
	fileWithoutWaiting    = 0x00000100 // FILE_COMPLETE_IF_OPLOCKED: who has it open may ask to be waited for, and never end
	fileSynchronous       = 0x00000020 // FILE_SYNCHRONOUS_IO_NONALERT
	objectIgnoreCase      = 0x40       // OBJ_CASE_INSENSITIVE
	objectWithoutLinks    = 0x1000     // OBJ_DONT_REPARSE: a link on the way is an error
	fileReadAttributes    = 0x80
	fileListFolder        = 0x1
	fileAttributeTagInfo  = 9          // FileAttributeTagInfo
	linkTag               = 0x20000000 // Of the tags of reparse points, those that lead elsewhere
	accessSynchronize     = 0x00100000
	statusInvalidArgument = 0xC000000D // STATUS_INVALID_PARAMETER: what a Windows that doesn't know OBJ_DONT_REPARSE answers
)

type ntString struct {
	length, maximum uint16
	buffer          *uint16
}

type ntObject struct {
	length     uint32
	root       syscall.Handle
	name       *ntString
	attributes uint32
	security   uintptr
	quality    uintptr
}

type ntStatus struct {
	status      uintptr
	information uintptr
}

// openInside opens something by its path from an open folder, with "/" or "\". A link anywhere in the path is an error,
// but at its end, where it is the link that is opened.
func openInside(folder syscall.Handle, path string, access uint32) (syscall.Handle, error) {
	return ntOpenInside(folder, path, access, 1 /* FILE_OPEN */)
}

// makeInside is openInside that makes a file if there is nothing there.
func makeInside(folder syscall.Handle, name string, access uint32) (syscall.Handle, error) {
	return ntOpenInside(folder, name, access, 3 /* FILE_OPEN_IF */)
}

func ntOpenInside(folder syscall.Handle, path string, access uint32, disposition uintptr) (syscall.Handle, error) {
	fail := func(err error) (syscall.Handle, error) {
		return syscall.InvalidHandle, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	name, err := syscall.UTF16FromString(strings.ReplaceAll(path, "/", `\`))
	if err != nil || len(name) > 1<<15 {
		return fail(syscall.EINVAL)
	}
	size := uint16(2 * (len(name) - 1)) // #nosec G115 -- checked above
	text := ntString{length: size, maximum: size, buffer: &name[0]}
	object := ntObject{root: folder, name: &text, attributes: objectIgnoreCase | objectWithoutLinks}
	object.length = uint32(unsafe.Sizeof(object))
	var handle syscall.Handle
	var status ntStatus
	open := func() uint32 {
		// #nosec G103 -- NtCreateFile takes its arguments by address
		result, _, _ := procNtCreateFile.Call(uintptr(unsafe.Pointer(&handle)), uintptr(access|accessSynchronize|fileReadAttributes), uintptr(unsafe.Pointer(&object)), uintptr(unsafe.Pointer(&status)),
			0, 0, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|4 /* FILE_SHARE_DELETE */, disposition, fileOpenReparsePoint|fileOpenForBackup|fileWithoutWaiting|fileSynchronous, 0, 0)
		return uint32(result) // #nosec G115 -- an NTSTATUS, of 32 bits
	}
	result := open()
	if result == statusInvalidArgument && !strings.ContainsAny(path, `/\`) { // An old Windows. With one name, there is nothing on the way
		object.attributes = objectIgnoreCase
		result = open()
	}
	if int32(result) < 0 { // #nosec G115 -- the sign of an NTSTATUS says that it is an error
		code, _, _ := procRtlNtStatusToDosError.Call(uintptr(result))
		return fail(syscall.Errno(code))
	}
	return handle, nil
}

// deleteOpened deletes what was opened with accessDelete, once its handle is closed.
func deleteOpened(handle syscall.Handle) error {
	const dispositionInfo = 4 // FileDispositionInfo
	remove := byte(1)
	// #nosec G103 -- SetFileInformationByHandle takes the structure by address
	if ok, _, err := procSetFileInformationByHandle.Call(uintptr(handle), dispositionInfo, uintptr(unsafe.Pointer(&remove)), unsafe.Sizeof(remove)); ok == 0 {
		return err
	}
	return nil
}

// openedFile is what is known of something open.
type openedFile struct {
	folder bool
	link   bool // It leads elsewhere: a symbolic link, or a junction
	names  uint32
}

func lookAtHandle(handle syscall.Handle) (openedFile, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &info); err != nil {
		return openedFile{}, err
	}
	opened := openedFile{folder: info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0, names: info.NumberOfLinks}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		tag := struct{ attributes, tag uint32 }{}
		// #nosec G103 -- GetFileInformationByHandleEx takes the structure by address
		ok, _, _ := procGetFileInformationByHandle.Call(uintptr(handle), fileAttributeTagInfo, uintptr(unsafe.Pointer(&tag)), unsafe.Sizeof(tag))
		opened.link = ok == 0 || tag.tag&linkTag != 0 // Others aren't links: files of OneDrive, or compressed by the system
	}
	return opened, nil
}

// openFolderPath opens a folder by its path, following the links that it has.
func openFolderPath(path string, access uint32) (syscall.Handle, error) {
	return openFolderWith(path, access, 0)
}

// openFolderItself is openFolderPath for a folder that isn't a link: one is an error.
func openFolderItself(path string, access uint32) (syscall.Handle, error) {
	return openFolderWith(path, access, syscall.FILE_FLAG_OPEN_REPARSE_POINT)
}

func openFolderWith(path string, access uint32, flags uint32) (syscall.Handle, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	handle, err := syscall.CreateFile(name, access|fileReadAttributes, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|4, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS|flags, 0)
	if err != nil {
		return syscall.InvalidHandle, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	if opened, err := lookAtHandle(handle); err != nil || !opened.folder || opened.link {
		_ = syscall.CloseHandle(handle)
		return syscall.InvalidHandle, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	return handle, nil
}

// finalPath is the path of something open as the disk has it, without links, with "/".
func finalPath(handle syscall.Handle) (string, error) {
	buffer := make([]uint16, 512)
	for {
		// #nosec G103 -- GetFinalPathNameByHandle writes in the buffer, by address
		size, _, err := procGetFinalPathNameByHandle.Call(uintptr(handle), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)), 0)
		if size == 0 {
			return "", err
		}
		if int(size) < len(buffer) {
			path := syscall.UTF16ToString(buffer[:size])
			if share, isShare := strings.CutPrefix(path, `\\?\UNC\`); isShare {
				path = `\\` + share
			}
			return strings.ReplaceAll(strings.TrimPrefix(path, `\\?\`), `\`, "/"), nil
		}
		buffer = make([]uint16, size+1)
	}
}

// ---------------------------------------------------------------- What a folder has

// accessWalk gives what a folder has the permissions that it inherits from it.
type accessWalk struct {
	// keep keeps the entries that something has of its own, and doesn't touch what inherits nothing. Without it,
	// everything is left with what it inherits.
	keep bool
	// shallow doesn't look at what a folder has if the folder itself was right.
	shallow bool
	// own are other entries that something of the folder is to have, by its path from it, with "/".
	own func(path string, folder bool) []accessEntry
	// whole is the list of something that doesn't take that of its folder, above, instead of the one that it has, now, and
	// whether it has one.
	whole func(path string, folder bool, above accessList, now accessList) (accessList, bool)
	// owner is who something belongs to from now on, by its path and by who it belongs to; "" leaves it.
	owner func(path string, now securityID) securityID

	changed int
	left    leftAlone
}

// inside goes through what an open folder has, whose list is list. Its path, from the one where the walk began, is
// prefix: "", or it ends in "/".
func (walk *accessWalk) inside(folder syscall.Handle, list accessList, prefix string) {
	names, err := folderNames(folder)
	if err != nil {
		walk.left.add(strings.TrimSuffix(prefix, "/") + " (" + err.Error() + ")")
	}
	for _, name := range names {
		walk.one(folder, list, prefix, name)
	}
}

func (walk *accessWalk) one(folder syscall.Handle, above accessList, prefix string, name string) {
	path := prefix + name
	handle, err := openInside(folder, name, accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
	if errors.Is(err, fs.ErrNotExist) { // It has gone meanwhile
		return
	}
	if err != nil {
		walk.left.add(path + " (" + withoutPath(err).Error() + ")")
		return
	}
	defer syscall.CloseHandle(handle) // #nosec G307 -- opened only to change its permissions
	opened, err := lookAtHandle(handle)
	if err != nil {
		walk.left.add(path + " (" + err.Error() + ")")
		return
	}
	if !opened.folder && opened.names > 1 { // It may be a file of someone else, with another name in here
		walk.left.add(path + " (it has several hard links)")
		return
	}
	now, err := handleAccess(handle)
	if err != nil {
		walk.left.add(path + " (" + err.Error() + ")")
		return
	}
	var wanted accessList
	isWhole, isFolder := false, opened.folder && !opened.link
	if walk.whole != nil {
		wanted, isWhole = walk.whole(path, isFolder, above, now)
	}
	if !isWhole {
		var own []accessEntry
		if walk.own != nil {
			own = walk.own(path, isFolder)
		}
		if walk.keep {
			if now.protected {
				return
			}
			own = append(own, now.ofItsOwn()...)
		}
		wanted.entries = inOrder(append(own, above.below(opened.folder)...))
	}
	if walk.owner != nil {
		if owner := walk.owner(path, now.owner); owner != now.owner {
			wanted.owner = owner
		}
	}
	changed := wanted.owner != "" || now.protected != wanted.protected || now.open || !slices.Equal(now.entries, wanted.entries)
	if changed {
		if err := setHandleAccess(handle, wanted); err != nil {
			walk.left.add(path + " (" + err.Error() + ")")
			return
		}
		walk.changed++
	}
	if isFolder && (changed || !walk.shallow) {
		walk.inside(handle, wanted, path+"/")
	}
}

// folderNames are the names of what an open folder has.
func folderNames(folder syscall.Handle) ([]string, error) {
	// With a handle of its own: closing the file closes it
	own, err := openInside(folder, "", fileListFolder)
	if err != nil {
		return nil, withoutPath(err)
	}
	listed := os.NewFile(uintptr(own), "folder")
	defer listed.Close()
	names, err := listed.Readdirnames(-1)
	if err != nil {
		err = withoutPath(err)
	}
	return names, err
}

// withoutPath is why something of a file failed, without its path.
func withoutPath(err error) error {
	var path *fs.PathError
	if errors.As(err, &path) {
		return path.Err
	}
	return err
}
