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

// What the administrator process does for the sites (a.turbo.main.root.sites.go), on Windows: the permissions of their
// folders, all of them, and their programs with the user of each one.
//
// The sites directory is only for the system, the administrators, whoever has it by name, and the account of the web
// process. The user of a site gets the @ of its site, to read, and in it the folders of its "D", to write. What they have
// inside inherits it.

import (
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"turbo/customNetHttp"
)

var (
	procCreateProcessWithToken   = lazySystemProc("advapi32.dll", "CreateProcessWithTokenW")
	procInitializeAttributeList  = lazySystemProc("kernel32.dll", "InitializeProcThreadAttributeList")
	procUpdateAttribute          = lazySystemProc("kernel32.dll", "UpdateProcThreadAttribute")
	procDeleteAttributeList      = lazySystemProc("kernel32.dll", "DeleteProcThreadAttributeList")
	procGetVolumeInformation     = lazySystemProc("kernel32.dll", "GetVolumeInformationByHandleW")
	procGetExtendedTCPTable      = lazySystemProc("iphlpapi.dll", "GetExtendedTcpTable")
	procWTSEnumerateProcesses    = lazySystemProc("wtsapi32.dll", "WTSEnumerateProcessesW")
	procWTSFreeMemory            = lazySystemProc("wtsapi32.dll", "WTSFreeMemory")
	procGetAllUsersProfileFolder = lazySystemProc("userenv.dll", "GetAllUsersProfileDirectoryW")
)

// sitesFolder is the sites directory of the administrator process, open.
type sitesFolder struct {
	path   string // As the disk has it, with "/" at the end
	handle syscall.Handle
	list   accessList
}

// rootServerSystem is what rootServer has only on Windows.
type rootServerSystem struct {
	webProcess syscall.Handle // The files of the programs are taken from it
	data       string         // The data folder
	startDir   string         // The sites directory that this process chose, as resolved

	programMutex sync.Mutex
	program      string // A file of this program that the accounts can run, once one is needed (programForAll)

	folderMutex sync.Mutex // Held while the permissions of the sites directory are looked at
	folder      *sitesFolder

	certbotRun certbotRun
}

// ---------------------------------------------------------------- The sites directory

// dirProblem has the permissions of the sites directory set, and says why its sites can't have users, or "".
func (server *rootServer) dirProblem(dir string) string {
	if server.users == nil {
		return "The sites can't have users: " + server.withoutUsers
	}
	if onNetwork(dir) { // Opening it would show an account of an administrator to another machine
		return "The sites can't have users: " + sitesOnNetwork
	}
	err := server.takeDir(dir)
	switch {
	case errors.Is(err, errWithoutLists):
		return "The sites can't have users: " + err.Error()
	case err != nil:
		return err.Error()
	}
	return ""
}

// takeDir takes dir as the sites directory, whose permissions it sets. The web process can only name one that its
// account already has: otherwise, whoever took that process over would get any folder.
func (server *rootServer) takeDir(dir string) error {
	server.folderMutex.Lock()
	defer server.folderMutex.Unlock()
	if folder := server.folder; folder != nil && sameDir(folder.path, dir) {
		return server.reviewFolder()
	}
	handle, err := openFolderPath(filepath.FromSlash(dir), accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
	if err != nil {
		return errors.New("The sites directory can't be used by the administrator process: " + withoutPath(err).Error())
	}
	folder := &sitesFolder{handle: handle}
	if folder.path, err = finalPath(handle); err == nil {
		folder.path = putSlash(folder.path)
		folder.list, err = handleAccess(handle)
	}
	if err == nil {
		err = server.dirAllowed(folder, sameDir(folder.path, server.startDir))
	}
	if err != nil {
		_ = syscall.CloseHandle(handle)
		return err
	}
	// The one before isn't closed: something may be going on in it, and it changes a few times at most
	server.folder = folder
	return server.reviewFolder()
}

// grantOrder is the order with which an administrator gives a folder to an account.
func grantOrder(account string, dir string) string {
	return `icacls "` + strings.TrimSuffix(filepath.FromSlash(dir), `\`) + `" /grant "` + account + `:(OI)(CI)F"`
}

// dirAllowed is why a folder can't be the sites directory. chosen is one that this process was started with: it is
// enough that all it has is Turbo's, or that it has a turbo.config. Started by mistake in another folder, Turbo changes
// nothing.
func (server *rootServer) dirAllowed(folder *sitesFolder, chosen bool) error {
	shown := strings.TrimSuffix(filepath.FromSlash(folder.path), `\`)
	if why := neverSites(folder.path, server.data); why != "" {
		return errors.New("The sites directory (" + shown + ") can't be " + why)
	}
	if folder.list.givenTo(server.web.id) {
		return keepsLists(folder.handle)
	}
	if !chosen {
		return errors.New("The sites directory (" + shown + ") isn't for " + server.web.name + ", the user of the web process. To give it, as administrator: " + grantOrder(server.web.name, folder.path))
	}
	if !pathExists(folder.path + configFileName) {
		inside, err := os.OpenRoot(folder.path)
		if err != nil {
			return errors.New("The sites directory can't be used by the administrator process: " + withoutPath(err).Error())
		}
		defer inside.Close()
		foreign, err := notTurbos(inside, folder.path)
		if err != nil {
			return errors.New("The sites directory can't be listed: " + withoutPath(err).Error())
		}
		if foreign != "" {
			return errors.New("The sites directory (" + shown + ") has things that aren't Turbo's, as " + foreign + ". If all of it is for Turbo, give it to its user, as administrator: " + grantOrder(server.web.name, folder.path) + ". Or start Turbo in another directory, or with TURBO_DIR")
		}
	}
	return keepsLists(folder.handle)
}

// diskFolders are those that the system makes in a disk of its own.
var diskFolders = []string{"$RECYCLE.BIN", "System Volume Information"}

// givenTo says whether an account can change what a folder has, by an entry of its own.
func (list accessList) givenTo(id securityID) bool {
	below := uint32(0)
	for _, entry := range list.entries {
		if entry.who != id || entry.flags&allBelow != allBelow {
			continue
		}
		if entry.kind == entryDeny {
			return false
		}
		below |= specificAccess(entry.mask)
	}
	return below&accessModify == accessModify
}

// neverSites says what a folder is that can't be the sites directory, as Turbo would let its account change it, or "".
func neverSites(dir string, data string) string {
	dir = putSlash(filepath.ToSlash(dir))
	inside := func(folder string, of string) bool {
		folder, of = strings.ToLower(putSlash(filepath.ToSlash(folder))), strings.ToLower(putSlash(filepath.ToSlash(of)))
		return of != "/" && strings.HasPrefix(folder, of)
	}
	windows := windowsFolder()
	switch {
	case inside(dir, windows):
		return "a folder of Windows"
	case data != "" && inside(dir, data) && !sameName(dir, data+"/"+dataSitesName+"/"):
		return "in the data folder of Turbo"
	case data != "" && inside(data, dir):
		return "a folder that has the data folder of Turbo inside"
	}
	folders := []string{windows, commonDataFolder(), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("USERPROFILE"), os.Getenv("PUBLIC")}
	for _, folder := range folders {
		if folder != "" && inside(folder, dir) {
			return "a folder that has " + filepath.FromSlash(folder) + " inside, or that one"
		}
	}
	// PUBLIC is next to the profiles of the users. That of the process is a system one in a service
	if public := os.Getenv("PUBLIC"); public != "" && sameName(filepath.ToSlash(filepath.Dir(filepath.Clean(dir))), filepath.ToSlash(filepath.Dir(public))) {
		return "the whole folder of a user"
	}
	return ""
}

// keepsLists is why the disk of a folder can't have permissions for each user, or nil.
func keepsLists(handle syscall.Handle) error {
	const persistentLists = 0x8 // FILE_PERSISTENT_ACLS
	var flags uint32
	// #nosec G103 -- GetVolumeInformationByHandle takes its arguments by address
	ok, _, err := procGetVolumeInformation.Call(uintptr(handle), 0, 0, 0, 0, uintptr(unsafe.Pointer(&flags)), 0, 0)
	if ok == 0 {
		return errors.New("The disk of the sites directory doesn't say whether it keeps permissions: " + err.Error())
	}
	if flags&persistentLists == 0 {
		return errWithoutLists
	}
	return nil
}

var errWithoutLists = errors.New("the disk of the sites directory doesn't keep permissions: NTFS and ReFS do")

// closedList is the list of a sites directory, made from the one that it has: who is in it by name stays, and the
// groups that everyone, or every user, is in don't.
func (server *rootServer) closedList(now accessList) accessList {
	wanted := accessList{protected: true}
	add := func(entry accessEntry) {
		if !slices.Contains(wanted.entries, entry) {
			wanted.entries = append(wanted.entries, entry)
		}
	}
	for _, entry := range now.entries {
		if (entry.kind == entryAllow || entry.kind == entryDeny) && entry.who.ofAccount() && entry.who != server.web.id && !server.ofSites(entry.who) {
			entry.flags &^= inherited
			entry.mask = specificAccess(entry.mask)
			add(entry)
		}
	}
	if now.owner.ofAccount() && now.owner != server.web.id && !server.ofSites(now.owner) {
		add(allow(now.owner, accessAll, allBelow))
	}
	add(allow(systemID, accessAll, allBelow))
	add(allow(administratorsID, accessAll, allBelow))
	for _, entry := range writableEntries(server.web.id) {
		add(entry)
	}
	add(throughForAll) // Last: it says that the rest of the directory is as it should be (reviewFolder)
	wanted.entries = inOrder(wanted.entries)
	return wanted
}

func (server *rootServer) ofSites(id securityID) bool {
	return server.users != nil && server.users.ofSites(id)
}

// writableEntries let an account change what a folder has, but not delete the folder itself.
func writableEntries(id securityID) []accessEntry {
	return []accessEntry{allow(id, accessModify&^accessDelete, 0), allow(id, accessModify, allBelow|onlyBelow)}
}

// programOnDisk is the path of this program as the disk has it, with "/". A variable for the tests.
var programOnDisk = sync.OnceValue(func() string {
	program, err := os.Executable()
	if err != nil {
		return ""
	}
	if file, err := os.Open(program); err == nil { // #nosec G304 -- this same program
		defer file.Close()
		if path, err := finalPath(syscall.Handle(file.Fd())); err == nil {
			return path
		}
	}
	return filepath.ToSlash(program)
})

// ofTurbo says whether something of the sites directory is Turbo's own, that the web process's account can only read:
// the folder with which someone changes the panel, this program, and the folders that it is in, which Windows lets
// rename while it runs.
func (sites *sitesFolder) ofTurbo(path string, folder bool) bool {
	whole, program := sites.path+path, programOnDisk()
	if !folder {
		return sameName(whole, program)
	}
	return sameName(path, devGUIDirName) || len(program) > len(whole) && program[len(whole)] == '/' && sameName(program[:len(whole)], whole)
}

// readOnlyList is the list of what is Turbo's own (ofTurbo), which now has another: who has it by name stays, as in
// closedList, and so does who can only read it, as with readOrder.
func (server *rootServer) readOnlyList(above accessList, now accessList, folder bool) accessList {
	list := accessList{protected: true}
	for _, entry := range above.below(folder) {
		if entry.flags &^= inherited; entry.who != server.web.id {
			list.entries = append(list.entries, entry)
		}
	}
	for _, entry := range now.ofItsOwn() {
		byName, reads := entry.who.ofAccount() && !server.ofSites(entry.who), entry.kind == entryAllow && entry.mask&^accessRead == 0
		if entry.who != server.web.id && (byName || reads) && !slices.Contains(list.entries, entry) {
			list.entries = append(list.entries, entry)
		}
	}
	flags := byte(0)
	if folder {
		flags = allBelow
	}
	list.entries = inOrder(append(list.entries, allow(server.web.id, accessRead, flags)))
	return list
}

// sitesWalk gives what the sites directory has the permissions that it inherits, without those of each site: what has
// entries of its own keeps them.
func (server *rootServer) sitesWalk(sites *sitesFolder) *accessWalk {
	return &accessWalk{keep: true, whole: func(path string, folder bool, above accessList, now accessList) (accessList, bool) {
		if !sites.ofTurbo(path, folder) {
			return accessList{}, false
		}
		return server.readOnlyList(above, now, folder), true
	}}
}

// reviewFolder looks at the permissions of the sites directory and of what is directly in it, which someone may have
// moved from elsewhere, and sets those that aren't right. Callers hold folderMutex.
func (server *rootServer) reviewFolder() error { return unlessHeldUp(heldUpLimit, server.setFolder) }

func (server *rootServer) setFolder() error {
	folder := server.folder
	now, err := handleAccess(folder.handle)
	if err != nil {
		return errors.New("The permissions of the sites directory can't be read: " + err.Error())
	}
	wanted := server.closedList(now)
	walk := server.sitesWalk(folder)
	folder.list = wanted
	if now.protected && slices.Equal(now.entries, wanted.entries) {
		walk.shallow = true
		walk.inside(folder.handle, wanted, "")
	} else {
		slog.Info("Setting the permissions of the sites directory: only this process, the administrators, the user of the web process, and whoever has it by name can enter", "directory", folder.path, "user", server.web.name)
		unfinished := wanted
		unfinished.entries = slices.DeleteFunc(slices.Clone(wanted.entries), func(entry accessEntry) bool { return entry == throughForAll })
		if err := setHandleAccess(folder.handle, unfinished); err != nil {
			return errors.New("The permissions of the sites directory can't be set: " + err.Error())
		}
		walk.inside(folder.handle, wanted, "")
		if err := setHandleAccess(folder.handle, wanted); err != nil {
			return errors.New("The permissions of the sites directory can't be set: " + err.Error())
		}
	}
	if walk.left.count > 0 {
		slog.Warn("The permissions of some of what the sites directory has can't be set", "how much", walk.left.count, "some of it", walk.left.example)
	}
	return nil
}

// reviewFolders looks at the sites directory every 30 seconds.
func (server *rootServer) reviewFolders() {
	for {
		time.Sleep(30 * time.Second)
		server.folderMutex.Lock()
		if server.folder != nil {
			if err := server.reviewFolder(); err != nil {
				slog.Error("The sites directory can't be looked at", "error", err)
			}
		}
		server.folderMutex.Unlock()
	}
}

// insideDir is a path of the sites directory, from it, with the directory as it is now.
func (server *rootServer) insideDir(path string) (folder *sitesFolder, inside string, err error) {
	dir := server.dir.Get()
	server.folderMutex.Lock()
	if server.folder != nil {
		now := *server.folder
		folder = &now
	}
	server.folderMutex.Unlock()
	path = filepath.ToSlash(path)
	if folder == nil || dir == "" || len(path) <= len(dir) || !sameName(path[:len(dir)], dir) || !fs.ValidPath(path[len(dir):]) {
		return nil, "", errors.New("it isn't a folder of the sites directory")
	}
	return folder, path[len(dir):], nil
}

// ---------------------------------------------------------------- The folders of a site

// openedFolder is a folder of the sites directory, open, with its list.
type openedFolder struct {
	handle syscall.Handle
	list   accessList
}

// openOnTheWay opens the folders above something of the sites directory, one by one, and sets the permissions of each:
// anyone can go through it, and the user of a site list its own, as PHP does to find where a file is. The last one is
// the one that it is in.
func (server *rootServer) openOnTheWay(folder *sitesFolder, folders []string, user securityID) (opened openedFolder, closeAll func(), err error) {
	opened = openedFolder{folder.handle, folder.list}
	var handles []syscall.Handle
	closeAll = func() {
		for _, handle := range handles {
			_ = syscall.CloseHandle(handle)
		}
	}
	for i, name := range folders {
		path := strings.Join(folders[:i+1], "/")
		if folder.ofTurbo(path, true) {
			closeAll()
			return opened, nil, errors.New("the folder " + path + " has this program, or the panel: a site can't be in it")
		}
		handle, err := openInside(opened.handle, name, accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
		if err != nil {
			closeAll()
			return opened, nil, errors.New("the folder " + path + " can't be opened: " + withoutPath(err).Error())
		}
		handles = append(handles, handle)
		if looked, err := lookAtHandle(handle); err != nil || !looked.folder || looked.link {
			closeAll()
			return opened, nil, errors.New(path + " is a link, or not a folder")
		}
		now, err := handleAccess(handle)
		if err != nil {
			closeAll()
			return opened, nil, errors.New("the permissions of the folder " + path + " can't be read: " + err.Error())
		}
		own := []accessEntry{throughForAll}
		if i == len(folders)-1 {
			own = append(own, allow(user, accessRead, 0))
		}
		for _, entry := range now.ofItsOwn() {
			switch {
			case entry.forMany() || slices.Contains(own, entry):
			case server.ofSites(entry.who) && (i == len(folders)-1 || !server.userOfFolder(path, entry.who)):
			default:
				own = append(own, entry)
			}
		}
		wanted := accessList{entries: inOrder(append(own, opened.list.below(true)...))}
		if now.protected || now.open || !slices.Equal(now.entries, wanted.entries) {
			if err := setHandleAccess(handle, wanted); err != nil {
				closeAll()
				return opened, nil, errors.New("the permissions of the folder " + path + " can't be set: " + err.Error())
			}
			if !slices.Equal(now.below(true), wanted.below(true)) || now.protected {
				walk := server.sitesWalk(folder)
				walk.inside(handle, wanted, path+"/")
			}
		}
		opened = openedFolder{handle, wanted}
	}
	return opened, closeAll, nil
}

// userOfFolder says whether an account is that of the site whose folder is path.
func (server *rootServer) userOfFolder(path string, id securityID) bool {
	account, listed := server.users.listed(path)
	return listed && !account.Unused && server.users.idOf(account) == id
}

// publicEntries are those of the @ of a site for its user.
func publicEntries(user securityID, writable []string) []accessEntry {
	if slices.Contains(writable, wholePublicFolder) {
		return markedEntries(user)
	}
	return []accessEntry{allow(user, accessRead, allBelow)}
}

// markedEntries are those of a folder in which the user of a site can write. What it makes there is its own, but it
// can't change its permissions: Turbo has to be able to read it, and to delete it.
func markedEntries(user securityID) []accessEntry { return append(writableEntries(user), ownersBelow) }

var ownersBelow = allow(ownerRightsID, accessModify, allBelow|onlyBelow)

// keptFileName is a file that stays in the @ of a site whose user can write in all of it. Only an empty folder can be
// made a junction, or a link, to another one, and the web process would answer with what that one has: the user can't
// delete this file, so the @ is never empty.
const keptFileName = "turbo.keep"

// keptList is the list of keptFileName in an @ whose list is above: what it would inherit, but for the user of the
// site, who can only read it.
func keptList(above accessList, user securityID, folder bool) accessList {
	list := accessList{protected: true}
	for _, entry := range above.below(folder) {
		if entry.who != user && entry.who != ownerRightsID {
			entry.flags &^= inherited
			list.entries = append(list.entries, entry)
		}
	}
	list.entries = inOrder(append(list.entries, allow(user, accessRead, 0)))
	return list
}

// keptInPlace says whether an @ whose list is above has keptFileName as it has to be.
func (server *rootServer) keptInPlace(public syscall.Handle, above accessList, user securityID) bool {
	handle, err := openInside(public, keptFileName, accessReadControl)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(handle)
	opened, err := lookAtHandle(handle)
	if err != nil || opened.link || !opened.folder && opened.names > 1 {
		return false
	}
	now, err := handleAccess(handle)
	return err == nil && now.protected && !now.open && !server.ofSites(now.owner) && slices.Equal(now.entries, keptList(above, user, opened.folder).entries)
}

// keepNotEmpty leaves keptFileName in an @ whose list is above. A link with that name, or a name of a file that has
// others, is deleted: what it leads to, and the content of the file, stay.
func (server *rootServer) keepNotEmpty(public syscall.Handle, above accessList, user securityID) error {
	const access = accessReadControl | accessWriteList | accessWriteOwner | accessDelete
	for try := 1; ; try++ {
		handle, err := makeInside(public, keptFileName, access)
		if err != nil {
			return withoutPath(err)
		}
		opened, err := lookAtHandle(handle)
		if err == nil && (opened.link || !opened.folder && opened.names > 1) && try == 1 {
			err = deleteOpened(handle)
			_ = syscall.CloseHandle(handle)
			if err != nil {
				return err
			}
			continue
		}
		defer syscall.CloseHandle(handle)
		if err != nil {
			return err
		}
		now, err := handleAccess(handle)
		if err != nil {
			return err
		}
		wanted := keptList(above, user, opened.folder)
		if server.ofSites(now.owner) { // Its owner could change its permissions
			wanted.owner = server.web.id
		}
		return setHandleAccess(handle, wanted)
	}
}

// give sets the permissions of an @, or of the upload that is to replace it.
func (server *rootServer) give(request rootRequest) (answer rootMessage, err error) {
	account, _, err := server.userOf(request.Site)
	if err != nil {
		return answer, err
	}
	if !publicFolderRequested(server.dir.Get(), request.Site, request.Folder) {
		return answer, errNotPublicFolder
	}
	err = unlessHeldUp(heldUpLimit, func() (err error) {
		answer, err = server.givePublic(request, server.users.idOf(account))
		return err
	})
	return answer, err
}

// givePublic is give, for the user of the site. Until the rest is right, nobody but Turbo can enter the @: that it has
// the permissions of its user says that the rest does.
func (server *rootServer) givePublic(request rootRequest, user securityID) (answer rootMessage, err error) {
	folder, path, err := server.insideDir(request.Folder)
	if err != nil {
		return answer, err
	}
	names := strings.Split(path, "/")
	above, closeAbove, err := server.openOnTheWay(folder, names[:len(names)-1], user)
	if err != nil {
		return answer, err
	}
	defer closeAbove()
	name := names[len(names)-1]
	public, err := openInside(above.handle, name, accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
	if err != nil {
		return answer, errors.New("its " + name + " can't be opened: " + withoutPath(err).Error())
	}
	defer syscall.CloseHandle(public)
	if opened, err := lookAtHandle(public); err != nil || !opened.folder || opened.link {
		return answer, errors.New("its " + name + " is a link that leads out of the sites, or not a folder")
	}
	now, err := handleAccess(public)
	if err != nil {
		return answer, errors.New("the permissions of its " + name + " can't be read: " + err.Error())
	}
	wanted := accessList{entries: inOrder(append(publicEntries(user, request.Writable), above.list.below(true)...))}
	right := !now.protected && !now.open && slices.Equal(now.entries, wanted.entries) && !server.ofSites(now.owner)
	everything := slices.Contains(request.Writable, wholePublicFolder)
	if right && everything && !server.keptInPlace(public, wanted, user) {
		right = false // Closed while it is put back: meanwhile the user could empty the @
	}
	if !right {
		closed := accessList{entries: above.list.below(true)}
		if server.ofSites(now.owner) {
			closed.owner = server.web.id
		}
		if err := setHandleAccess(public, closed); err != nil {
			return answer, errors.New("the permissions of its " + name + " can't be set: " + err.Error())
		}
	}
	walk := server.publicWalk(user, request.Writable)
	walk.inside(public, wanted, "")
	if everything {
		if err := server.keepNotEmpty(public, wanted, user); err != nil {
			return answer, errors.New("the file " + keptFileName + " of its " + name + " can't be set: " + err.Error())
		}
	}
	if !right {
		if err := setHandleAccess(public, wanted); err != nil {
			return answer, errors.New("the permissions of its " + name + " can't be set: " + err.Error())
		}
	}
	answer.Left, answer.Example = walk.left.count, walk.left.example
	if name == publicDirName {
		if err := server.users.setGiven(request.Folder, strings.Join(request.Writable, ",")); err != nil {
			slog.Error("The list of the users of the sites can't be written", "error", err)
		}
	}
	return answer, nil
}

// publicWalk gives what an @ has its permissions: what it inherits and, in the folders of writable, what lets the user
// of the site write. What another user of a site made, or this one out of those folders, is of the web process's
// account.
func (server *rootServer) publicWalk(user securityID, writable []string) *accessWalk {
	whole := slices.Contains(writable, wholePublicFolder)
	lower := make([]string, len(writable))
	for i, folder := range writable {
		lower[i] = strings.ToLower(folder)
	}
	ofSites := map[securityID]bool{}
	return &accessWalk{
		whole: func(path string, folder bool, above accessList, _ accessList) (accessList, bool) {
			if !whole || !sameName(path, keptFileName) {
				return accessList{}, false
			}
			return keptList(above, user, folder), true // Never with what the user could delete it by
		},
		own: func(path string, folder bool) []accessEntry {
			if path = strings.ToLower(path); whole || !folder || !slices.Contains(lower, path) || strings.Contains(path, "/") && inFolders(path[:strings.LastIndexByte(path, '/')], lower) {
				return nil
			}
			return markedEntries(user)
		},
		owner: func(path string, now securityID) securityID {
			known, seen := ofSites[now]
			if !seen {
				known = server.ofSites(now)
				ofSites[now] = known
			}
			if !known || now == user && inFolders(strings.ToLower(path), lower) {
				return now
			}
			return server.web.id
		},
	}
}

// take lets the web process's account do anything with what a folder has, which it is going to delete: a script may
// have closed something of its own.
func (server *rootServer) take(path string) error {
	if err := server.usable(); err != nil {
		return err
	}
	folder, inside, err := server.insideDir(path)
	if err != nil {
		return err
	}
	parent, name := folder.handle, inside
	if at := strings.LastIndexByte(inside, '/'); at != -1 {
		if parent, err = openInside(folder.handle, inside[:at], accessReadControl|fileListFolder); err != nil {
			return err
		}
		defer syscall.CloseHandle(parent)
		name = inside[at+1:]
	}
	above, err := handleAccess(parent)
	if err != nil {
		return err
	}
	walk := server.publicWalk("", nil)
	walk.own = func(_ string, folder bool) []accessEntry {
		if !folder {
			return nil
		}
		return []accessEntry{allow(server.web.id, accessModify|accessDeleteBelow, 0)} // Also what can't be looked at, or has several hard links
	}
	return unlessHeldUp(heldUpLimit, func() error {
		walk.one(parent, above, "", name)
		return nil
	})
}

// ---------------------------------------------------------------- Programs

// homeVariables are the variables that say which is the home folder of a user.
var homeVariables = []string{"USERPROFILE", "APPDATA", "LOCALAPPDATA"}

func sameVariable(a string, b string) bool { return strings.EqualFold(a, b) }

// programRequest has the request to start a program go with its description and the numbers of its files, which the
// administrator process takes from this one: this one closes them once it has its answer.
func programRequest(request rootRequest, description []byte, files []*os.File) (_ rootRequest, all []*os.File, sent func(), err error) {
	request.Program = description
	for _, file := range files {
		request.Files = append(request.Files, uint64(file.Fd()))
	}
	return request, nil, func() { runtime.KeepAlive(files) }, nil
}

// programRequested is the program of a request, with its files.
func (server *rootServer) programRequested(request rootRequest, _ []*os.File) (program customNetHttp.TurboProgram, err error) {
	if len(request.Program) > maxProgram || len(request.Files) != 3 {
		return program, errors.New("the description of the program isn't valid")
	}
	if program, err = parseProgram(request.Program); err != nil {
		return program, err
	}
	for i, to := range []**os.File{&program.Stdin, &program.Stdout, &program.Stderr} {
		if *to, err = takeFile(server.webProcess, request.Files[i]); err != nil {
			closeAll(program.Stdin, program.Stdout, program.Stderr)
			return program, errors.New("a file of the program can't be taken: " + err.Error())
		}
	}
	return program, nil
}

// takeFile is a copy of a file that a process has open. Some numbers aren't of a file, but stand for the process or the
// thread that asks, which would be this one: the web process, which someone may have taken over, gets no other thing.
func takeFile(process syscall.Handle, number uint64) (*os.File, error) {
	if number == 0 || number > 1<<31 {
		return nil, syscall.EINVAL
	}
	self, _ := syscall.GetCurrentProcess()
	var handle syscall.Handle
	if err := syscall.DuplicateHandle(process, syscall.Handle(number), self, &handle, 0, true, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	if kind, err := syscall.GetFileType(handle); err != nil || kind == syscall.FILE_TYPE_UNKNOWN {
		_ = syscall.CloseHandle(handle)
		return nil, errors.New("it isn't a file")
	}
	return os.NewFile(uintptr(handle), "file of a program"), nil
}

// The longest order and variables that go as they are: for more, a copy of this program with the account of the site
// starts it (siteAccountTask). CreateProcessWithToken takes 1,024 characters for the order.
const (
	maxOrder     = 1000
	maxVariables = 30_000
)

// startWith starts a program with the user of a site.
func (server *rootServer) startWith(_ siteUser, owner string, program customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error) {
	session, err := server.users.sessionOf(owner)
	if err != nil {
		return nil, err
	}
	path := program.Path
	if !filepath.IsAbs(path) {
		path = filepath.Join(program.Dir, path)
	}
	if onNetwork(path) || program.Dir != "" && onNetwork(program.Dir) { // Looking for it would show an account of an administrator to another machine
		return nil, errors.New("the user of the site, " + session.user.name + ", has no access to the network, where " + path + " or its folder is")
	}
	if path, err = exec.LookPath(path); err != nil { // As exec: also without its extension
		return nil, err
	}
	program.Path = path
	order := make([]string, len(program.Args))
	for i, argument := range program.Args {
		order[i] = syscall.EscapeArg(argument)
	}
	launch := launch{path: path, order: strings.Join(order, " "), folder: program.Dir, files: [3]*os.File{program.Stdin, program.Stdout, program.Stderr}}
	launch.variables = (&exec.Cmd{Env: program.Env}).Environ() // Once each, with what the system needs
	size := 0
	for _, variable := range launch.variables {
		size += len(variable) + 1
	}
	start := func() (process syscall.ProcessInformation, err error) { return session.start(launch) }
	if len(launch.order) > maxOrder || size > maxVariables {
		start = func() (syscall.ProcessInformation, error) { return server.startThrough(session, program, launch) }
	}
	denied := func(err error) bool { // The folder that it starts in, its own, is looked at before the program
		return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || errors.Is(err, errorNotAFolder) && dirExists(launch.folder)
	}
	process, err := start()
	if denied(err) && server.openProgramFolder(path) {
		process, err = start()
	}
	if denied(err) {
		return nil, errors.New("the user of the site, " + session.user.name + ", can't run " + path + ". To let the users of the sites, as administrator: " + readOrder(filepath.Dir(path)))
	}
	if err != nil {
		return nil, &os.PathError{Op: "start", Path: path, Err: err}
	}
	_ = syscall.CloseHandle(process.Thread)
	return customNetHttp.TurboTakeProcess(process.Process, path, program.Worker)
}

const errorNotAFolder = syscall.Errno(267) // ERROR_DIRECTORY: or one in which the account can't enter

// readOrder is the order with which an administrator lets every user read and run what a folder has.
func readOrder(folder string) string {
	return `icacls "` + strings.TrimSuffix(filepath.FromSlash(folder), `\`) + `" /grant "*` + usersID.String() + `:(OI)(CI)RX"`
}

// orderToReach is the order that lets the web process, and the users of the sites, run a program.
func orderToReach(executable string) string {
	if rootProcess == nil {
		return ""
	}
	return ". To let it, and the users of the sites, as administrator: " + readOrder(filepath.Dir(executable))
}

// openProgramFolder lets every user read and run what a folder next to the sites has, with the program of a
// preprocessor that a site uses: only those of a folder that isn't of a site, nor of Turbo.
func (server *rootServer) openProgramFolder(program string) bool {
	folder, path, err := server.insideDir(program)
	if err != nil {
		return false
	}
	name, _, isInFolder := strings.Cut(path, "/")
	if !isInFolder || strings.HasPrefix(strings.ToLower(name), "turbo.") || hasPublicFolder(os.DirFS(folder.path), name) {
		return false
	}
	handle, err := openInside(folder.handle, name, accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(handle)
	opened, err := lookAtHandle(handle)
	now, listErr := handleAccess(handle)
	entry := allow(usersID, accessRead, allBelow)
	if err != nil || listErr != nil || opened.link || now.protected || now.has(entry) {
		return false
	}
	wanted := accessList{entries: inOrder(append([]accessEntry{entry}, now.entries...))}
	if err := setHandleAccess(handle, wanted); err != nil {
		return false
	}
	server.sitesWalk(folder).inside(handle, wanted, name+"/")
	slog.Info("The users of the sites can now read and run what a folder next to the sites has, as it has the program of a preprocessor", "folder", folder.path+name)
	return true
}

// launch is what is needed to start a program with an account.
type launch struct {
	path      string
	order     string // Its command line
	folder    string
	variables []string
	files     [3]*os.File // Its input, its output and its standard error
}

// start starts a program with the account of a session, suspended. It never shows a window.
func (session *accountSession) start(launch launch) (process syscall.ProcessInformation, err error) {
	startup := syscall.StartupInfo{Flags: syscall.STARTF_USESTDHANDLES | syscall.STARTF_USESHOWWINDOW}
	if session.desktop != "" {
		startup.Desktop = utf16Text(session.desktop)
	}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	for i, to := range []*syscall.Handle{&startup.StdInput, &startup.StdOutput, &startup.StdErr} {
		*to = syscall.Handle(launch.files[i].Fd())
		if err := syscall.SetHandleInformation(*to, syscall.HANDLE_FLAG_INHERIT, 1); err != nil {
			return process, err
		}
	}
	var variables []uint16
	for _, variable := range launch.variables {
		text, err := syscall.UTF16FromString(variable)
		if err != nil {
			return process, err
		}
		variables = append(variables, text...)
	}
	variables = append(variables, 0, 0)
	order, err := syscall.UTF16FromString(launch.order) // It may be written on
	if err != nil {
		return process, err
	}
	path, err := syscall.UTF16PtrFromString(launch.path)
	if err != nil {
		return process, err
	}
	folder, err := syscall.UTF16PtrFromString(filepath.FromSlash(launch.folder))
	if err != nil {
		return process, err
	}
	const flags = 0x4 | 0x08000000 | syscall.CREATE_UNICODE_ENVIRONMENT // CREATE_SUSPENDED and CREATE_NO_WINDOW
	if session.asUser {
		return createAsUser(session.token, path, &order[0], flags, &variables[0], folder, startup)
	}
	// #nosec G103 -- CreateProcessWithToken takes its arguments by address
	ok, _, err := procCreateProcessWithToken.Call(uintptr(session.token), 0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(&order[0])), flags,
		uintptr(unsafe.Pointer(&variables[0])), uintptr(unsafe.Pointer(folder)), uintptr(unsafe.Pointer(&startup)), uintptr(unsafe.Pointer(&process)))
	runtime.KeepAlive(launch.files)
	if ok == 0 {
		if number, isNumber := err.(syscall.Errno); isNumber && number>>16 == 0x8007 { // As an HRESULT
			err = number & 0xffff
		}
		return process, err
	}
	return process, nil
}

// createAsUser is CreateProcessAsUser, which only the system can use, for a program that gets no other file of this
// process than the three of startup.
func createAsUser(token syscall.Handle, path *uint16, order *uint16, flags uint32, variables *uint16, folder *uint16, startup syscall.StartupInfo) (process syscall.ProcessInformation, err error) {
	const handleList, extended = 0x20002, 0x80000 // PROC_THREAD_ATTRIBUTE_HANDLE_LIST and EXTENDED_STARTUPINFO_PRESENT
	var size uintptr
	// #nosec G103 -- the functions of the system take their arguments by address
	_, _, _ = procInitializeAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&size)))
	attributes := make([]uint64, size/8+1)
	list := uintptr(unsafe.Pointer(&attributes[0])) // #nosec G103 -- kept until the end of the function
	defer runtime.KeepAlive(attributes)
	if ok, _, err := procInitializeAttributeList.Call(list, 1, 0, uintptr(unsafe.Pointer(&size))); ok == 0 { // #nosec G103 -- as above
		return process, err
	}
	defer procDeleteAttributeList.Call(list) // #nosec G104 -- just made
	handles := [3]syscall.Handle{startup.StdInput, startup.StdOutput, startup.StdErr}
	defer runtime.KeepAlive(&handles)
	if ok, _, err := procUpdateAttribute.Call(list, 0, handleList, uintptr(unsafe.Pointer(&handles[0])), unsafe.Sizeof(handles), 0, 0); ok == 0 { // #nosec G103 -- as above
		return process, err
	}
	whole := struct { // STARTUPINFOEX
		syscall.StartupInfo
		attributes uintptr
	}{startup, list}
	whole.Cb = uint32(unsafe.Sizeof(whole))
	err = syscall.CreateProcessAsUser(syscall.Token(token), path, order, nil, nil, true, flags|extended, variables, folder, &whole.StartupInfo, &process)
	return process, err
}

// startThrough starts, with the account of a session, a copy of this program that starts another one, as siteAccountTask
// says: the description of that one goes through its input, and the input of that one is left open in it.
func (server *rootServer) startThrough(session *accountSession, program customNetHttp.TurboProgram, launch launch) (process syscall.ProcessInformation, err error) {
	copied, err := server.programForAll()
	if err != nil {
		return process, err
	}
	program.Env = launch.variables
	description, err := describeProgram(program)
	if err != nil {
		return process, err
	}
	read, write, err := os.Pipe()
	if err != nil {
		return process, err
	}
	defer read.Close()
	input := launch.files[0]
	launch.path, launch.order, launch.files[0] = copied, syscall.EscapeArg(copied)+" "+siteAccountArgument, read
	launch.variables = slices.DeleteFunc(slices.Clone(launch.variables), func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		return !slices.ContainsFunc([]string{"SystemRoot", "SystemDrive", "TEMP", "TMP", "USERPROFILE"}, func(kept string) bool { return sameVariable(name, kept) })
	})
	if process, err = session.start(launch); err != nil {
		_ = write.Close()
		return process, err
	}
	self, _ := syscall.GetCurrentProcess()
	var theirs syscall.Handle
	if err := syscall.DuplicateHandle(self, syscall.Handle(input.Fd()), process.Process, &theirs, 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		_ = write.Close()
		_ = syscall.TerminateProcess(process.Process, 1)
		_, _ = syscall.CloseHandle(process.Process), syscall.CloseHandle(process.Thread)
		return syscall.ProcessInformation{}, err
	}
	go func() { // It doesn't fit in the pipe, and nobody reads it yet
		_, _ = write.Write(append(append(strconv.AppendUint(nil, uint64(theirs), 10), 0), description...))
		_ = write.Close()
	}()
	return process, nil
}

// siteAccountTask starts the program that startThrough describes, with the account that this one has, waits for it, and
// returns its exit code.
func siteAccountTask() int {
	failed := func(err error) int {
		_, _ = os.Stderr.WriteString(serverName + ": the program can't be started: " + err.Error() + "\n")
		return 1
	}
	content, err := io.ReadAll(io.LimitReader(os.Stdin, maxProgram+64))
	if err != nil {
		return failed(err)
	}
	number, description, _ := strings.Cut(string(content), "\x00")
	input, err := strconv.ParseUint(number, 10, 31)
	if err != nil {
		return failed(errors.New("the argument " + siteAccountArgument + " is only for Turbo itself"))
	}
	program, err := parseProgram([]byte(description))
	if err != nil {
		return failed(err)
	}
	command := &exec.Cmd{Path: program.Path, Args: program.Args, Dir: program.Dir, Env: program.Env, Stdin: os.NewFile(uintptr(input), "input"), Stdout: os.Stdout, Stderr: os.Stderr}
	if err := command.Start(); err != nil {
		return failed(err)
	}
	closeAll(command.Stdin.(*os.File), os.Stdout, os.Stderr) // Only the program has them: whoever reads its output sees its end
	_ = command.Wait()
	return command.ProcessState.ExitCode()
}

// ---------------------------------------------------------------- What runs

// processOwners are the accounts that run each process of the system, by its number.
func processOwners() (map[uint32]securityID, error) {
	type processInfo struct { // WTS_PROCESS_INFOW
		session, number uint32
		name            *uint16
		owner           *syscall.SID
	}
	var list *processInfo
	var count uint32
	// #nosec G103 -- WTSEnumerateProcesses takes its arguments by address
	if ok, _, err := procWTSEnumerateProcesses.Call(0, 0, 1, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&count))); ok == 0 {
		return nil, err
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(list))) // #nosec G103 G104 -- what the function gave
	owners := make(map[uint32]securityID, count)
	for _, process := range unsafe.Slice(list, count) { // #nosec G103 -- as many as it says
		owners[process.number] = copySecurityID(process.owner)
	}
	return owners, nil
}

// endProcessesOf ends the programs that an account runs. One may be starting others: it looks several times.
func endProcessesOf(id securityID) error {
	for range 50 {
		owners, err := processOwners()
		if err != nil {
			return err
		}
		found := false
		for number, owner := range owners {
			if owner != id {
				continue
			}
			process, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, number)
			if err != nil {
				continue // It has ended
			}
			found = true
			_ = syscall.TerminateProcess(process, 1)
			_ = syscall.CloseHandle(process)
		}
		if !found {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return errors.New("some of its programs don't end")
}

// openedByAccount says whether the user of a site has the program that opened a connection, by its two addresses. An
// error is that the system doesn't say who has it.
func (server *rootServer) openedByAccount(from string, to string) (bool, error) {
	client, err := netip.ParseAddrPort(from)
	if err != nil {
		return false, err
	}
	other, err := netip.ParseAddrPort(to)
	if err != nil {
		return false, err
	}
	number, err := connectionProcess(client, other)
	if err != nil {
		return false, err
	}
	owners, err := processOwners()
	if err != nil {
		return false, err
	}
	owner, known := owners[number]
	if !known || owner == "" {
		return false, errors.New("the system doesn't say whose the process " + strconv.FormatUint(uint64(number), 10) + " is")
	}
	return server.ofSites(owner), nil
}

// connectionProcess is the process that opened a TCP connection from an address of this machine to another.
func connectionProcess(from netip.AddrPort, to netip.AddrPort) (uint32, error) {
	from, to = plainAddress(from), plainAddress(to)
	for _, table := range []struct {
		family    uintptr
		size      int
		addresses int // Bytes of an address
		local     int // Where each thing is in a row
		remote    int
		localPort int
		otherPort int
		process   int
	}{
		{family: syscall.AF_INET, size: 24, addresses: 4, local: 4, localPort: 8, remote: 12, otherPort: 16, process: 20},    // MIB_TCPROW_OWNER_PID
		{family: syscall.AF_INET6, size: 56, addresses: 16, local: 0, localPort: 20, remote: 24, otherPort: 44, process: 52}, // MIB_TCP6ROW_OWNER_PID
	} {
		content, err := connectionTable(table.family)
		if err != nil {
			return 0, err
		}
		address := func(row []byte, at int, port int) netip.AddrPort {
			ip, _ := netip.AddrFromSlice(row[at : at+table.addresses])
			return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(row[port:]))
		}
		for rows := content[min(4, len(content)):]; len(rows) >= table.size; rows = rows[table.size:] {
			if address(rows, table.local, table.localPort) == from && address(rows, table.remote, table.otherPort) == to {
				return binary.LittleEndian.Uint32(rows[table.process:]), nil
			}
		}
	}
	return 0, errors.New("the system doesn't have the connection")
}

func plainAddress(address netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(address.Addr().Unmap().WithZone(""), address.Port())
}

// connectionTable is the table of the TCP connections of a family with the process of each: how many, and the rows.
func connectionTable(family uintptr) ([]byte, error) {
	const withProcess = 4 // TCP_TABLE_OWNER_PID_CONNECTIONS
	size := uint32(1 << 14)
	for range 5 { // It may grow meanwhile
		buffer := make([]byte, size)
		// #nosec G103 -- GetExtendedTcpTable takes its arguments by address
		code, _, _ := procGetExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)), 0, family, withProcess, 0)
		switch syscall.Errno(code) {
		case 0:
			count := int(binary.LittleEndian.Uint32(buffer))
			row := 24
			if family == syscall.AF_INET6 {
				row = 56
			}
			return buffer[:min(4+count*row, len(buffer))], nil
		case syscall.ERROR_INSUFFICIENT_BUFFER:
			size += size / 4
		default:
			return nil, syscall.Errno(code)
		}
	}
	return nil, syscall.ERROR_INSUFFICIENT_BUFFER
}

// ---------------------------------------------------------------- The data folder

const (
	dataSitesName   = "sites"        // In the data folder: the sites directory, if Turbo isn't given another
	webHomeName     = "web"          // The home folder of the web process's account
	programCopyName = "program"      // A copy of this program, if its account can't run the file of this one
	issuedName      = "certificates" // Those that Certbot issues
)

// windowsFolder and commonDataFolder are "C:/Windows" and "C:/ProgramData", asked of the system: a variable can say
// anything.
var windowsFolder = sync.OnceValue(func() string {
	buffer := make([]uint16, syscall.MAX_PATH+1)
	// #nosec G103 -- GetSystemWindowsDirectory writes in the buffer, by address
	size, _, _ := lazySystemProc("kernel32.dll", "GetSystemWindowsDirectoryW").Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	return filepath.ToSlash(syscall.UTF16ToString(buffer[:min(int(size), len(buffer))]))
})

var commonDataFolder = sync.OnceValue(func() string {
	buffer := make([]uint16, syscall.MAX_PATH+1)
	size := uint32(len(buffer))
	// #nosec G103 -- GetAllUsersProfileDirectory writes in the buffer, by address
	if ok, _, _ := procGetAllUsersProfileFolder.Call(uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return ""
	}
	return filepath.ToSlash(syscall.UTF16ToString(buffer))
})

// dataFolder is the folder where Turbo keeps the list of users and their home folders.
func dataFolder() (string, error) {
	data := os.Getenv("STATE_DIRECTORY")
	if data == "" {
		common := commonDataFolder()
		if common == "" {
			return "", errors.New("the system doesn't say which its folder for data is")
		}
		return common + "/Turbo", nil
	}
	if !filepath.IsAbs(data) {
		return "", errors.New("STATE_DIRECTORY, the data folder, isn't a whole path")
	}
	return filepath.ToSlash(filepath.Clean(data)), nil
}

// dataFolderList is the list of the data folder: only administrators have it, and anyone can go through it to the home
// folders.
func dataFolderList() accessList {
	return accessList{owner: administratorsID, protected: true, entries: []accessEntry{allow(systemID, accessAll, allBelow), allow(administratorsID, accessAll, allBelow), throughForAll}}
}

// readyDataFolder makes the data folder if it isn't there. One that someone else made isn't used, as they may have it
// open: any user can make a folder in C:\ProgramData.
func readyDataFolder(data string) error {
	list := dataFolderList()
	descriptor := list.security()
	attributes := &syscall.SecurityAttributes{SecurityDescriptor: uintptr(unsafe.Pointer(&descriptor[0]))} // #nosec G103 -- kept until the end of the function
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	defer runtime.KeepAlive(descriptor)
	name, err := syscall.UTF16PtrFromString(filepath.FromSlash(data))
	if err != nil {
		return err
	}
	if err := syscall.CreateDirectory(name, attributes); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	handle, err := openFolderItself(filepath.FromSlash(data), accessReadControl|accessWriteList)
	if errors.Is(err, syscall.ENOTDIR) {
		return errors.New("it is a link, or not a folder")
	}
	if err != nil {
		return withoutPath(err)
	}
	defer syscall.CloseHandle(handle)
	now, err := handleAccess(handle)
	if err != nil {
		return err
	}
	if now.owner != administratorsID && now.owner != systemID {
		name, _, _ := accountName(now.owner)
		return errors.New("it belongs to " + name + ", and not to the administrators. If there is nothing in it that you want, delete it: Turbo makes it again")
	}
	if now.protected && slices.Equal(now.entries, list.entries) {
		return nil
	}
	list.owner = ""
	return setHandleAccess(handle, list)
}

// readyFolder has a folder in another one with some entries of its own, besides those that it inherits, and the same for
// what it has inside.
func readyFolder(path string, own ...accessEntry) error {
	path = filepath.ToSlash(path)
	at := strings.LastIndexByte(path, '/')
	if at < 1 {
		return syscall.EINVAL
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return withoutPath(err)
	}
	parent, err := openFolderPath(filepath.FromSlash(path[:at]), accessReadControl|fileListFolder)
	if err != nil {
		return withoutPath(err)
	}
	defer syscall.CloseHandle(parent)
	above, err := handleAccess(parent)
	if err != nil {
		return err
	}
	folder, err := openInside(parent, path[at+1:], accessReadControl|accessWriteList|accessWriteOwner|fileListFolder)
	if err != nil {
		return withoutPath(err)
	}
	defer syscall.CloseHandle(folder)
	if opened, err := lookAtHandle(folder); err != nil || !opened.folder || opened.link {
		return errors.New("it is a link, or not a folder")
	}
	now, err := handleAccess(folder)
	if err != nil {
		return err
	}
	wanted := accessList{entries: inOrder(append(slices.Clone(own), above.below(true)...))}
	if !now.protected && !now.open && slices.Equal(now.entries, wanted.entries) {
		return nil
	}
	return unlessHeldUp(heldUpLimit, func() error {
		if err := setHandleAccess(folder, wanted); err != nil {
			return err
		}
		(&accessWalk{}).inside(folder, wanted, "")
		return nil
	})
}

// readyHome is readyFolder for the home folder of an account.
func readyHome(path string, id securityID) error { return readyFolder(path, markedEntries(id)...) }
