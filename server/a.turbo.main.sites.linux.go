//go:build linux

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

// The permissions of each site (a.turbo.main.sites.users.go), on Linux. The web process owns the sites, so it sets them;
// whose each thing is, only the root process can change (a.turbo.main.root.sites.linux.go). Only Turbo and the user of
// the site, which is its group, can enter its @. What it has inside can keep the usual permissions, and the folders of
// its "D" are its user's.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"turbo/customNetHttp"
)

// maxAccessRounds is how many times the permissions of a site are gone through before giving up, for now: something
// keeps changing them.
const maxAccessRounds = 5

// right says whether the owner, the group and the permissions of an @ are those of its site.
func (access *siteAccess) right(_ string, info fs.FileInfo) bool {
	status, ok := sysStat(info)
	switch {
	case !ok:
		return false
	case access.foreign != "":
		return strconv.FormatUint(uint64(status.Uid), 10) == access.foreign
	default:
		return status.Uid == ownNumber() && status.Gid == access.account.ID && info.Mode().Perm() == publicPermissions(access.writable)
	}
}

// realFolder is a folder as the disk has it, without links.
func realFolder(folder string) (string, error) { return filepath.EvalSymlinks(folder) }

func sameName(a string, b string) bool { return a == b }

// passwordAdvice is what the panel adds when it gives an account a password.
const passwordAdvice = ". The account can sign in to this machine with it, also over SSH if the server takes passwords: \"DenyUsers " + siteUserPrefix + "*\" in sshd_config prevents it"

func ownNumber() uint32 { return uint32(os.Geteuid()) } // #nosec G115 -- the number of a user

// publicPermissions are those of the @ of a site: the user of the site is its group.
func publicPermissions(writable string) fs.FileMode {
	if slices.Contains(writableFolders(writable), wholePublicFolder) {
		return 0o770
	}
	return 0o750
}

// setSiteAccess has a site with its user and its permissions, which it sets again, though they seem right, if again.
func setSiteAccess(dir string, site string, writable string, again bool) (access siteAccess, err error) {
	public := dir + site + "/" + publicDirName
	if through := sharedPublicFolder(dir, site); through != "" {
		slog.Warn("The @ of two sites is the same folder, or one is inside the other: they have the same user", "site", site, "the user is that of", through)
		return siteAccess{through: through}, nil
	}
	answer, err := rootProcess.ask(rootRequest{Do: "user", Site: site, Folder: public})
	if err != nil {
		return access, err
	}
	access = siteAccess{account: siteUser{Name: answer.User, ID: answer.Number}, password: answer.Password, owner: answer.Of, writable: writable, set: true}
	keepSiteFolderClosed(dir, site)
	info, err := os.Stat(public)
	if err != nil {
		return access, err
	}
	if status, ok := sysStat(info); ok && status.Uid != ownNumber() {
		access.foreign = strconv.FormatUint(uint64(status.Uid), 10)
		slog.Warn("The @ of a site belongs to someone else, and stays as it is: its scripts read what everyone can, and so do those of the other sites. To give it to Turbo: sudo chown -R "+ownName()+": "+dir+site, "site", site, "its user", answer.User)
		return access, nil
	}
	if folder := closedAbove(public, access.account.systemUser()); folder != "" && !strings.HasPrefix(dir, putSlash(folder)) { // Those above dir, keepSitesClosed says
		slog.Warn("The user of a site can't go through a folder that leads to its @: its scripts will fail. To let it: sudo chmod o+x "+folder, "site", site, "user", answer.User)
	}
	if !again && access.right(public, info) && answer.Known && answer.Given == writable && writableGiven(public, writable) {
		return access, nil
	}
	return access, access.setPermissions(site, public, false)
}

// setPermissions sets those of an @, or of the upload that is to replace it, for access.writable. In an upload, the
// folders of the "D" that it doesn't bring are made.
func (access *siteAccess) setPermissions(site string, folder string, upload bool) error {
	inside, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer inside.Close()
	// First: from here on, no one else enters. Nor its group while it isn't the user of the site: it may be that of
	// another one, until "give" sets it
	mode := publicPermissions(access.writable)
	closed := mode
	if info, err := inside.Stat("."); err != nil {
		return err
	} else if status, ok := sysStat(info); ok && status.Gid != access.account.ID {
		closed = 0o700
	}
	if err := inside.Chmod(".", closed); err != nil {
		return err
	}
	writable := writableFolders(access.writable)
	for _, wanted := range writable {
		if wanted == wholePublicFolder {
			continue
		}
		if upload {
			if err := inside.MkdirAll(wanted, 0o755); err != nil {
				slog.Warn("A folder in which a site can write can't be made in its upload", "site", site, "folder", wanted, "error", err)
			}
		} else if info, err := inside.Stat(wanted); err != nil || !info.IsDir() {
			slog.Warn("A folder in which a site can write isn't in its @: once it is, it gets its permissions in 30 s", "site", site, "folder", wanted)
		}
	}
	for range maxAccessRounds {
		_ = usualPermissions(inside)
		answer, err := rootProcess.ask(rootRequest{Do: "give", Site: site, Folder: folder, Writable: writable})
		if err != nil {
			return err
		}
		if answer.Changed > 0 { // Turbo's now, with the permissions that the user of a site gave it
			continue
		}
		if answer.Left > 0 {
			slog.Warn("Some of what a site has belongs to someone else, and stays as it is. To give it to Turbo: sudo chown -R "+ownName()+": "+folder, "site", site, "how much", answer.Left, "some of it", answer.Example)
		}
		if closed != mode {
			if err := inside.Chmod(".", mode); err != nil {
				return err
			}
		}
		if info, err := inside.Stat("."); err != nil {
			return err
		} else if !access.right(folder, info) {
			return errors.New("the disk doesn't keep whose its @ is")
		}
		return nil
	}
	return errors.New("something keeps changing whose its files are")
}

// usualPermissions gives what is Turbo's in a folder the permissions with which everyone who can enter the @ reads it,
// and only its owner changes it. It returns errTooDeep if it can't see it all.
func usualPermissions(inside *os.Root) error {
	own := ownNumber()
	walk := &folderWalk{see: func(folder *os.Root, name string, _ string, info fs.FileInfo) bool {
		if status, ok := sysStat(info); !ok || status.Uid != own || !info.IsDir() && !info.Mode().IsRegular() {
			return true
		}
		wanted := fs.FileMode(0o644)
		if info.IsDir() || info.Mode()&0o100 != 0 {
			wanted = 0o755
		}
		if info.Mode()&^fs.ModeDir != wanted {
			_ = folder.Chmod(name, wanted) // Before a folder is listed: without permission to read it, it couldn't be
		}
		return true
	}}
	walk.inside(inside, "")
	return walk.failure
}

// writableGiven says whether the folders of a "D" that are there are no longer Turbo's: one may have been made by hand.
func writableGiven(public string, writable string) bool {
	folders := writableFolders(writable)
	return !slices.ContainsFunc(folders, func(folder string) bool {
		if folder == wholePublicFolder || inFolders(folder, slices.DeleteFunc(slices.Clone(folders), func(other string) bool { return other == folder })) {
			return false
		}
		info, err := os.Lstat(public + "/" + folder)
		status, ok := sysStat(info)
		return err == nil && ok && info.IsDir() && status.Uid == ownNumber()
	})
}

var ownName = sync.OnceValue(func() string {
	number := strconv.Itoa(os.Geteuid())
	if account, err := user.LookupId(number); err == nil {
		return account.Username
	}
	return number
})

// sitesDirWithoutUsers is why the sites of another sites directory couldn't have users, if those of this one do, or "".
func sitesDirWithoutUsers(dir string) string {
	if !sitesHaveUsers() {
		return ""
	}
	if info, err := os.Stat(dir); err == nil {
		if status, ok := sysStat(info); ok && status.Uid != ownNumber() {
			return "That one belongs to someone else, and the scripts of its sites couldn't be isolated. To give it to Turbo: sudo chown -R " + ownName() + ": " + dir
		}
	}
	return ""
}

// removeTree is os.RemoveAll for a folder that may have things of the users of the sites: they are Turbo's again before
// they are deleted. A script still running may be adding more.
func removeTree(folder string) error {
	folder = strings.TrimSuffix(folder, "/")
	if info, err := os.Lstat(folder); err != nil || !info.IsDir() || !sitesHaveUsers() {
		return os.RemoveAll(folder)
	}
	for try := 1; ; try++ {
		_ = os.Chmod(folder, 0o700) // #nosec G302 -- a folder: only its owner enters
		_, takeErr := rootProcess.ask(rootRequest{Do: "take", Folder: folder})
		if inside, err := os.OpenRoot(folder); err == nil {
			err = usualPermissions(inside)
			_ = inside.Close()
			if errors.Is(err, errTooDeep) { // Only a script makes them, to leave Turbo busy
				return errors.New(err.Error() + ". To delete it: sudo rm -rf " + folder)
			}
		}
		err := os.RemoveAll(folder)
		if err == nil {
			return nil
		}
		if try == 3 || takeErr != nil {
			return errors.Join(err, takeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- What is around the sites

// giveUnreadable does nothing: what Turbo can't read is someone else's, and stays as it is.
func giveUnreadable(string) {}

// keepSitesClosed leaves the sites directory so that the users of the sites can go through it, but not list it nor read
// what Turbo has there, and says what else they could read.
func keepSitesClosed(dir string) {
	closeOwn(dir, 0o711)
	if folder := closedAbove(dir, systemUser{uid: highestSiteNumber, gid: highestSiteNumber}); folder != "" {
		slog.Warn("The users of the sites can't go through a folder above the sites directory: their scripts will fail. To let them: sudo chmod o+x "+folder, "directory", dir)
	}
	closeSecrets(dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var readable []string
	sites := writableOfSites()
	isSite := func(folder string) bool { // An active one: a copy, or one that isn't, is like any other folder
		_, active := sites[folder]
		return active
	}
	note := func(path string, entry fs.DirEntry) {
		if public, err := os.Lstat(dir + path + "/" + publicDirName); err == nil && public.IsDir() && public.Mode().Perm()&0o005 == 0 {
			return // That of a site, closed already: what it has is what matters
		}
		if info, err := entry.Info(); err == nil && info.Mode()&fs.ModeSymlink == 0 && info.Mode().Perm()&0o004 != 0 {
			readable = append(readable, dir+path)
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == devGUIDirName || name == "lost+found" || strings.HasPrefix(name, deletedFolderMark) ||
			name == certificatesDirName || name == panelCertDirName || !entry.IsDir() && strings.HasPrefix(name, "turbo."): // closeSecrets
		case !entry.IsDir():
			note(name, entry)
		default:
			inside, _ := os.ReadDir(dir + name)
			site := isSite(name)
			var others []fs.DirEntry
			for _, other := range inside {
				switch path := name + "/" + other.Name(); {
				case siteFolderEntry(other.Name()):
				case other.IsDir() && isSite(path):
					site = true
				default:
					others = append(others, other)
				}
			}
			if !site {
				note(name, entry)
				continue
			}
			for _, other := range others {
				note(name+"/"+other.Name(), other)
			}
		}
	}
	if len(readable) > 0 {
		slog.Warn("Next to the sites there are things of yours that their scripts can read. Put them elsewhere, or close them: sudo chmod o-rwx <each one>", "how many", len(readable), "some of them", strings.Join(readable[:min(len(readable), 5)], ", "))
	}
}

// keepSiteFolderClosed does the same with the folder of a site, and that of its domain.
func keepSiteFolderClosed(dir string, site string) {
	domain, _, _ := strings.Cut(site, "/")
	closeOwn(dir+domain, 0o711)
	closeOwn(dir+site, 0o711)
	closeKeys(dir+site, 0)
}

// closeSecrets keeps the users of the sites from reading the settings, the certificates and the private keys that are in
// the sites directory, also those put there by hand since the last time: reviewSites does it every 30 s.
func closeSecrets(dir string) {
	if startDir != dir {
		closeOwn(startDir+configFileName, 0o600)
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		switch name := entry.Name(); {
		case name == certificatesDirName || name == panelCertDirName:
			closeOwn(dir+name, 0o700)
		case privateKey(entry):
			closeOwn(dir+name, 0o600)
		case !entry.IsDir() && strings.HasPrefix(name, "turbo."):
			permissions := fs.FileMode(0o600)
			if info, err := entry.Info(); err == nil {
				permissions |= info.Mode().Perm() & 0o100 // A script of yours with such a name stays one
			}
			closeOwn(dir+name, permissions)
		case entry.IsDir() || entry.Type()&fs.ModeSymlink != 0: // A domain, and its subdomains
			closeKeys(dir+name, 1)
		}
	}
}

// privateKey says whether a file is a private key by its name: also one that someone keeps with another number, as
// Certbot does (privkey1.pem), or with something after it (privkey.pem.old).
func privateKey(entry fs.DirEntry) bool {
	return strings.HasPrefix(entry.Name(), strings.TrimSuffix(keyFileName, ".pem")) && entry.Type().IsRegular()
}

// closeKeys closes the private keys of a folder, and of the folders in it down to depth.
func closeKeys(folder string, depth int) {
	entries, _ := os.ReadDir(folder)
	for _, entry := range entries {
		switch name := entry.Name(); {
		case privateKey(entry):
			closeOwn(folder+"/"+name, 0o600)
		case depth > 0 && entry.IsDir() && !siteFolderEntry(name):
			closeKeys(folder+"/"+name, depth-1)
		}
	}
}

// readableSecrets are the secrets of someone else's that the users of the sites can read, once said.
var readableSecrets sync.Map

// closeOwn gives something of Turbo's its permissions. Of someone else's, which it can't change, it says once that the
// users of the sites can read it, if it has a secret.
func closeOwn(path string, permissions fs.FileMode) {
	path = strings.TrimSuffix(path, "/")
	info, err := os.Lstat(path)
	status, ok := sysStat(info)
	if err != nil || !ok || info.Mode()&fs.ModeSymlink != 0 {
		return
	}
	switch {
	case status.Uid != ownNumber():
		if permissions&0o077 == 0 && info.Mode().Perm()&0o007 != 0 {
			if _, said := readableSecrets.LoadOrStore(path, true); !said {
				slog.Warn("Settings or keys of "+serverName+" belong to someone else, and the scripts of the sites can read them. To close them: sudo chown -R "+ownName()+": "+path+" && sudo chmod -R o-rwx "+path, "path", path)
			}
			return
		}
	case info.Mode().Perm() != permissions:
		if err := os.Chmod(path, permissions); err != nil {
			slog.Warn("The permissions of something of Turbo's can't be set", "path", path, "error", err)
		}
	}
	readableSecrets.Delete(path)
}

// closedAbove is the first folder above path, as the disk has it, that an account can't go through, or "".
func closedAbove(path string, account systemUser) string {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	closed := ""
	for folder := filepath.Dir(path); ; folder = filepath.Dir(folder) {
		if info, err := os.Stat(folder); err == nil && !account.can(info, 0o1) {
			closed = folder
		}
		if folder == filepath.Dir(folder) {
			return closed
		}
	}
}

// ---------------------------------------------------------------- Programs and connections

// orderToReach is empty: which folder is closed to the web process, only root sees.
func orderToReach(string) string { return "" }

// programClosedTo says what keeps the user of a site from running the program of a preprocessor, with the order that
// solves it, or "".
func programClosedTo(site string, executable string) string {
	if !sitesHaveUsers() {
		return ""
	}
	answer, err := rootProcess.ask(rootRequest{Do: "user", Site: site})
	if err != nil {
		return ""
	}
	account := systemUser{name: answer.User, uid: answer.Number, gid: answer.Number}
	program, err := filepath.Abs(executable)
	if err == nil {
		program, err = filepath.EvalSymlinks(program)
	}
	if err != nil {
		return ""
	}
	if folder := closedAbove(program, account); folder != "" {
		return ". The user of the site can't go through the folder " + folder + ", where the program is. To let it: sudo chmod o+x " + folder
	}
	if info, err := os.Stat(program); err == nil && !account.can(info, 0o1) {
		return ". The user of the site can't run that program. To let it: sudo chmod o+rx " + program
	}
	return ""
}

// openedByScript says whether the user of a site opened the connection of a request that comes from this machine. If
// the system doesn't say who did, it is taken for one.
func openedByScript(request *customNetHttp.Request) bool {
	if !sitesHaveUsers() {
		return false // A script is Turbo's own user then, and can do as much without the panel
	}
	server, _ := request.Context().Value(customNetHttp.LocalAddrContextKey).(net.Addr)
	if server == nil {
		return true
	}
	number, err := connectionUser(request.RemoteAddr, server.String())
	if err != nil {
		slog.Error("The system doesn't say who opened a connection to the panel, which could be a script: the default password isn't accepted. Set another with TURBO_PASSWORD", "error", err)
		return true
	}
	if number == ownNumber() || number == 0 { // root, and an account that isn't known yet has a 0 below
		return false
	}
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	for _, access := range siteAccesses.sites {
		if access.account.ID == number {
			return true
		}
	}
	if !siteNumber(number) {
		return false
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(number), 10))
	return err != nil || strings.HasPrefix(account.Username, siteUserPrefix)
}

// connectionUser is the user of the program that opened a TCP connection from an address of this machine to another.
func connectionUser(from string, to string) (uint32, error) {
	client, err := netip.ParseAddrPort(from)
	if err != nil {
		return 0, err
	}
	server, err := netip.ParseAddrPort(to)
	if err != nil {
		return 0, err
	}
	same := func(text string, wanted netip.AddrPort) bool {
		address, err := procAddress(text)
		return err == nil && address.Port() == wanted.Port() && address.Addr().Unmap() == wanted.Addr().Unmap().WithZone("")
	}
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		file, err := os.Open(table) // #nosec G304 -- one of the two above
		if err != nil {
			continue
		}
		lines := bufio.NewScanner(file)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) > 7 && same(fields[1], client) && same(fields[2], server) {
				_ = file.Close()
				number, err := strconv.ParseUint(fields[7], 10, 32)
				return uint32(number), err
			}
		}
		_ = file.Close()
	}
	return 0, errors.New("the connection isn't in /proc/net/tcp")
}

// procAddress reads an address of /proc/net/tcp (proc(5)): each 32 bits of the IP as this machine keeps them, and the
// port.
func procAddress(text string) (netip.AddrPort, error) {
	ip, port, _ := strings.Cut(text, ":")
	bytes, err := hex.DecodeString(ip)
	if err != nil || len(bytes)%4 != 0 {
		return netip.AddrPort{}, errors.New("not an address")
	}
	for i := 0; i < len(bytes); i += 4 {
		binary.NativeEndian.PutUint32(bytes[i:], binary.BigEndian.Uint32(bytes[i:]))
	}
	address, ok := netip.AddrFromSlice(bytes)
	number, err := strconv.ParseUint(port, 16, 16)
	if err != nil || !ok {
		return netip.AddrPort{}, errors.New("not an address")
	}
	return netip.AddrPortFrom(address, uint16(number)), nil
}

// siteFolderEntry says whether Turbo makes something with that name in the folder of a site.
func siteFolderEntry(name string) bool {
	return strings.HasPrefix(name, publicDirName) || strings.HasPrefix(name, certFileName) || strings.HasPrefix(name, keyFileName) || strings.HasPrefix(name, deletedFolderMark)
}
