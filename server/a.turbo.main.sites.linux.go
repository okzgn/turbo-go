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

// The user and the permissions of each site, in the web process. It owns the sites, so it sets the permissions; whose
// each thing is, only the root process can change (a.turbo.main.root.sites.linux.go).
//
// Everything rests on the @ of a site: only Turbo and the user of the site can enter it. What it has inside can keep the
// usual permissions, and the site can read it but not change it, except in the folders of its "D", which are its user's.
// They are set in the background. Until they are, or if someone changes those of the @, the scripts of the site wait.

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

// siteAccess is what is known of the user and the permissions of a site.
type siteAccess struct {
	account  systemUser // Its number is 0 until the root process says it
	owner    string     // The site that it is the user of: this one or, for a subdomain, the one above
	writable string     // The "D" that the permissions were set for
	set      bool       // They were
	setting  bool       // They are being, or wait for their turn
	problem  string     // Why they couldn't be. They are tried again with the next review, and not with each request
	foreign  bool       // The @ is someone else's, foreignOwner's, and stays as it is
	through  string     // The site whose user runs the scripts of this one, as its @ is the same folder, or has this one's inside

	foreignOwner uint32
}

// siteAccesses are those of the active sites, by folder ("example.com/shop"), in the sites directory dir.
var siteAccesses = struct {
	sync.Mutex
	dir   string
	sites map[string]*siteAccess
}{sites: map[string]*siteAccess{}}

// accessTurns has a place for each site whose permissions may be set at once.
var accessTurns = make(chan struct{}, 4)

// maxAccessRounds is how many times the permissions of a site are gone through before giving up, for now: something
// keeps changing them.
const maxAccessRounds = 5

// sitesHaveUsers says whether each site has its user: with a root process that can give them.
func sitesHaveUsers() bool { return rootProcess != nil && isolation().notice == "" }

// siteScripts is what runs the scripts of a site, which user, and whether they can run yet. "" is Turbo's own user.
func siteScripts(site string, writable string) (start scriptStarter, account string, ready bool) {
	if !sitesHaveUsers() {
		return nil, "", true
	}
	account, site, ready = readySite(site, writable)
	if !ready {
		return nil, "", false
	}
	root := rootProcess
	return func(program customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error) {
		return root.run(site, program)
	}, account, true
}

// readySite looks at the @ of a site: if its permissions are those of its user, it returns the number of that user, and
// the site to start its programs for. If not, they are set in the background.
func readySite(site string, writable string) (account string, runSite string, ready bool) {
	dir := sitesDir.Get()
	info, err := os.Stat(dir + site + "/" + publicDirName)
	if err != nil { // An upload may be replacing it
		return "", "", false
	}
	siteAccesses.Lock()
	access := accessLocked(dir, site)
	through := access.through
	if through == "" {
		defer siteAccesses.Unlock()
		if access.set && access.writable == writable && access.right(info) {
			return strconv.FormatUint(uint64(access.account.uid), 10), site, true
		}
		if access.problem == "" {
			access.start(dir, site, writable)
		}
		return "", "", false
	}
	siteAccesses.Unlock()
	return readySite(through, writableOfSites()[through]) // Which isn't through another one
}

// writableOfSites is the "D" of each active site, by its folder: "example.com", or "example.com/shop".
func writableOfSites() map[string]string {
	sites := map[string]string{}
	withReadLock(func() {
		for domain, subdomains := range sitesMap {
			for subdomain := range subdomains {
				sites[strings.TrimSuffix(siteFolder(domain, subdomain), "/")] = settingsOf(joinedSite(subdomain, domain)).writable
			}
		}
	})
	return sites
}

// accessLocked is what is known of a site. Callers hold siteAccesses.
func accessLocked(dir string, site string) *siteAccess {
	if siteAccesses.dir != dir {
		siteAccesses.dir, siteAccesses.sites = dir, map[string]*siteAccess{}
	}
	access := siteAccesses.sites[site]
	if access == nil {
		access = &siteAccess{}
		siteAccesses.sites[site] = access
	}
	return access
}

// right says whether the owner, the group and the permissions of an @ are those of its site.
func (access *siteAccess) right(info fs.FileInfo) bool {
	status, ok := sysStat(info)
	switch {
	case !ok:
		return false
	case access.foreign:
		return status.Uid == access.foreignOwner
	default:
		return status.Uid == ownNumber() && status.Gid == access.account.gid && info.Mode().Perm() == publicPermissions(access.writable)
	}
}

func ownNumber() uint32 { return uint32(os.Geteuid()) } // #nosec G115 -- the number of a user

// publicPermissions are those of the @ of a site: the user of the site is its group.
func publicPermissions(writable string) fs.FileMode {
	if slices.Contains(writableFolders(writable), wholePublicFolder) {
		return 0o770
	}
	return 0o750
}

// start sets the permissions of a site in the background, if that isn't being done. Callers hold siteAccesses.
func (access *siteAccess) start(dir string, site string, writable string) {
	if access.setting {
		return
	}
	access.setting = true
	go func() {
		accessTurns <- struct{}{}
		defer func() { <-accessTurns }()
		found, err := setSiteAccess(dir, site, writable)
		siteAccesses.Lock()
		defer siteAccesses.Unlock()
		before := access.problem
		if err != nil {
			found = siteAccess{problem: err.Error()}
		}
		*access = found
		if err != nil && found.problem != before {
			slog.Error("The user of a site, or its permissions, can't be set: its scripts aren't run. It is tried again every 30 s", "site", site, "error", err)
		}
	}()
}

// setSiteAccess has a site with its user and its permissions.
func setSiteAccess(dir string, site string, writable string) (access siteAccess, err error) {
	public := dir + site + "/" + publicDirName
	if through := sharedPublicFolder(dir, site); through != "" {
		slog.Warn("The @ of two sites is the same folder, or one is inside the other: they have the same user", "site", site, "the user is that of", through)
		return siteAccess{through: through}, nil
	}
	answer, err := rootProcess.ask(rootRequest{Do: "user", Site: site, Folder: public})
	if err != nil {
		return access, err
	}
	access = siteAccess{account: systemUser{name: answer.User, uid: answer.Number, gid: answer.Number}, owner: answer.Of, writable: writable, set: true}
	keepSiteFolderClosed(dir, site)
	info, err := os.Stat(public)
	if err != nil {
		return access, err
	}
	if status, ok := sysStat(info); ok && status.Uid != ownNumber() {
		access.foreign, access.foreignOwner = true, status.Uid
		slog.Warn("The @ of a site belongs to someone else, and stays as it is: its scripts read what everyone can, and so do those of the other sites. To give it to Turbo: sudo chown -R "+ownName()+": "+dir+site, "site", site, "its user", answer.User)
		return access, nil
	}
	if folder := closedAbove(public, access.account); folder != "" && !strings.HasPrefix(dir, putSlash(folder)) { // Those above dir, keepSitesClosed says
		slog.Warn("The user of a site can't go through a folder that leads to its @: its scripts will fail. To let it: sudo chmod o+x "+folder, "site", site, "user", answer.User)
	}
	if access.right(info) && answer.Known && answer.Given == writable && writableGiven(public, writable) {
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
	if err := inside.Chmod(".", publicPermissions(access.writable)); err != nil { // First: from here on, no one else enters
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
		usualPermissions(inside)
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
		if info, err := inside.Stat("."); err != nil {
			return err
		} else if !access.right(info) {
			return errors.New("the disk doesn't keep whose its @ is")
		}
		return nil
	}
	return errors.New("something keeps changing whose its files are")
}

// inFolders says whether a path is one of folders, or is in one of them. "/" has everything.
func inFolders(path string, folders []string) bool {
	return slices.ContainsFunc(folders, func(folder string) bool {
		return folder == wholePublicFolder || path == folder || strings.HasPrefix(path, folder+"/")
	})
}

// usualPermissions gives what is Turbo's in a folder the permissions with which everyone who can enter the @ reads it,
// and only its owner changes it.
func usualPermissions(inside *os.Root) {
	own := ownNumber()
	_ = fs.WalkDir(inside.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if path == "." || err != nil || !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		info, err := inside.Lstat(path)
		if status, ok := sysStat(info); err != nil || !ok || status.Uid != own {
			return nil
		}
		wanted := fs.FileMode(0o644)
		if info.IsDir() || info.Mode()&0o100 != 0 {
			wanted = 0o755
		}
		if info.Mode()&^fs.ModeDir != wanted {
			_ = inside.Chmod(path, wanted) // Before a folder is listed: without permission to read it, it couldn't be
		}
		return nil
	})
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

// sharedPublicFolder is the site whose user runs the scripts of site, or "": the @ of one of them is a link, or its
// folder is, and it is that of the other or is inside it.
func sharedPublicFolder(dir string, site string) string {
	real := func(site string) (folder string, linked bool) {
		folder, err := filepath.EvalSymlinks(dir + site + "/" + publicDirName)
		if err != nil {
			return "", false
		}
		base, err := filepath.EvalSymlinks(dir)
		return folder, err != nil || folder != base+"/"+site+"/"+publicDirName
	}
	folder, linked := real(site)
	if !linked {
		return ""
	}
	best, bestFolder, bestLinked := site, folder, true
	for other := range writableOfSites() {
		theirs, linked := real(other)
		if other == site || theirs == "" || folder != theirs && !strings.HasPrefix(folder, theirs+"/") {
			continue
		}
		switch {
		case len(theirs) != len(bestFolder): // The outer one: both are above folder
			if len(theirs) > len(bestFolder) {
				continue
			}
		case linked != bestLinked:
			if linked {
				continue
			}
		case other > best:
			continue
		}
		best, bestFolder, bestLinked = other, theirs, linked
	}
	if best == site {
		return ""
	}
	return best
}

var ownName = sync.OnceValue(func() string {
	number := strconv.Itoa(os.Geteuid())
	if account, err := user.LookupId(number); err == nil {
		return account.Username
	}
	return number
})

// reviewSites looks at the permissions of every site, at the start and every 30 seconds, and sets what isn't right: a
// site may be new, or someone may have changed them by hand.
func reviewSites() {
	if !sitesHaveUsers() {
		return
	}
	dir, sites := sitesDir.Get(), writableOfSites()
	for site, writable := range sites {
		public := dir + site + "/" + publicDirName
		info, err := os.Stat(public)
		if err != nil {
			continue // An upload is replacing it, or the site has gone
		}
		given := writableGiven(public, writable)
		siteAccesses.Lock()
		access := accessLocked(dir, site)
		if !access.setting && (access.through != "" || !access.set || access.writable != writable || !access.right(info) || !access.foreign && !given) {
			access.start(dir, site, writable)
		}
		siteAccesses.Unlock()
	}
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	for site, access := range siteAccesses.sites {
		if _, active := sites[site]; !active && !access.setting {
			delete(siteAccesses.sites, site)
		}
	}
}

// sitesDirChanged has the root process take the sites directory in use, once Turbo has started, and says again whether
// its sites have users.
func sitesDirChanged() {
	if rootProcess == nil || isolationInUse.Load() == nil {
		return
	}
	decideIsolation()
	siteAccesses.Lock()
	siteAccesses.sites = map[string]*siteAccess{} // What was asked for meanwhile, of a directory that the root process didn't have
	siteAccesses.Unlock()
	reviewSites()
}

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

// settleSite has a site with its user and its permissions, and waits for them for a while. It returns what the panel
// says if they can't be set, or "".
func settleSite(site string) string {
	if !sitesHaveUsers() {
		return ""
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		dir, writable := sitesDir.Get(), writableOfSites()[site]
		if _, _, ready := readySite(site, writable); ready {
			return ""
		}
		siteAccesses.Lock()
		problem := accessLocked(dir, site).problem
		siteAccesses.Unlock()
		if problem != "" {
			return ", but its scripts won't run for now: its user can't be set (" + problem + ")"
		}
		if time.Now().After(end) {
			return ", but its scripts won't run for now: its user is still being set"
		}
	}
}

// resetSiteAccess has the permissions of a site set again, also if they seem right.
func resetSiteAccess(site string) {
	if !sitesHaveUsers() {
		return
	}
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	access := accessLocked(sitesDir.Get(), site)
	access.set, access.problem = false, ""
}

// permissionsOfUpload sets those of the folder of an upload before it takes the place of the @ of a site. If they can't
// be, the upload goes on, and the scripts of the site wait for them.
func permissionsOfUpload(site string, folder string, writable string) {
	if !sitesHaveUsers() {
		return
	}
	answer, err := rootProcess.ask(rootRequest{Do: "user", Site: site})
	if err == nil {
		access := siteAccess{account: systemUser{name: answer.User, uid: answer.Number, gid: answer.Number}, writable: writable}
		err = access.setPermissions(site, strings.TrimSuffix(folder, "/"), true)
	}
	if err != nil {
		slog.Warn("The permissions of an upload can't be set: the scripts of its site wait until they are", "site", site, "error", err)
	}
}

// endSiteScripts ends what the scripts of a site that was deleted, and of its subdomains, have running.
func endSiteScripts(site string) {
	if !sitesHaveUsers() {
		return
	}
	if _, err := rootProcess.ask(rootRequest{Do: "end", Site: site}); err != nil {
		slog.Warn("What the scripts of a deleted site have running can't be ended", "site", site, "error", err)
	}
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
			usualPermissions(inside)
			_ = inside.Close()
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

// keepSitesClosed leaves the sites directory so that the users of the sites can go through it, but not list it nor read
// what Turbo has there, and says what else they could read.
func keepSitesClosed(dir string) {
	closeOwn(dir, 0o711)
	if folder := closedAbove(dir, systemUser{uid: highestSiteNumber, gid: highestSiteNumber}); folder != "" {
		slog.Warn("The users of the sites can't go through a folder above the sites directory: their scripts will fail. To let them: sudo chmod o+x "+folder, "directory", dir)
	}
	if startDir != dir {
		closeOwn(startDir+configFileName, 0o600)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var readable []string
	sites := writableOfSites()
	isSite := func(folder string) bool {
		if _, active := sites[folder]; active {
			return true
		}
		_, err := os.Lstat(dir + folder + "/" + publicDirName)
		return err == nil
	}
	note := func(path string, entry fs.DirEntry) {
		if info, err := entry.Info(); err == nil && info.Mode()&fs.ModeSymlink == 0 && info.Mode().Perm()&0o004 != 0 {
			readable = append(readable, dir+path)
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == devGUIDirName || name == "lost+found" || strings.HasPrefix(name, deletedFolderMark):
		case name == certificatesDirName || name == panelCertDirName:
			closeOwn(dir+name, 0o700)
		case !entry.IsDir() && strings.HasPrefix(name, "turbo."):
			closeOwn(dir+name, 0o600)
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

// siteFolderEntry says whether Turbo makes something with that name in the folder of a site.
func siteFolderEntry(name string) bool {
	return strings.HasPrefix(name, publicDirName) || strings.HasPrefix(name, certFileName) || strings.HasPrefix(name, keyFileName) || strings.HasPrefix(name, deletedFolderMark)
}

// keepSiteFolderClosed does the same with the folder of a site, and that of its domain.
func keepSiteFolderClosed(dir string, site string) {
	domain, _, _ := strings.Cut(site, "/")
	closeOwn(dir+domain, 0o711)
	closeOwn(dir+site, 0o711)
	entries, _ := os.ReadDir(dir + site)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), keyFileName) && entry.Type().IsRegular() {
			closeOwn(dir+site+"/"+entry.Name(), 0o600)
		}
	}
}

// closeOwn gives something of Turbo's its permissions.
func closeOwn(path string, permissions fs.FileMode) {
	path = strings.TrimSuffix(path, "/")
	info, err := os.Lstat(path)
	if status, ok := sysStat(info); err != nil || !ok || status.Uid != ownNumber() || info.Mode()&fs.ModeSymlink != 0 || info.Mode().Perm() == permissions {
		return
	}
	if err := os.Chmod(path, permissions); err != nil {
		slog.Warn("The permissions of something of Turbo's can't be set", "path", path, "error", err)
	}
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
		if access.account.uid == number {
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
