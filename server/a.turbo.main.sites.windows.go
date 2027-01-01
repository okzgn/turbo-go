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

// The permissions of each site (a.turbo.main.sites.users.go), on Windows. The administrator process sets them all
// (a.turbo.main.root.sites.windows.go), as someone may have moved there something that Turbo's account can't even read;
// this one looks at whether they are right.

import (
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"turbo/customNetHttp"
)

// right says whether an @ has the permissions of its site. They are the last ones set: then, what it has inside too.
func (access *siteAccess) right(public string, _ fs.FileInfo) bool {
	list, err := fileAccess(filepath.FromSlash(public))
	return err == nil && !list.open && list.has(publicEntries(ownID().withNumber(access.account.ID), writableFolders(access.writable))...) && !slices.ContainsFunc(list.entries, accessEntry.forMany)
}

// realFolder is a folder as the disk has it, without links.
func realFolder(folder string) (string, error) {
	handle, err := openFolderPath(filepath.FromSlash(folder), 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(handle)
	return finalPath(handle)
}

// passwordAdvice is what the panel adds when it gives an account a password.
const passwordAdvice = ". The account can be used on this machine with it, as runas does"

func sameName(a string, b string) bool { return strings.EqualFold(a, b) }

// setSiteAccess has a site with its user and its permissions, which are always set here.
func setSiteAccess(dir string, site string, writable string, _ bool) (access siteAccess, err error) {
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
	return access, access.setPermissions(site, public, false)
}

// setPermissions sets those of an @, or of the upload that is to replace it, for access.writable. In an upload, the
// folders of the "D" that it doesn't bring are made.
func (access *siteAccess) setPermissions(site string, folder string, upload bool) error {
	writable := writableFolders(access.writable)
	for _, wanted := range writable {
		if wanted == wholePublicFolder {
			continue
		}
		if upload {
			if err := os.MkdirAll(folder+"/"+wanted, 0o700); err != nil {
				slog.Warn("A folder in which a site can write can't be made in its upload", "site", site, "folder", wanted, "error", err)
			}
		} else if !dirExists(folder + "/" + wanted) {
			slog.Warn("A folder in which a site can write isn't in its @: once it is, it gets its permissions in 30 s", "site", site, "folder", wanted)
		}
	}
	answer, err := rootProcess.ask(rootRequest{Do: "give", Site: site, Folder: folder, Writable: writable})
	if err != nil {
		return err
	}
	if answer.Left > 0 {
		slog.Warn("The permissions of some of what a site has can't be set, and stay as they are", "site", site, "how much", answer.Left, "some of it", answer.Example)
	}
	if !access.right(folder, nil) {
		return errors.New("something changes the permissions of its @")
	}
	return nil
}

// giveUnreadable has the permissions of a site set again, by its @, as Turbo can't read something of it: what is moved
// there from another folder of the same disk keeps the ones that it had. Once a minute at most.
func giveUnreadable(public string) {
	site, isSite := strings.CutPrefix(public, sitesDir.Get())
	site, isPublic := strings.CutSuffix(site, "/"+publicDirName)
	if !isSite || !isPublic || !sitesHaveUsers() || !logDueOnceAMinute(public+"|given again") {
		return
	}
	slog.Info("Something of a site can't be read, as when it is moved there from another folder: its permissions are set again", "site", site)
	resetSiteAccess(site)
	writable := writableOfSites()[site]
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	accessLocked(sitesDir.Get(), site).start(sitesDir.Get(), site, writable)
}

// writableGiven says whether the folders of a "D" that are there have their permissions: one may have been made by hand.
// With all of the @, keptFileName has to be there too: without it, the user of the site could empty the @.
func writableGiven(public string, writable string) bool {
	folders := writableFolders(writable)
	if slices.Contains(folders, wholePublicFolder) {
		if _, err := os.Lstat(public + "/" + keptFileName); err != nil {
			return false
		}
	}
	return !slices.ContainsFunc(folders, func(folder string) bool {
		if folder == wholePublicFolder || inFolders(folder, slices.DeleteFunc(slices.Clone(folders), func(other string) bool { return other == folder })) {
			return false
		}
		if info, err := os.Lstat(public + "/" + folder); err != nil || !info.IsDir() {
			return false
		}
		list, err := fileAccess(filepath.FromSlash(public + "/" + folder))
		return err == nil && !list.has(ownersBelow)
	})
}

// ownID is the account of this process: that of the web process.
var ownID = sync.OnceValue(func() securityID {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer token.Close()
	info, err := token.GetTokenUser()
	if err != nil {
		return ""
	}
	return copySecurityID(info.User.Sid)
})

var ownName = sync.OnceValue(func() string {
	name, _, _ := accountName(ownID())
	return name
})

// sitesDirWithoutUsers is why the sites of another sites directory couldn't have users, if those of this one do, or "".
func sitesDirWithoutUsers(dir string) string {
	if !sitesHaveUsers() {
		return ""
	}
	list, err := fileAccess(filepath.FromSlash(dir))
	if errors.Is(err, fs.ErrNotExist) || err == nil && list.givenTo(ownID()) {
		return ""
	}
	return "That one isn't for " + ownName() + ", the user of Turbo, and the scripts of its sites couldn't be isolated. To give it, as administrator: " + grantOrder(ownName(), dir)
}

// removeTree is os.RemoveAll for a folder that may have something that the user of a site closed to the others.
func removeTree(folder string) error {
	folder = strings.TrimSuffix(folder, "/")
	remove := func() error { return unlessScriptsHoldUp(heldUpLimit, func() error { return os.RemoveAll(folder) }) }
	err := remove()
	if err == nil || !sitesHaveUsers() {
		return err
	}
	for try := 1; ; try++ {
		_, takeErr := rootProcess.ask(rootRequest{Do: "take", Folder: folder})
		if err = remove(); err == nil {
			return nil
		}
		if try == 3 || takeErr != nil {
			return errors.Join(err, takeErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// keepSitesClosed does nothing: the administrator process has already done it with the sites directory (rootServer.takeDir).
func keepSitesClosed(string) {}

// closeSecrets does nothing: what is put in the sites directory has the permissions of its folder, which the users of the
// sites can't read.
func closeSecrets(string) {}

// programClosedTo says what keeps the user of a site from running the program of a preprocessor, with the order that
// solves it, or "". What this account can't run, neither can they. A folder next to the sites is opened to them with the
// first program (rootServer.openProgramFolder).
func programClosedTo(_ string, executable string) string {
	if !sitesHaveUsers() {
		return ""
	}
	program, err := filepath.Abs(executable)
	if err != nil {
		return ""
	}
	file, err := os.Open(program) // #nosec G304 -- the program that the administrator of the panel chose, only to see whether it can be read
	if err == nil {
		_ = file.Close()
	}
	if !errors.Is(err, fs.ErrPermission) {
		return ""
	}
	return ". The user of the site can't run that program. To let it, as administrator: " + readOrder(filepath.Dir(program))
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
	answer, err := rootProcess.ask(rootRequest{Do: "whose", From: request.RemoteAddr, To: server.String()})
	if err != nil {
		slog.Error("The system doesn't say who opened a connection to the panel, which could be a script: the default password isn't accepted. Set another with TURBO_PASSWORD", "error", err)
		return true
	}
	return answer.Script
}
