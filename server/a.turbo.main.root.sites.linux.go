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

// What the root process does for the sites (a.turbo.main.root.sites.go), on Linux: whose their folders are, and their
// programs with the user of each one.

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"turbo/customNetHttp"
)

func (server *rootServer) dirProblem(dir string) string {
	if server.users == nil {
		return "The sites can't have users: " + server.withoutUsers
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "The sites directory can't be used by the root process: " + err.Error()
	}
	if status, ok := sysStat(info); !ok || status.Uid != server.web.uid {
		return "The sites directory doesn't belong to " + server.web.name + ", the user of the web process. To give it: sudo chown -R " + server.web.name + ": " + dir
	}
	if allowed, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err == nil && strings.TrimSpace(string(allowed)) == "0" {
		return "The system lets a user link the files of others (fs.protected_hardlinks=0), as turbo.config. To solve it: sudo sysctl fs.protected_hardlinks=1"
	}
	if !keepsOwners(dir, server.users.first) {
		return "The disk of the sites directory doesn't keep whose its files are, or their permissions"
	}
	return ""
}

// keepsOwners says whether a file of dir stays of who it is given to. Without one to try with, it is taken to: the
// permissions of each site are looked at too.
func keepsOwners(dir string, number uint32) bool {
	inside, err := os.OpenRoot(dir)
	if err != nil {
		return true
	}
	defer inside.Close()
	name := "turbo.owners-" + newSessionToken()[:16]
	file, err := inside.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return true
	}
	defer inside.Remove(name) // #nosec G307 -- empty, and made just now
	defer file.Close()
	if err := inside.Lchown(name, int(number), int(number)); err != nil {
		return false
	}
	info, err := inside.Lstat(name)
	status, ok := sysStat(info)
	return err == nil && ok && status.Uid == number && status.Gid == number && info.Mode().Perm() == 0o600
}

// ---------------------------------------------------------------- Owners

// errTooDeep is why part of a folder isn't seen: no program opens a path that long, and each level has a descriptor open.
var errTooDeep = errors.New("it has folders inside others too deep")

// folderWalk goes through what a folder has, which a script may be changing meanwhile. Each folder is opened from the
// one above, without following links: going to each thing by its path takes longer the deeper it is, and fs.WalkDir
// leaves out the folders whose names aren't UTF-8.
type folderWalk struct {
	// see is told each thing by the open folder that has it, its name there and its path from the first one, a folder
	// before what it has inside. It says whether that is to be seen too.
	see     func(folder *os.Root, name string, path string, info fs.FileInfo) bool
	unseen  int   // Folders that couldn't be seen
	failure error // Why, one of them: errTooDeep, if any is
}

// inside goes through a folder, whose path from the first one is path, "" or ended in "/".
func (walk *folderWalk) inside(folder *os.Root, path string) {
	names, err := namesIn(folder)
	walk.failed(err)
	for _, name := range names {
		info, err := folder.Lstat(name)
		if err != nil || !walk.see(folder, name, path+name, info) || !info.IsDir() {
			continue
		}
		if len(path)+len(name) >= syscall.PathMax {
			walk.failed(errTooDeep)
			continue
		}
		inside, err := openWithoutLinks(folder, name)
		walk.failed(err)
		if err == nil {
			walk.inside(inside, path+name+"/")
			_ = inside.Close()
		}
	}
}

func (walk *folderWalk) failed(err error) {
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return
	}
	if walk.unseen++; walk.failure != errTooDeep {
		walk.failure = err
	}
}

// changeOwner gives to an account what a folder has of those whose numbers whose accepts, but not the folder itself nor
// what skip says, with what it has. It goes on if something disappears. A folder is given before it is listed: once it
// isn't of who had it, nothing else can appear in it. With left, a file that also has a name elsewhere isn't given: it
// may be a copy that someone keeps.
func changeOwner(inside *os.Root, to systemUser, whose func(uint32) bool, skip func(path string) bool, left *leftAlone) (changed int) {
	walk := &folderWalk{see: func(folder *os.Root, name string, path string, info fs.FileInfo) bool {
		if skip != nil && skip(path) {
			return false
		}
		status, ok := sysStat(info)
		switch {
		case !ok || status.Uid == to.uid && status.Gid == to.gid:
		case !whose(status.Uid):
			left.add(path)
		case left != nil && status.Nlink > 1 && !info.IsDir():
			left.add(path + " (it has several hard links)")
		case folder.Lchown(name, int(to.uid), int(to.gid)) == nil:
			changed++
		default:
			left.add(path)
		}
		return true
	}}
	walk.inside(inside, "")
	return changed
}

// openFolder opens a folder of the sites directory, which has to be of the web process's account. It may lead
// elsewhere with a link, but not to the sites directory or above it, nor to a folder of Turbo's in it: the users of the
// sites would get what has their keys and turbo.config.
func (server *rootServer) openFolder(folder string) (*os.Root, error) {
	dir := server.dir.Get()
	if dir == "" || !strings.HasPrefix(filepath.Clean(folder)+"/", dir) {
		return nil, errors.New("it isn't a folder of the sites directory")
	}
	real, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return nil, err
	}
	base, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(putSlash(base), putSlash(real)) {
		return nil, errors.New(folder + " leads to the sites directory, or above it")
	}
	if inside, found := strings.CutPrefix(real, putSlash(base)); found {
		if first, _, _ := strings.Cut(inside, "/"); first == certificatesDirName || first == panelCertDirName || first == devGUIDirName {
			return nil, errors.New(folder + " leads to a folder of " + serverName + "'s")
		}
	}
	disk, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer disk.Close()
	inside, err := openWithoutLinks(disk, strings.TrimPrefix(real, "/")) // What was looked at, and no other
	if err != nil {
		return nil, err
	}
	info, err := inside.Stat(".")
	if status, ok := sysStat(info); err == nil && (!ok || status.Uid != server.web.uid) {
		err = errors.New(folder + " doesn't belong to " + server.web.name)
	}
	if err != nil {
		_ = inside.Close()
		return nil, err
	}
	return inside, nil
}

// give sets the owners of an @, or of the upload that is to replace it: its group is the user of the site, who can
// enter it, and the folders of writable are that user's. The group of the @ goes last: that it is right says that the
// rest is.
//
// Each of those is opened by itself, and not the @: with the @ open, a script could put a link in the place of a folder
// of its own at the right moment, and get another part of the site. For the same reason, one that is inside another
// isn't opened.
func (server *rootServer) give(request rootRequest) (answer rootMessage, err error) {
	account, _, err := server.userOf(request.Site)
	if err != nil {
		return answer, err
	}
	if !publicFolderRequested(server.dir.Get(), request.Site, request.Folder) {
		return answer, errNotPublicFolder
	}
	inside, err := server.openFolder(request.Folder)
	if err != nil {
		return answer, err
	}
	defer inside.Close()
	turbos, left := server.users.turbos(), &leftAlone{}
	answer.Changed = changeOwner(inside, server.web, turbos, func(path string) bool { return inFolders(path, request.Writable) }, nil)
	whose := func(number uint32) bool { return number == server.web.uid || turbos(number) }
	for _, folder := range request.Writable {
		if folder == "/" {
			changeOwner(inside, account.systemUser(), whose, nil, left)
			continue
		}
		if slices.ContainsFunc(request.Writable, func(other string) bool { return other != folder && inFolders(folder, []string{other}) }) {
			continue
		}
		own, err := openWithoutLinks(inside, folder)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				left.add(folder + " (" + err.Error() + ")")
			}
			continue
		}
		info, err := own.Stat(".")
		if status, ok := sysStat(info); err == nil && ok && whose(status.Uid) {
			err = own.Lchown(".", int(account.ID), int(account.ID))
			changeOwner(own, account.systemUser(), whose, nil, left)
		}
		if err != nil {
			left.add(folder + " (" + err.Error() + ")")
		}
		_ = own.Close()
	}
	answer.Left, answer.Example = left.count, left.example
	if err := inside.Lchown(".", int(server.web.uid), int(account.ID)); err != nil {
		return answer, err
	}
	if strings.HasSuffix(request.Folder, "/"+publicDirName) && answer.Changed == 0 { // Otherwise, not the last time (siteAccess.setPermissions)
		if err := server.users.setGiven(request.Folder, strings.Join(request.Writable, ",")); err != nil {
			slog.Error("The list of the users of the sites can't be written", "error", err)
		}
	}
	return answer, nil
}

// take gives the web process's account all that a folder has of the users of the sites.
func (server *rootServer) take(folder string) error {
	if err := server.usable(); err != nil {
		return err
	}
	inside, err := server.openFolder(folder)
	if err != nil {
		return err
	}
	defer inside.Close()
	changeOwner(inside, server.web, server.users.turbos(), nil, nil)
	return nil
}

// openWithoutLinks opens a folder inside another if there is no link on the way to it, also one put there while it is
// opened: each folder is opened from the one above, and has to be the one that was looked at there.
func openWithoutLinks(inside *os.Root, folder string) (*os.Root, error) {
	notFolder := errors.New("it is a link, or not a folder")
	current := inside
	close := func() {
		if current != inside {
			_ = current.Close()
		}
	}
	for name := range strings.SplitSeq(folder, "/") {
		info, err := current.Lstat(name)
		if err == nil && !info.IsDir() {
			err = notFolder
		}
		var next *os.Root
		if err == nil {
			next, err = current.OpenRoot(name) // It follows a link put there meanwhile
		}
		close()
		if err != nil {
			return nil, err
		}
		current = next
		if opened, err := current.Stat("."); err != nil || !os.SameFile(info, opened) {
			close()
			return nil, notFolder
		}
	}
	return current, nil
}

// programFiles are what comes with the request to start a program: its description, its input, its output and its
// standard error.
const programFiles = 4

// homeVariables are the variables that say which is the home folder of a user.
var homeVariables = []string{"HOME"}

func sameVariable(a string, b string) bool { return a == b }

// programRequest has the request to start a program go with its description and its files. The web process calls sent
// once it is answered.
func programRequest(request rootRequest, description []byte, files []*os.File) (_ rootRequest, all []*os.File, sent func(), err error) {
	read, write, err := os.Pipe()
	if err != nil {
		return request, nil, nil, err
	}
	go func() { // It may not fit in the pipe
		_, _ = write.Write(description)
		_ = write.Close()
	}()
	return request, append([]*os.File{read}, files...), func() { _ = read.Close() }, nil
}

// programRequested is the program of a request, with the files that came with it.
func (*rootServer) programRequested(_ rootRequest, files []*os.File) (program customNetHttp.TurboProgram, err error) {
	if len(files) != programFiles {
		return program, errors.New("the files of the program aren't there")
	}
	content, err := io.ReadAll(io.LimitReader(files[0], maxProgram+1)) // First: the web process is writing it, or has ended
	if err != nil || len(content) > maxProgram {
		return program, errors.New("the description of the program can't be read")
	}
	if program, err = parseProgram(content); err != nil {
		return program, err
	}
	program.Stdin, program.Stdout, program.Stderr = files[1], files[2], files[3]
	return program, nil
}

// startWith starts a program with the user of a site.
func (server *rootServer) startWith(account siteUser, _ string, program customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error) {
	program.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: account.ID, Gid: account.ID}}
	return customNetHttp.TurboStartProgram(program)
}

// accountTask runs siteAccountTask with the account of a site. The one that ends what the site runs starts as root, and
// gets a number that no one has: with that of the site, what it has to end could end it first.
func (server *rootServer) accountTask(account siteUser, site string, task string) error {
	number, with := account.ID, server.users.home(site)
	if task == "end" {
		server.users.accounts.Lock() // No user gets the number meanwhile; and another of these, with the same one, would end this one
		defer server.users.accounts.Unlock()
		free, err := server.users.freeNumber()
		if err != nil {
			return err
		}
		number, with = 0, strconv.FormatUint(uint64(free), 10)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, ownProgram, siteAccountArgument, task, strconv.FormatUint(uint64(account.ID), 10), with) // #nosec G204 -- this same program
	command.Args[0] = os.Args[0]
	command.Env, command.Dir = []string{}, "/"
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: number, Gid: account.ID}}
	customNetHttp.TurboApart(command.SysProcAttr)
	output, err := command.CombinedOutput()
	if errors.Is(err, fs.ErrPermission) {
		program, _ := os.Executable()
		return errors.New("the users of the sites can't run this program. To let them: sudo chmod o+rx " + program)
	}
	if err != nil && len(output) > 0 {
		return errors.New(strings.TrimSpace(string(output)))
	}
	return err
}
