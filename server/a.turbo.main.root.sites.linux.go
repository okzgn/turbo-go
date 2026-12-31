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

// What the root process does for the sites when the web process asks for it: the owners of their folders, and starting
// and ending their programs. A request names a site, never a user: the root process looks for it in its own list.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"turbo/customNetHttp"
)

// ---------------------------------------------------------------- The sites directory

// useDir takes dir as the sites directory from now on, and says why its sites can't have users, or "".
func (server *rootServer) useDir(dir string) string {
	problem := server.dirProblem(dir)
	if problem != "" {
		dir = ""
	}
	server.dir.Set(dir)
	return problem
}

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

// usable is why nothing can be done for the sites, or nil.
func (server *rootServer) usable() error {
	if server.users == nil || server.dir.Get() == "" {
		return errors.New("the sites can't have users")
	}
	return nil
}

// userOf is siteUsers.of in the sites directory.
func (server *rootServer) userOf(site string) (account siteUser, owner string, err error) {
	if err := server.usable(); err != nil {
		return siteUser{}, "", err
	}
	return server.users.of(site, server.dir.Get())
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

// leftAlone counts what an operation left as it was, as it is of neither Turbo nor its users, with one of them.
type leftAlone struct {
	count   int
	example string
}

func (left *leftAlone) add(what string) {
	if left == nil {
		return
	}
	if left.count++; left.count == 1 {
		left.example = what
	}
}

// changeOwner gives to an account what a folder has of those whose numbers whose accepts, but not the folder itself nor
// what skip says, with what it has. It doesn't leave the folder nor follow links, and goes on if something disappears:
// who has a folder in it may be changing it meanwhile. A folder is given before it is listed: once it isn't of who had
// it, nothing else can appear in it. With left, a file that also has a name elsewhere isn't given: it may be a copy
// that someone keeps.
func changeOwner(inside *os.Root, to systemUser, whose func(uint32) bool, skip func(path string) bool, left *leftAlone) (changed int) {
	_ = fs.WalkDir(inside.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if path == "." || err != nil {
			return nil
		}
		if skip != nil && skip(path) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := inside.Lstat(path)
		status, ok := sysStat(info)
		switch {
		case err != nil || !ok || status.Uid == to.uid && status.Gid == to.gid:
		case !whose(status.Uid):
			left.add(path)
		case left != nil && status.Nlink > 1 && !info.IsDir():
			left.add(path + " (it has several hard links)")
		case inside.Lchown(path, int(to.uid), int(to.gid)) == nil:
			changed++
		default:
			left.add(path)
		}
		return nil
	})
	return changed
}

// openFolder opens a folder of the sites directory, which has to be of the web process's account.
func (server *rootServer) openFolder(folder string) (*os.Root, error) {
	dir := server.dir.Get()
	if dir == "" || !strings.HasPrefix(folder, dir) {
		return nil, errors.New("it isn't a folder of the sites directory")
	}
	inside, err := os.OpenRoot(folder)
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

// takeBack gives the web process's account what a folder has of the users of the sites, but for what is in the folders
// of writable.
func (server *rootServer) takeBack(inside *os.Root, writable []string) (changed int) {
	return changeOwner(inside, server.web, server.users.turbos(), func(path string) bool { return inFolders(path, writable) }, nil)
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
	inside, err := server.openFolder(request.Folder)
	if err != nil {
		return answer, err
	}
	defer inside.Close()
	answer.Changed = server.takeBack(inside, request.Writable)
	turbos, left := server.users.turbos(), &leftAlone{}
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
	server.takeBack(inside, nil)
	return nil
}

// openWithoutLinks opens a folder inside another if there is no link on the way to it.
func openWithoutLinks(inside *os.Root, folder string) (*os.Root, error) {
	for i := range len(folder) + 1 {
		if i < len(folder) && folder[i] != '/' {
			continue
		}
		if info, err := inside.Lstat(folder[:i]); err != nil {
			return nil, err
		} else if !info.IsDir() {
			return nil, errors.New("it is a link, or not a folder")
		}
	}
	return inside.OpenRoot(folder)
}

// ---------------------------------------------------------------- Programs

// rootRun is a program of a site that the root process started.
type rootRun struct {
	process customNetHttp.TurboProcess
	site    string // The one that it was started for
	user    uint32
	worker  bool
}

// programFiles are what comes with the request to start a program: its description, its input, its output and its
// standard error.
const programFiles = 4

// maxProgram bounds the description of a program: its variables have the headers of a request (MHB).
const maxProgram = 8 << 20

// describeProgram is a program as it goes to the root process: whether it is a worker, its path, its folder, how many
// arguments, the arguments, and the variables. None can have a zero byte, which ends each one.
func describeProgram(program customNetHttp.TurboProgram) ([]byte, error) {
	worker := "0"
	if program.Worker {
		worker = "1"
	}
	texts := append([]string{worker, program.Path, program.Dir, strconv.Itoa(len(program.Args))}, program.Args...)
	var description bytes.Buffer
	for _, text := range append(texts, program.Env...) {
		if strings.IndexByte(text, 0) != -1 {
			return nil, errors.New("an argument or a variable of the program has a zero byte")
		}
		description.WriteString(text)
		description.WriteByte(0)
	}
	if description.Len() > maxProgram {
		return nil, errors.New("the arguments and the variables of the program are too long")
	}
	return description.Bytes(), nil
}

func parseProgram(description []byte) (program customNetHttp.TurboProgram, err error) {
	invalid := errors.New("the description of the program isn't valid")
	if len(description) == 0 || description[len(description)-1] != 0 {
		return program, invalid
	}
	texts := strings.Split(string(description[:len(description)-1]), "\x00")
	if len(texts) < 4 || texts[0] != "0" && texts[0] != "1" || texts[1] == "" {
		return program, invalid
	}
	arguments, err := strconv.ParseUint(texts[3], 10, 31)
	if err != nil || arguments == 0 || arguments > uint64(len(texts)-4) {
		return program, invalid
	}
	end := 4 + int(arguments) // #nosec G115 -- at most the texts that there are
	return customNetHttp.TurboProgram{Worker: texts[0] == "1", Path: texts[1], Dir: texts[2], Args: texts[4:end], Env: texts[end:]}, nil
}

// run starts a program with the user of a site.
func (server *rootServer) run(request rootRequest, files []*os.File) (*rootRun, error) {
	if len(files) != programFiles {
		return nil, errors.New("the files of the program aren't there")
	}
	content, err := io.ReadAll(io.LimitReader(files[0], maxProgram+1)) // First: the web process is writing it, or has ended
	if err != nil || len(content) > maxProgram {
		return nil, errors.New("the description of the program can't be read")
	}
	program, err := parseProgram(content)
	if err != nil {
		return nil, err
	}
	account, owner, err := server.userOf(request.Site)
	if err != nil {
		return nil, err
	}
	home := server.users.home(owner)
	program.Env = slices.DeleteFunc(program.Env, func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		return name == "HOME" || slices.Contains(cgiTempVariables, name)
	})
	program.Env = append(program.Env, "HOME="+home)
	for _, name := range cgiTempVariables {
		program.Env = append(program.Env, name+"="+home)
	}
	program.Stdin, program.Stdout, program.Stderr = files[1], files[2], files[3]
	program.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: account.ID, Gid: account.ID}}

	server.runsMutex.Lock()
	ended := server.ended
	server.runsMutex.Unlock()
	if ended {
		return nil, errRootProcessGone
	}
	process, err := customNetHttp.TurboStartProgram(program)
	if err != nil {
		return nil, err
	}
	started := &rootRun{process: process, site: request.Site, user: account.ID, worker: program.Worker}
	server.runsMutex.Lock()
	server.runs[request.ID] = started
	ended = server.ended
	server.runsMutex.Unlock()
	if ended { // Meanwhile
		process.Kill()
	}
	return started, nil
}

// killRun and releaseRun are Kill and Release of the program that a request started.
func (server *rootServer) killRun(id uint64) {
	server.runsMutex.Lock()
	defer server.runsMutex.Unlock()
	if started := server.runs[id]; started != nil {
		started.process.Kill()
	}
}

func (server *rootServer) releaseRun(id uint64) {
	server.runsMutex.Lock()
	started := server.runs[id]
	delete(server.runs, id)
	server.runsMutex.Unlock()
	if started != nil {
		go started.process.Release()
	}
}

// endRuns ends every program that is still followed, when the web process has ended.
func (server *rootServer) endRuns() {
	server.runsMutex.Lock()
	server.ended = true
	left := server.runs
	server.runs = map[uint64]*rootRun{}
	server.runsMutex.Unlock()
	var releasing sync.WaitGroup
	for _, started := range left {
		started.process.Kill()
		releasing.Go(started.process.Release)
	}
	released := make(chan struct{})
	go func() {
		releasing.Wait()
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(3 * time.Second):
	}
}

// endSite ends what a deleted site, with its subdomains, has running, and empties the home folders of their users. A
// subdomain without a user of its own leaves the workers: they are those of its site too.
func (server *rootServer) endSite(site string) error {
	if err := server.usable(); err != nil {
		return err
	}
	ofSite := func(other string) bool { return other == site || strings.HasPrefix(other, site+"/") }
	users, numbers := map[string]siteUser{}, map[uint32]bool{}
	for other, account := range server.users.all() {
		if ofSite(other) {
			users[other], numbers[account.ID] = account, true
		}
	}
	server.runsMutex.Lock()
	var ending []*rootRun
	for _, started := range server.runs {
		if numbers[started.user] || ofSite(started.site) && !started.worker {
			started.process.Kill()
			ending = append(ending, started)
		}
	}
	server.runsMutex.Unlock()
	limit := time.After(2 * time.Second)
	for _, started := range ending {
		select {
		case <-started.process.Exited():
		case <-limit:
			return errors.New("some of its programs don't end")
		}
	}
	var failure error
	for other, account := range users {
		for _, task := range []string{"end", "empty"} {
			if err := server.accountTask(account, other, task); err != nil {
				failure = err
			}
		}
	}
	return failure
}

// cleanTemporaries deletes once a day, for each user, the temporaries that no one has changed for temporariesAge.
func (server *rootServer) cleanTemporaries() {
	if server.users == nil {
		return
	}
	for wait := time.Hour; ; wait = 24 * time.Hour {
		time.Sleep(wait)
		for site, account := range server.users.all() {
			if err := server.accountTask(account, site, "clean"); err != nil {
				slog.Warn("The old temporaries of a site can't be deleted", "site", site, "error", err)
			}
		}
	}
}

// accountTask runs siteAccountTask with the account of a site.
func (server *rootServer) accountTask(account siteUser, site string, task string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, ownProgram, siteAccountArgument, task, strconv.FormatUint(uint64(account.ID), 10), server.users.home(site)) // #nosec G204 -- this same program
	command.Args[0] = os.Args[0]
	command.Env, command.Dir = []string{}, "/"
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: account.ID, Gid: account.ID}}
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
