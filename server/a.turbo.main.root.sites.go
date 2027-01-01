//go:build linux || windows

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

// What the root process does for the sites when the web process asks for it: starting and ending their programs, with
// the user of each site. A request names a site, never a user: the root process looks for it in its own list. Whose the
// folders of a site are, and who can read them, is set in a.turbo.main.root.sites.linux.go and
// a.turbo.main.root.sites.windows.go.

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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

// publicFolderRequested reports whether folder is the @ of site in dir, or that of an upload that is to replace it: all
// that "give" opens, whatever the web process asks.
func publicFolderRequested(dir string, site string, folder string) bool {
	name, found := strings.CutPrefix(folder, dir+site+"/")
	return dir != "" && found && (name == publicDirName || strings.HasPrefix(name, publicDirName+uploadFolderMark) && !strings.ContainsAny(name, `/\`))
}

var errNotPublicFolder = errors.New("it isn't the @ of the site, or an upload of it")

// workFolder reports whether path is of what Turbo leaves next to the folders of a site while it works, and then deletes
// (cleanInterruptedWork): all that "take" opens. On Windows, the sites directory may have this program.
func workFolder(path string) bool {
	name := path[strings.LastIndexByte(filepath.ToSlash(path), '/')+1:]
	return strings.HasPrefix(name, publicDirName+uploadFolderMark) || strings.HasPrefix(name, publicDirName+previousFolderMark) || strings.HasPrefix(name, deletedFolderMark)
}

var errNotWorkFolder = errors.New("it isn't something that Turbo deletes")

// leftAlone counts what an operation left as it was, as it couldn't be changed or is someone else's, with one of
// them.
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

// ---------------------------------------------------------------- Programs

// rootRun is a program of a site that the root process started.
type rootRun struct {
	process customNetHttp.TurboProcess
	site    string // The one that it was started for
	user    uint32
	worker  bool
}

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
	if err != nil || arguments == 0 || arguments > uint64(len(texts)-4) { // #nosec G115 -- at least 4: checked above
		return program, invalid
	}
	end := 4 + int(arguments) // #nosec G115 -- at most the texts that there are
	return customNetHttp.TurboProgram{Worker: texts[0] == "1", Path: texts[1], Dir: texts[2], Args: texts[4:end], Env: texts[end:]}, nil
}

// run starts a program with the user of a site.
func (server *rootServer) run(request rootRequest, files []*os.File) (*rootRun, error) {
	program, err := server.programRequested(request, files)
	if err != nil {
		return nil, err
	}
	defer closeAll(program.Stdin, program.Stdout, program.Stderr)
	account, owner, err := server.userOf(request.Site)
	if err != nil {
		return nil, err
	}
	home := filepath.FromSlash(server.users.home(owner))
	ofHome := append(slices.Clone(homeVariables), cgiTempVariables...)
	program.Env = slices.DeleteFunc(program.Env, func(variable string) bool {
		name, _, _ := strings.Cut(variable, "=")
		return slices.ContainsFunc(ofHome, func(own string) bool { return sameVariable(name, own) })
	})
	for _, name := range ofHome {
		program.Env = append(program.Env, name+"="+home)
	}

	server.runsMutex.Lock()
	ended := server.ended
	server.runsMutex.Unlock()
	if ended {
		return nil, errRootProcessGone
	}
	process, err := server.startWith(account, owner, program)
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

// stopSite ends what a site that is going to be deleted, with its subdomains, has running: on Windows, its folder can't
// be moved meanwhile. A subdomain without a user of its own leaves the workers: they are those of its site too.
func (server *rootServer) stopSite(site string) error {
	if err := server.usable(); err != nil {
		return err
	}
	return server.stopUsers(server.usersUnder(site))
}

// endSite is stopSite for a site that was deleted: it also leaves its users without a password and with their home
// folders empty.
func (server *rootServer) endSite(site string) error {
	if err := server.usable(); err != nil {
		return err
	}
	return server.endUsers(server.usersUnder(site))
}

// usersUnder are the users of a site and of its subdomains, by the site of each, and which programs of others are
// theirs too.
func (server *rootServer) usersUnder(site string) (users map[string]siteUser, also func(*rootRun) bool) {
	ofSite := func(other string) bool { return other == site || strings.HasPrefix(other, site+"/") }
	users = map[string]siteUser{}
	for other, account := range server.users.all() {
		if ofSite(other) {
			users[other] = account
		}
	}
	return users, func(started *rootRun) bool { return ofSite(started.site) && !started.worker }
}

// renameUser is siteUsers.rename in the sites directory. The user that a subdomain no longer has, as it uses that of
// its site again, is left as that of a deleted one.
func (server *rootServer) renameUser(site string, name string) error {
	if err := server.usable(); err != nil {
		return err
	}
	before, listed := server.users.listed(site)
	if err := server.users.rename(site, server.dir.Get(), name); err != nil {
		return err
	}
	if after, _ := server.users.listed(site); listed && !before.Unused && after.Unused {
		if err := server.endUsers(map[string]siteUser{site: before}, nil); err != nil {
			slog.Warn("The user that a subdomain no longer has still has something running, or its password", "site", site, "user", before.Name, "error", err)
		}
	}
	return nil
}

// endUsers takes away the passwords of some users, ends what they have running, and the programs that also says, and
// empties their home folders. The keys of users are their sites.
func (server *rootServer) endUsers(users map[string]siteUser, also func(*rootRun) bool) (failure error) {
	for site := range users {
		if err := server.users.takePassword(site); err != nil {
			failure = err
		}
	}
	if err := server.stopUsers(users, also); err != nil {
		failure = err
	}
	for site, account := range users {
		if err := server.accountTask(account, site, "empty"); err != nil {
			failure = err
		}
	}
	return failure
}

// stopUsers ends what some users have running, and the programs that also says.
func (server *rootServer) stopUsers(users map[string]siteUser, also func(*rootRun) bool) (failure error) {
	numbers := map[uint32]bool{}
	for _, account := range users {
		numbers[account.ID] = true
	}
	server.runsMutex.Lock()
	var ending []*rootRun
	for _, started := range server.runs {
		if numbers[started.user] || also != nil && also(started) {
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
	for site, account := range users {
		if err := server.accountTask(account, site, "end"); err != nil {
			failure = err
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
