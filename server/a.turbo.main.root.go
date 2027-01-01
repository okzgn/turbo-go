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

// Turbo started as root, or as administrator on Windows, is two processes:
//
//   - The root process, the first one, has the users of the sites, and starts their scripts with them. Nothing else
//     reaches it: it serves no connection.
//   - The web process is this same program, started by the root process with an account without privileges: the servers,
//     the panel and the certificates.
//
// They talk through a channel without a name, which only they have. If one of them ends, so does the other. What this
// file has is the same on both systems, and "root" stands also for the administrator; what each one does in its own way
// is in a.turbo.main.root.linux.go and a.turbo.main.root.windows.go.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"turbo/customNetHttp"
)

const (
	webProcessArgument  = "web-process"  // Of the web process: the list of processes of the system shows which one it is
	siteAccountArgument = "site-account" // Of this program, started with the account of a site (siteAccountTask)
	webAccountName      = "turbo"
)

// rootRequest is what the web process asks for. The answer has the same ID. What each Do needs:
//
//	dir       Dir: the sites directory from now on
//	user      Site: which user runs its scripts, made if it has none. With Folder, its @, what was given of it
//	rename    Site and Name, or none: rootServer.renameUser
//	password  Site and Password, or none: siteUsers.setPassword
//	give      Site, Folder and Writable: rootServer.give
//	take      Folder: all of it for the web process, which is going to delete it
//	run       Site, and the program (programRequest): rootServer.run
//	kill      Run, the ID of the request that started a program. Without an answer, as the next one
//	release   Run: TurboProcess.Release
//	stop      Site: rootServer.stopSite
//	end       Site: rootServer.endSite
//
// Those of one system only are said in its systemRequest.
type rootRequest struct {
	ID       uint64   `json:"id"`
	Do       string   `json:"do"`
	Dir      string   `json:"dir,omitempty"`
	Site     string   `json:"site,omitempty"` // Its folder: "example.com", or "example.com/shop"
	Name     string   `json:"name,omitempty"`
	Password string   `json:"password,omitempty"`
	Folder   string   `json:"folder,omitempty"`
	Writable []string `json:"writable,omitempty"`
	Run      uint64   `json:"run,omitempty"`

	systemRequest
}

// rootMessage is what the root process says: the answer to a request or, without an ID, that Turbo has to stop or that a
// program has ended.
type rootMessage struct {
	ID     uint64 `json:"id,omitempty"`
	Error  string `json:"error,omitempty"`
	Stop   int    `json:"stop,omitempty"`   // The signal received
	Exited uint64 `json:"exited,omitempty"` // The ID of the request that started the program

	// To "user"
	User     string `json:"user,omitempty"`
	Number   uint32 `json:"number,omitempty"`
	Password bool   `json:"password,omitempty"` // It has one, with which it can be used out of Turbo
	Of       string `json:"of,omitempty"`       // The site that the user is of
	Given    string `json:"given,omitempty"`    // What the user can write in the @ of the site, as of the last "give"
	Known    bool   `json:"known,omitempty"`    // Whether there was one

	// To "give"
	Changed int    `json:"changed,omitempty"` // Taken back from the users of the sites
	Left    int    `json:"left,omitempty"`    // What stays as it was, as it is someone else's
	Example string `json:"example,omitempty"` // One of them

	systemMessage //lint:ignore U1000 nothing on Linux

	file    *os.File // What comes with it: on Linux, to "open", the port
	started *rootRun // To "run", in the root process
}

// rootChannel is what the two processes talk through. A message arrives whole, or not at all.
type rootChannel interface {
	send(message []byte, files []*os.File) error
	// receive waits for the next message, which is good until it is called again. The files that come with it are of who
	// calls it.
	receive() (message []byte, files []*os.File, err error)
	Close() error
}

// rootServer is the end of the root process.
type rootServer struct {
	channel      rootChannel
	web          systemUser
	users        *siteUsers   // nil if the sites can't have users
	withoutUsers string       // Why
	dir          atomicString // The sites directory; "" until the web process says it, or if its sites can't have users

	runsMutex sync.Mutex
	runs      map[uint64]*rootRun // By the ID of the request that started each, until it is released
	ended     bool                // The web process has: nothing else is started

	rootServerSystem //lint:ignore U1000 nothing on Linux
}

// serve answers the web process until it closes its end.
func (server *rootServer) serve() {
	for {
		message, files, err := server.channel.receive()
		if err != nil {
			return
		}
		request, err := parseRootRequest(message)
		if err == nil && len(files) > 0 && request.Do != "run" {
			err = errors.New("files that it has no use for")
		}
		if err != nil { // Turbo sends no such thing: whoever does isn't answered
			closeAll(files...)
			slog.Error("The root process got a request that it doesn't know: ignored", "error", err)
			continue
		}
		switch request.Do {
		case "kill": // This and the next one in their order
			server.killRun(request.Run)
		case "release":
			server.releaseRun(request.Run)
		case "open":
			server.reply(request, files)
		default: // The rest may take long, and doesn't make the others wait
			go server.reply(request, files)
		}
	}
}

func (server *rootServer) reply(request rootRequest, files []*os.File) {
	answer := server.do(request, files)
	closeAll(files...)
	answer.ID = request.ID
	server.send(answer)
	if answer.started != nil {
		<-answer.started.process.Exited()
		server.send(rootMessage{Exited: request.ID})
	}
}

// do does what a request asks for, but kill and release, and returns the answer.
func (server *rootServer) do(request rootRequest, files []*os.File) (answer rootMessage) {
	var err error
	switch request.Do {
	case "dir":
		answer.Error = server.useDir(request.Dir)
	case "user":
		var account siteUser
		if account, answer.Of, err = server.userOf(request.Site); err == nil {
			answer.User, answer.Number, answer.Password = account.Name, account.ID, hasPassword(account)
			answer.Given, answer.Known = server.users.given(request.Folder)
		}
	case "rename":
		err = server.renameUser(request.Site, request.Name)
	case "password":
		if err = server.usable(); err == nil {
			err = server.users.setPassword(request.Site, server.dir.Get(), request.Password)
		}
	case "give":
		answer, err = server.give(request)
	case "take":
		if err = errNotWorkFolder; workFolder(request.Folder) {
			err = server.take(request.Folder)
		}
	case "run":
		answer.started, err = server.run(request, files)
	case "stop":
		err = server.stopSite(request.Site)
	case "end":
		err = server.endSite(request.Site)
	default:
		answer, err = server.doForSystem(request)
	}
	if err != nil {
		return rootMessage{Error: err.Error()}
	}
	return answer
}

// send sends a message, with its file, which it closes.
func (server *rootServer) send(message rootMessage) {
	var files []*os.File
	if message.file != nil {
		defer message.file.Close()
		files = append(files, message.file)
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return
	}
	if err := server.channel.send(encoded, files); err != nil && !errors.Is(err, syscall.EPIPE) { // It has ended
		slog.Error("The root process can't answer the web process", "error", err)
	}
}

// parseRootRequest reads a request, which may come from a web process that someone has taken over.
func parseRootRequest(message []byte) (rootRequest, error) {
	var request rootRequest
	decoder := json.NewDecoder(bytes.NewReader(message))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return rootRequest{}, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return rootRequest{}, errors.New("more than a request")
	}
	valid := false
	switch request.Do {
	case "dir":
		valid = filepath.IsAbs(request.Dir)
	case "user", "rename", "password", "run", "stop", "end": // Their other fields are checked by who uses them
		valid = validSiteFolder(request.Site)
	case "give":
		valid = validSiteFolder(request.Site) && filepath.IsAbs(request.Folder) && !slices.ContainsFunc(request.Writable, func(folder string) bool { return !validWritableFolder(folder) })
	case "take":
		valid = filepath.IsAbs(request.Folder)
	case "kill", "release":
		valid = request.Run != 0
	default:
		valid = request.validForSystem()
	}
	if request.ID == 0 || !valid {
		return rootRequest{}, errors.New("without an ID, or not something that Turbo asks for")
	}
	return request, nil
}

// ---------------------------------------------------------------- The web process

// rootConnection is the end of the web process.
type rootConnection struct {
	channel rootChannel
	stops   stopRequests
	lastID  atomic.Uint64

	mutex    sync.Mutex // Guards what follows, and isn't held to write: read, which takes it, has to go on
	waiting  map[uint64]chan rootMessage
	programs map[uint64]*siteProgram // Those that the root process started, until they end
	closed   bool
}

// rootProcess is what the web process asks the root process through; nil in a Turbo of a single process.
var rootProcess *rootConnection

var errRootProcessGone = errors.New("the root process has ended")

func newRootConnection(channel rootChannel) *rootConnection {
	return &rootConnection{channel: channel, waiting: map[uint64]chan rootMessage{}, programs: map[uint64]*siteProgram{}}
}

// read hands out what the root process says until it ends, which ends this process too.
func (root *rootConnection) read() {
	for {
		message, files, err := root.channel.receive()
		if err != nil {
			break
		}
		var received rootMessage
		if len(files) > 0 {
			received.file = files[0]
		}
		if err := json.Unmarshal(message, &received); err != nil {
			slog.Error("The root process said something that can't be read", "error", err)
			continue
		}
		switch {
		case received.ID != 0:
			root.mutex.Lock()
			waiting := root.waiting[received.ID]
			delete(root.waiting, received.ID)
			root.mutex.Unlock()
			if waiting != nil {
				waiting <- received
			}
		case received.Exited != 0:
			root.ended(received.Exited)
		default:
			root.stops.ask("the root process", syscall.Signal(received.Stop))
		}
	}
	root.mutex.Lock()
	root.closed = true
	for _, waiting := range root.waiting {
		waiting <- rootMessage{Error: errRootProcessGone.Error()}
	}
	clear(root.waiting)
	for _, program := range root.programs {
		close(program.exited)
	}
	clear(root.programs)
	root.mutex.Unlock()
	slog.Warn("The root process has ended: Turbo stops")
	root.stops.ask("its end", syscall.SIGTERM)
}

// ask asks for something, with files or without, and waits for the answer.
func (root *rootConnection) ask(request rootRequest, files ...*os.File) (rootMessage, error) {
	if request.ID == 0 {
		request.ID = root.lastID.Add(1)
	}
	answered := make(chan rootMessage, 1)
	root.mutex.Lock()
	if root.closed {
		root.mutex.Unlock()
		return rootMessage{}, errRootProcessGone
	}
	root.waiting[request.ID] = answered
	root.mutex.Unlock()
	if err := root.write(request, files); err != nil {
		root.mutex.Lock()
		delete(root.waiting, request.ID)
		root.mutex.Unlock()
		return rootMessage{}, err
	}
	answer := <-answered
	if answer.Error != "" {
		return rootMessage{}, errors.New(answer.Error)
	}
	return answer, nil
}

// write sends a request, whole or not at all.
func (root *rootConnection) write(request rootRequest, files []*os.File) error {
	encoded, err := json.Marshal(request) // #nosec G117 -- by the channel between the two processes, which no one else reads
	if err != nil {
		return err
	}
	return root.channel.send(encoded, files)
}

// useDir has the root process take dir as the sites directory, and returns why its sites can't have users, or "".
func (root *rootConnection) useDir(dir string) string {
	if _, err := root.ask(rootRequest{Do: "dir", Dir: dir}); err != nil {
		return err.Error()
	}
	return ""
}

// siteProgram is a program of a site that the root process runs for this one.
type siteProgram struct {
	root   *rootConnection
	id     uint64
	exited chan struct{}
}

func (program *siteProgram) Exited() <-chan struct{} { return program.exited }

func (program *siteProgram) Kill() {
	_ = program.root.write(rootRequest{ID: program.root.lastID.Add(1), Do: "kill", Run: program.id}, nil) // Without a root process, there is no web process either
}

func (program *siteProgram) Release() {
	<-program.exited
	_ = program.root.write(rootRequest{ID: program.root.lastID.Add(1), Do: "release", Run: program.id}, nil) // As in Kill
}

// ended is that of a program.
func (root *rootConnection) ended(id uint64) {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	if program := root.programs[id]; program != nil {
		delete(root.programs, id)
		close(program.exited)
	}
}

// run starts a program with the user of a site, as TurboStartProgram.
func (root *rootConnection) run(site string, program customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error) {
	description, err := describeProgram(program)
	if err != nil {
		return nil, err
	}
	files := []*os.File{program.Stdin, program.Stdout, program.Stderr}
	for i, file := range files {
		if file == nil {
			null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if err != nil {
				return nil, err
			}
			defer null.Close()
			files[i] = null
		}
	}
	started := &siteProgram{root: root, id: root.lastID.Add(1), exited: make(chan struct{})}
	request, files, sent, err := programRequest(rootRequest{ID: started.id, Do: "run", Site: site}, description, files)
	if err != nil {
		return nil, err
	}
	defer sent()
	root.mutex.Lock()
	root.programs[started.id] = started // Before its answer: the program may end at once
	root.mutex.Unlock()
	if _, err := root.ask(request, files...); err != nil {
		root.mutex.Lock()
		delete(root.programs, started.id)
		root.mutex.Unlock()
		return nil, err
	}
	return started, nil
}

// notifyStop sends to stop what asks Turbo to stop: a first time, and a second one not to wait for the requests in
// progress.
func notifyStop(stop chan os.Signal) {
	if rootProcess == nil {
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM) // systemd sends SIGTERM
		return
	}
	direct := make(chan os.Signal, 2)
	signal.Notify(direct, os.Interrupt, syscall.SIGTERM)
	rootProcess.stops.sendTo(stop)
	go func() {
		for received := range direct {
			if number, ok := received.(syscall.Signal); ok {
				rootProcess.stops.ask("a signal", number)
			}
		}
	}()
}

// stopRequests are what asks the web process to stop. One order may arrive twice, as when systemd sends its signal to
// both processes: only the same source asking again is a second one.
type stopRequests struct {
	mutex sync.Mutex
	stop  chan os.Signal // nil until Turbo has started
	asked map[string]bool
}

func (stops *stopRequests) sendTo(stop chan os.Signal) {
	stops.mutex.Lock()
	defer stops.mutex.Unlock()
	stops.stop = stop
}

func (stops *stopRequests) ask(source string, number syscall.Signal) {
	stops.mutex.Lock()
	defer stops.mutex.Unlock()
	if stops.stop == nil { // Still starting: as a signal then does to a Turbo of a single process
		os.Exit(0)
	}
	first := !stops.asked[source]
	if first && len(stops.asked) > 0 {
		stops.asked[source] = true
		return
	}
	if stops.asked == nil {
		stops.asked = map[string]bool{}
	}
	stops.asked[source] = true
	select {
	case stops.stop <- number:
	default: // It has one to read already
	}
}

// ---------------------------------------------------------------- The sites directory of the root process

// notTurbos names something of a sites directory that isn't Turbo's, or "": it makes the files turbo.*, and a site is
// a folder with an @ inside, or in a folder of it.
func notTurbos(inside *os.Root, dir string) (string, error) {
	entries, err := fs.ReadDir(inside.FS(), ".")
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "turbo.") || slices.Contains(diskFolders, name) {
			continue
		}
		valid, _ := hostOk(strings.ToLower(putWildcards(name)))
		if valid && entry.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 { // Only the link is given, not what it leads to. The second one is a junction of Windows
			valid = hasPublicFolder(os.DirFS(dir), name)
		} else if valid {
			valid = hasPublicFolder(inside.FS(), name)
		}
		if !valid {
			return name, nil
		}
	}
	return "", nil
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// sitesDirOfRoot is the sites directory that a start directory leads to, as its turbo.config may only name another. It
// stops at the first one that ofRoot says that others can write too: its web process, which has its own account, goes on
// from there. Otherwise, whoever can write there would choose what the root process does.
func sitesDirOfRoot(dir string, ofRoot func(dir string) bool) string {
	for range maxSitesDirHops {
		if !ofRoot(dir) {
			return dir
		}
		config, err := parseSiteConfig(dir + configFileName)
		if err != nil {
			return dir
		}
		value := configLeadsTo(config.raw)
		if value == "" {
			return dir
		}
		named, err := resolveSitesDir(value)
		if err != nil || !dirExists(named) || sameDir(named, dir) {
			return dir
		}
		if !pathExists(named + configFileName) {
			return dir // Without it, Turbo would start there with the default settings: the web process decides, with this one
		}
		dir = named
	}
	return dir
}

func hasPublicFolder(files fs.FS, folder string) bool {
	there := func(folder string) bool {
		info, err := fs.Stat(files, folder+"/"+publicDirName)
		return err == nil && info.IsDir()
	}
	if there(folder) {
		return true
	}
	subdomains, err := fs.ReadDir(files, folder)
	return err == nil && slices.ContainsFunc(subdomains, func(entry fs.DirEntry) bool { return there(folder + "/" + entry.Name()) })
}
