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

// Turbo started as root is two processes:
//
//   - The root process, the first one, opens the ports, has the users of the sites, and starts their scripts with them.
//     Nothing else reaches it: it serves no connection and reads nothing of the sites, but a turbo.config that only root
//     can write. It keeps six capabilities, and neither it nor what it starts can gain others.
//   - The web process is this same program, started by the root process with the account that owns the sites directory:
//     the servers, the panel, the certificates and Certbot. It has no privileges.
//
// They talk through a socket without a name, which only they have. If one of them ends, so does the other.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"turbo/customNetHttp"
)

const (
	webProcessArgument = "web-process" // Of the web process: ps shows which one it is
	webSocketFile      = 3             // Its end of the socket
	ownProgram         = "/proc/self/exe"
	webAccountName     = "turbo" // Made for a sites directory of root
	maxRootMessage     = 32 << 10
)

// rootRequest is what the web process asks for. The answer has the same ID. What each Do needs:
//
//	open      Port, "http" or "https": its address, of the environment that both processes were started with
//	dir       Dir: the sites directory from now on
//	user      Site: which user runs its scripts, made if it has none. With Folder, its @, what was given of it
//	rename    Site and Name, or none: siteUsers.rename
//	password  Site and Password, or none: siteUsers.setPassword
//	give      Site, Folder and Writable: rootServer.give
//	take      Folder: all of it for the web process, which is going to delete it
//	run       Site, and the files of programFiles: rootServer.run
//	kill      Run, the ID of the request that started a program. Without an answer, as the next one
//	release   Run: TurboProcess.Release
//	end       Site: rootServer.endSite
type rootRequest struct {
	ID       uint64   `json:"id"`
	Do       string   `json:"do"`
	Port     string   `json:"port,omitempty"`
	Dir      string   `json:"dir,omitempty"`
	Site     string   `json:"site,omitempty"` // Its folder: "example.com", or "example.com/shop"
	Name     string   `json:"name,omitempty"`
	Password string   `json:"password,omitempty"`
	Folder   string   `json:"folder,omitempty"`
	Writable []string `json:"writable,omitempty"`
	Run      uint64   `json:"run,omitempty"`
}

// rootMessage is what the root process says: the answer to a request or, without an ID, that Turbo has to stop or that a
// program has ended.
type rootMessage struct {
	ID     uint64 `json:"id,omitempty"`
	Error  string `json:"error,omitempty"`
	Stop   int    `json:"stop,omitempty"`   // The signal received
	Exited uint64 `json:"exited,omitempty"` // The ID of the request that started the program

	// To "user"
	User   string `json:"user,omitempty"`
	Number uint32 `json:"number,omitempty"`
	Of     string `json:"of,omitempty"`    // The site that the user is of
	Given  string `json:"given,omitempty"` // What the user can write in the @ of the site, as of the last "give"
	Known  bool   `json:"known,omitempty"` // Whether there was one

	// To "give"
	Changed int    `json:"changed,omitempty"` // Taken back from the users of the sites
	Left    int    `json:"left,omitempty"`    // What stays as it was, as it is someone else's
	Example string `json:"example,omitempty"` // One of them

	file    *os.File // To "open", the port
	started *rootRun // To "run", in the root process
}

// splitProcesses makes Turbo two processes if it was started as root: it returns only in the web process. Without root,
// or as a root that can't change to other users, it does nothing, and Turbo is a single process.
func splitProcesses() {
	nameProcess()
	if len(os.Args) == 2 && os.Args[1] == webProcessArgument {
		connection, err := connectToRootProcess()
		if err != nil {
			slog.Error("The argument "+webProcessArgument+" is only for Turbo itself: Turbo does not start", "error", err)
			os.Exit(1)
		}
		rootProcess = connection
		syscall.Umask(0o022) // As the root process, which may be another version of it, started before an update
		return
	}
	if len(os.Args) > 1 && os.Args[1] == siteAccountArgument {
		os.Exit(siteAccountTask(os.Args[2:]))
	}
	if os.Geteuid() != 0 {
		return
	}
	limitRootPrivileges()
	if userChangeProblem() != "" {
		return // isolationProblem says it
	}
	os.Exit(runRootProcess())
}

// nameProcess gives the process the name of the program again: started through ownProgram, it is "exe".
func nameProcess() {
	if name, err := os.ReadFile("/proc/self/comm"); err == nil && string(name) == "exe\n" {
		_ = os.WriteFile("/proc/self/comm", []byte(filepath.Base(os.Args[0])), 0)
	}
}

// isolationProblem is why the sites can't have users of their own, and which user would run their scripts ("", none).
func isolationProblem() (reason string, account string) {
	switch {
	case rootProcess != nil:
		account = strconv.Itoa(os.Geteuid())
		if own, err := user.LookupId(account); err == nil {
			account = own.Username
		}
		return rootProcess.useDir(sitesDir.Get()), "the user " + account
	case os.Geteuid() == 0:
		return "Turbo runs as root, but " + userChangeProblem(), ""
	default:
		return "Turbo isn't running as root", "the user that started Turbo"
	}
}

// ---------------------------------------------------------------- The root process

// runRootProcess starts the web process and does what it asks for until it ends. It returns the exit code of Turbo.
func runRootProcess() int {
	readListenAddresses()
	_, dir := startSitesDir()
	stop := make(chan os.Signal, 2)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM) // Before there is a web process that it would leave behind
	var environment []string
	if named := sitesDirOfRoot(dir); named != dir {
		slog.Info("The turbo.config of the start directory leads to another sites directory", "directory", named)
		dir, environment = named, []string{"TURBO_DIR=" + named}
	}
	account, err := webAccount(dir)
	if err != nil {
		slog.Error("There is no user for the web process: Turbo does not start", "error", err)
		return 1
	}
	warnAboutAccess(dir, account)
	syscall.Umask(0o022) // What the panel uploads is for the sites to read, and what their scripts write is for Turbo to
	users, usersErr := openSiteUsers(account)
	web, connection, err := startWebProcess(account, append(account.environment(dir), environment...))
	if err != nil {
		if program, _ := os.Executable(); errors.Is(err, syscall.EACCES) {
			slog.Error("The user of the web process can't run this program: Turbo does not start. To let it: sudo chmod 755 "+program, "user", account.name)
			return 1
		}
		slog.Error("Can't start the web process: Turbo does not start", "user", account.name, "error", err)
		return 1
	}
	slog.Info("Running as root: this process only opens the ports and runs the scripts of each site with its user. The web process has the user that owns the sites directory", "user", account.name, "web process", web.Process.Pid)
	server := &rootServer{connection: connection, web: account, users: users, runs: map[uint64]*rootRun{}}
	if usersErr != nil {
		server.withoutUsers = usersErr.Error()
	}
	go server.serve()
	go server.cleanTemporaries()
	stopping := false
	ended := make(chan struct{})
	go func() {
		_ = web.Wait()
		close(ended)
	}()
	for {
		select {
		case received := <-stop:
			number, _ := received.(syscall.Signal)
			stopping = true
			server.send(rootMessage{Stop: int(number)})
		case <-ended:
			code := web.ProcessState.ExitCode()
			if status, ok := web.ProcessState.Sys().(syscall.WaitStatus); ok && stopping && status.Signal() == syscall.SIGTERM {
				server.endRuns()
				return 0 // The same order, to both, before the web process was ready for it
			}
			if code < 0 { // By a signal
				slog.Error("The web process was ended: Turbo exits", "state", web.ProcessState.String())
				code = 1
			}
			server.endRuns()
			return code
		}
	}
}

// sitesDirOfRoot is the sites directory that a start directory leads to, as its turbo.config may only name another. It
// stops at the first one that not only root can write: its web process, with the account of its owner, goes on from
// there. Otherwise, whoever can write there would choose the account of the web process.
func sitesDirOfRoot(dir string) string {
	for range maxSitesDirHops {
		if !onlyRootWrites(dir) || !onlyRootWrites(dir+configFileName) {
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

func onlyRootWrites(path string) bool {
	info, err := os.Stat(path)
	status, ok := sysStat(info)
	return err == nil && ok && status.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// startWebProcess starts this program again with an account, without other groups. It is in a process group of its own:
// the Ctrl+C of a terminal reaches only the root process, which passes it on once.
func startWebProcess(account systemUser, environment []string) (*exec.Cmd, *net.UnixConn, error) {
	ends, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	theirs := os.NewFile(uintptr(ends[1]), "web process") // #nosec G115 -- a descriptor just made
	defer theirs.Close()
	connection, err := unixConnection(os.NewFile(uintptr(ends[0]), "root process")) // #nosec G115 -- a descriptor just made
	if err != nil {
		return nil, nil, err
	}
	// Through ownProgram: the same program, also if its file was replaced or is in a folder that the account can't enter
	web := &exec.Cmd{Path: ownProgram, Args: []string{os.Args[0], webProcessArgument}, Env: environment, Stdout: os.Stdout, Stderr: os.Stderr, ExtraFiles: []*os.File{theirs}}
	web.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: &syscall.Credential{Uid: account.uid, Gid: account.gid}}
	if err := web.Start(); err != nil {
		_ = connection.Close()
		return nil, nil, err
	}
	return web, connection, nil
}

// unixConnection makes a connection of a socket, whose file it closes.
func unixConnection(file *os.File) (*net.UnixConn, error) {
	defer file.Close()
	connection, err := net.FileConn(file)
	if err != nil {
		return nil, err
	}
	unix, ok := connection.(*net.UnixConn)
	if !ok {
		_ = connection.Close()
		return nil, errors.New("not a Unix socket")
	}
	return unix, nil
}

// rootServer is the end of the root process.
type rootServer struct {
	connection   *net.UnixConn
	web          systemUser
	users        *siteUsers   // nil if the sites can't have users
	withoutUsers string       // Why
	dir          atomicString // The sites directory; "" until the web process says it, or if its sites can't have users

	runsMutex sync.Mutex
	runs      map[uint64]*rootRun // By the ID of the request that started each, until it is released
	ended     bool                // The web process has: nothing else is started
}

// serve answers the web process until it closes its end.
func (server *rootServer) serve() {
	message, rights := make([]byte, maxRootMessage), make([]byte, syscall.CmsgSpace(4*programFiles))
	for {
		size, rightsSize, _, _, err := server.connection.ReadMsgUnix(message, rights)
		if err != nil || size == 0 {
			return
		}
		files := receivedFiles(rights[:rightsSize])
		request, err := parseRootRequest(message[:size])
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
	case "open":
		answer.file, err = openPortSocket(request.Port)
	case "dir":
		answer.Error = server.useDir(request.Dir)
	case "user":
		var account siteUser
		if account, answer.Of, err = server.userOf(request.Site); err == nil {
			answer.User, answer.Number = account.Name, account.ID
			answer.Given, answer.Known = server.users.given(request.Folder)
		}
	case "rename":
		if err = server.usable(); err == nil {
			err = server.users.rename(request.Site, server.dir.Get(), request.Name)
		}
	case "password":
		if err = server.usable(); err == nil {
			err = server.users.setPassword(request.Site, server.dir.Get(), request.Password)
		}
	case "give":
		answer, err = server.give(request)
	case "take":
		err = server.take(request.Folder)
	case "run":
		answer.started, err = server.run(request, files)
	case "end":
		err = server.endSite(request.Site)
	}
	if err != nil {
		return rootMessage{Error: err.Error()}
	}
	return answer
}

// send sends a message, with its file, which it closes.
func (server *rootServer) send(message rootMessage) {
	file := message.file
	var rights []byte
	if file != nil {
		defer file.Close()
		rights = syscall.UnixRights(int(file.Fd())) // #nosec G115 -- a descriptor
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return
	}
	if _, _, err := server.connection.WriteMsgUnix(encoded, rights, nil); err != nil && !errors.Is(err, syscall.EPIPE) { // It has ended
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
	case "open":
		valid = request.Port == "http" || request.Port == "https"
	case "dir":
		valid = filepath.IsAbs(request.Dir)
	case "user", "rename", "password", "run", "end": // Their other fields are checked by who uses them
		valid = validSiteFolder(request.Site)
	case "give":
		valid = validSiteFolder(request.Site) && filepath.IsAbs(request.Folder) && !slices.ContainsFunc(request.Writable, func(folder string) bool { return !validWritableFolder(folder) })
	case "take":
		valid = filepath.IsAbs(request.Folder)
	case "kill", "release":
		valid = request.Run != 0
	}
	if request.ID == 0 || !valid {
		return rootRequest{}, errors.New("without an ID, or not something that Turbo asks for")
	}
	return request, nil
}

// openPortSocket opens the address of a port, and keeps no copy: once the web process closes its own, it is free.
func openPortSocket(port string) (*os.File, error) {
	address := httpAddr
	if port == "https" {
		address = httpsAddr
	}
	listener, err := net.Listen("tcp", address) // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR narrow it
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		return nil, errors.New("not a TCP port")
	}
	return tcp.File()
}

// ---------------------------------------------------------------- The web process

// rootConnection is the end of the web process.
type rootConnection struct {
	connection *net.UnixConn
	stops      stopRequests
	lastID     atomic.Uint64

	mutex    sync.Mutex // Guards what follows, and isn't held to write: read, which takes it, has to go on
	waiting  map[uint64]chan rootMessage
	programs map[uint64]*siteProgram // Those that the root process started, until they end
	closed   bool
}

// rootProcess is what the web process asks the root process through; nil in a Turbo of a single process.
var rootProcess *rootConnection

var errRootProcessGone = errors.New("the root process has ended")

// connectToRootProcess takes the socket that the root process left open, if it was that process who started this one.
func connectToRootProcess() (*rootConnection, error) {
	connection, err := unixConnection(os.NewFile(webSocketFile, "root process"))
	if err != nil {
		return nil, err
	}
	raw, err := connection.SyscallConn()
	if err != nil {
		return nil, err
	}
	var peer *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(descriptor uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(descriptor), syscall.SOL_SOCKET, syscall.SO_PEERCRED) // #nosec G115 -- a descriptor
	}); err != nil {
		return nil, err
	}
	if peerErr != nil {
		return nil, peerErr
	}
	if peer.Uid != 0 || int(peer.Pid) != os.Getppid() {
		return nil, errors.New("it wasn't started by a Turbo that runs as root")
	}
	root := newRootConnection(connection)
	go root.read()
	return root, nil
}

func newRootConnection(connection *net.UnixConn) *rootConnection {
	return &rootConnection{connection: connection, waiting: map[uint64]chan rootMessage{}, programs: map[uint64]*siteProgram{}}
}

// read hands out what the root process says until it ends, which ends this process too.
func (root *rootConnection) read() {
	message, rights := make([]byte, maxRootMessage), make([]byte, syscall.CmsgSpace(4))
	for {
		size, rightsSize, _, _, err := root.connection.ReadMsgUnix(message, rights)
		if err != nil || size == 0 {
			break
		}
		var received rootMessage
		if files := receivedFiles(rights[:rightsSize]); len(files) > 0 {
			received.file = files[0]
		}
		if err := json.Unmarshal(message[:size], &received); err != nil {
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

// receivedFiles are the files that came with a message.
func receivedFiles(rights []byte) (files []*os.File) {
	messages, err := syscall.ParseSocketControlMessage(rights)
	if err != nil {
		return nil
	}
	for i := range messages {
		descriptors, err := syscall.ParseUnixRights(&messages[i])
		if err != nil {
			continue
		}
		for _, descriptor := range descriptors {
			files = append(files, os.NewFile(uintptr(descriptor), "received")) // #nosec G115 -- a descriptor just received
		}
	}
	return files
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
	encoded, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if len(encoded) > maxRootMessage {
		return errors.New("a request too long for the root process")
	}
	var rights []byte
	if len(files) > 0 {
		descriptors := make([]int, len(files))
		for i, file := range files {
			descriptors[i] = int(file.Fd()) // #nosec G115 -- a descriptor
		}
		rights = syscall.UnixRights(descriptors...)
	}
	_, _, err = root.connection.WriteMsgUnix(encoded, rights, nil)
	runtime.KeepAlive(files)
	return err
}

// open asks for a port, "http" or "https".
func (root *rootConnection) open(port string) (net.Listener, error) {
	answer, err := root.ask(rootRequest{Do: "open", Port: port})
	if err != nil {
		return nil, err
	}
	if answer.file == nil {
		return nil, errors.New("the root process sent no port")
	}
	defer answer.file.Close() // The listener has a copy
	return net.FileListener(answer.file)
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
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer read.Close()
	go func() { // It may not fit in the pipe
		_, _ = write.Write(description)
		_ = write.Close()
	}()
	files := []*os.File{read, program.Stdin, program.Stdout, program.Stderr}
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
	root.mutex.Lock()
	root.programs[started.id] = started // Before its answer: the program may end at once
	root.mutex.Unlock()
	if _, err := root.ask(rootRequest{ID: started.id, Do: "run", Site: site}, files...); err != nil {
		root.mutex.Lock()
		delete(root.programs, started.id)
		root.mutex.Unlock()
		return nil, err
	}
	return started, nil
}

// openPort opens a port, "http" or "https", at its address: the root process does it, if there is one.
func openPort(port string, address string) (net.Listener, error) {
	if rootProcess != nil {
		return rootProcess.open(port)
	}
	return net.Listen("tcp", address) // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR narrow it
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

// ---------------------------------------------------------------- Privileges

// The capabilities that the root process keeps (capabilities(7)): to give files to accounts, to reach them, to end
// what they run, to change to them, and to open ports below 1024.
const (
	capabilityChown          = 0
	capabilityDACOverride    = 1
	capabilityKill           = 5
	capabilitySetGID         = 6
	capabilitySetUID         = 7
	capabilityNetBindService = 10

	rootCapabilities = 1<<capabilityChown | 1<<capabilityDACOverride | 1<<capabilityKill | 1<<capabilitySetGID | 1<<capabilitySetUID | 1<<capabilityNetBindService
)

// Options of prctl(2)
const (
	prCapBoundingRead = 23
	prCapBoundingDrop = 24
	prSetNoNewPrivs   = 38
	prGetNoNewPrivs   = 39
)

// limitRootPrivileges gives up every capability but rootCapabilities, and the possibility of gaining any. They belong
// to each thread, and a process is given those of the thread that started its program: it starts again, from a thread
// that has given them up. Once it has, or if the system lets it give up nothing, there is nothing to do.
func limitRootPrivileges() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	changed := false
	var kept syscall.Errno
	header, sets, errno := threadCapabilities()
	if errno == 0 && sets[0].inheritable|sets[1].inheritable != 0 { // A new program keeps them, whatever the limit says
		sets[0].inheritable, sets[1].inheritable = 0, 0
		// #nosec G103 -- capset takes these structures by address (capabilities(7))
		if _, _, errno = syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&sets[0])), 0); errno == 0 {
			changed = true
		}
	}
	if errno != 0 {
		kept = errno
	}
	for capability := uintptr(0); ; capability++ {
		present, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prCapBoundingRead, capability, 0)
		if errno != 0 { // After the last one
			break
		}
		if present == 0 || uint64(rootCapabilities)&(1<<capability) != 0 {
			continue
		}
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prCapBoundingDrop, capability, 0); errno != 0 {
			kept = errno
		} else {
			changed = true
		}
	}
	if set, _, _ := syscall.RawSyscall(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0); set != 1 {
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); errno != 0 {
			kept = errno
		} else {
			changed = true
		}
	}
	if !changed {
		if kept != 0 {
			slog.Warn("The root process can't give up the privileges it doesn't use", "error", kept)
		}
		return
	}
	err := syscall.Exec(ownProgram, os.Args, os.Environ()) // #nosec G204 -- this same program
	slog.Error("Can't start again with fewer privileges: Turbo does not start", "error", err)
	os.Exit(1)
}

// threadCapabilities are the sets of the thread that asks, and the header to change them.
func threadCapabilities() (header capabilityHeader, sets [2]capabilityData, errno syscall.Errno) {
	header.version = linuxCapabilityVersion3
	// #nosec G103 -- capget takes these structures by address (capabilities(7))
	_, _, errno = syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&sets[0])), 0)
	header.pid = 0
	return header, sets, errno
}

// userChangeProblem is why this process, root, can't start programs with other users, or "".
func userChangeProblem() string {
	_, sets, errno := threadCapabilities()
	if errno == 0 && (sets[0].effective&(1<<capabilitySetUID) == 0 || sets[0].effective&(1<<capabilitySetGID) == 0) {
		return "without the privileges to change to other users (CAP_SETUID and CAP_SETGID)"
	}
	if mapped, err := os.ReadFile("/proc/self/uid_map"); err == nil && lastMappedID(string(mapped)) == 0 {
		return "in a container that has no other users"
	}
	return ""
}

// lastMappedID is the highest number that a user can have here, from a uid_map (user_namespaces(7)): lines with the
// first number inside, the first one outside, and how many.
func lastMappedID(mapped string) uint64 {
	var last uint64
	for line := range strings.Lines(mapped) {
		if fields := strings.Fields(line); len(fields) == 3 {
			first, errFirst := strconv.ParseUint(fields[0], 10, 64)
			count, errCount := strconv.ParseUint(fields[2], 10, 64)
			if errFirst == nil && errCount == nil && count > 0 {
				last = max(last, first+count-1)
			}
		}
	}
	return last
}

// ---------------------------------------------------------------- The account of the web process

// systemUser is an account of the system, or only its numbers, with the one of the user as its name.
type systemUser struct {
	name     string
	uid, gid uint32
}

// ownerOf is the account that owns a file, with its own group, or with that of the file if it isn't in the system.
func ownerOf(info fs.FileInfo) (systemUser, error) {
	status, ok := sysStat(info)
	if !ok {
		return systemUser{}, errors.New("the system doesn't say whose it is")
	}
	number := strconv.FormatUint(uint64(status.Uid), 10)
	owner := systemUser{name: number, uid: status.Uid, gid: status.Gid}
	if entry, err := user.LookupId(number); err == nil {
		owner.name = entry.Username
		if gid, err := strconv.ParseUint(entry.Gid, 10, 32); err == nil {
			owner.gid = uint32(gid)
		}
	}
	if owner.gid == 0 && owner.uid != 0 { // Nothing of the web process belongs to root
		owner.gid = owner.uid
	}
	return owner, nil
}

// webAccount is the account of the web process: the one that owns the sites directory. A directory of root is given to
// the account "turbo", made if it isn't there, but only if it has nothing that isn't Turbo's: started by mistake in
// another folder, Turbo changes nothing. The folder looked at is the one given, even if its name is given to another
// meanwhile.
func webAccount(dir string) (systemUser, error) {
	inside, err := os.OpenRoot(dir)
	if err != nil {
		return systemUser{}, errors.New("the sites directory can't be used: " + err.Error())
	}
	defer inside.Close()
	info, err := inside.Stat(".")
	if err != nil {
		return systemUser{}, errors.New("the sites directory can't be used: " + err.Error())
	}
	owner, err := ownerOf(info)
	if err != nil {
		return systemUser{}, errors.New("the sites directory can't be used: " + err.Error())
	}
	if owner.uid != 0 {
		return owner, nil
	}
	program, _ := os.Executable()
	programInside := errors.New("the sites directory (" + dir + ") belongs to root and has this program in it, which the web process could then replace. Put the program elsewhere, as in /usr/local/bin")
	if filepath.Dir(program)+"/" == dir {
		return systemUser{}, programInside
	}
	const give = ". If all of it is for Turbo, give it to an account that isn't root (sudo chown -R <user>: "
	if foreign, err := notTurbos(inside, dir); err != nil {
		return systemUser{}, errors.New("the sites directory can't be listed: " + err.Error())
	} else if foreign != "" {
		return systemUser{}, errors.New("the sites directory (" + dir + ") belongs to root and has things that aren't Turbo's, as " + foreign + give + dir + ") or start Turbo in another directory")
	}
	if strings.HasPrefix(program, dir) { // In a site
		return systemUser{}, programInside
	}
	account, err := turboAccount(dir)
	if err != nil {
		return systemUser{}, err
	}
	left, err := giveFolder(inside, account)
	if err != nil {
		slog.Warn("Not all of the sites directory could be given to the user of the web process", "directory", dir, "user", account.name, "left", left, "error", err)
	}
	info, err = inside.Stat(".")
	if status, ok := sysStat(info); err == nil && ok && status.Uid != account.uid {
		slog.Warn("The disk of the sites directory doesn't keep whose its files are", "directory", dir)
	} else {
		slog.Info("The sites directory, which belonged to root, belongs now to the user of the web process", "directory", dir, "user", account.name)
	}
	return account, nil
}

// notTurbos names something of a sites directory that isn't Turbo's, or "": it makes the files turbo.*, and a site is
// a folder with an @ inside, or in a folder of it.
func notTurbos(inside *os.Root, dir string) (string, error) {
	entries, err := fs.ReadDir(inside.FS(), ".")
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "turbo.") || name == "lost+found" { // The second, of a disk of its own
			continue
		}
		valid, _ := hostOk(strings.ToLower(putWildcards(name)))
		if valid && entry.Type()&fs.ModeSymlink != 0 { // Only the link is given, not what it leads to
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

// giveFolder gives an account what root has in a folder, and the folder at the end: interrupted, the next start goes on.
// It follows no links, doesn't leave the folder, and leaves out the files that also have a name elsewhere. turbo.dev
// stays with root, as it changes the panel. It returns how many things couldn't be given.
func giveFolder(inside *os.Root, account systemUser) (left int, failure error) {
	give := func(path string, info fs.FileInfo, err error) {
		if status, ok := sysStat(info); err == nil && ok && status.Uid == 0 {
			if status.Nlink > 1 && !info.IsDir() {
				err = errors.New(path + " has several hard links")
			} else {
				err = inside.Lchown(path, int(account.uid), int(account.gid))
			}
		}
		if err != nil {
			left, failure = left+1, err
		}
	}
	_ = fs.WalkDir(inside.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		switch {
		case path == ".":
			return err
		case path == devGUIDirName || path == "lost+found":
			return fs.SkipDir
		case err != nil: // A folder that can't be listed, seen before
			left, failure = left+1, err
			return nil
		}
		info, err := entry.Info()
		give(path, info, err)
		return nil
	})
	info, err := inside.Stat(".")
	give(".", info, err)
	return left, failure
}

func sysStat(info fs.FileInfo) (*syscall.Stat_t, bool) {
	if info == nil {
		return nil, false
	}
	status, ok := info.Sys().(*syscall.Stat_t)
	return status, ok
}

// turboAccount is the account "turbo", made if the system hasn't got it. Without the tools for that, it is a number.
func turboAccount(home string) (systemUser, error) {
	if account, found, err := lookupAccount(webAccountName); found || err != nil {
		return account, err
	}
	tool, err := systemTool("useradd")
	if err != nil {
		return numberedAccount()
	}
	arguments := []string{"--system", "--no-create-home", "--home-dir", strings.TrimSuffix(home, "/"), "--shell", noLoginShell(), "--comment", serverName}
	if _, err := user.LookupGroup(webAccountName); err == nil {
		arguments = append(arguments, "--gid", webAccountName)
	} else {
		arguments = append(arguments, "--user-group")
	}
	made := exec.Command(tool, append(arguments, webAccountName)...) // #nosec G204 -- a program of the system, with fixed arguments but the sites directory
	made.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	output, runErr := made.CombinedOutput()
	account, found, err := lookupAccount(webAccountName) // Also if it failed: another Turbo may have made it meanwhile
	if found || err != nil {
		if runErr == nil {
			slog.Info("Account made for the web process", "user", webAccountName, "uid", account.uid)
		}
		return account, err
	}
	slog.Warn("Can't make an account for the web process: it will only have a number", "user", webAccountName, "error", runErr, "output", strings.TrimSpace(string(output)))
	return numberedAccount()
}

// lookupAccount finds an account by its name. One that is root under another name is an error.
func lookupAccount(name string) (account systemUser, found bool, err error) {
	entry, lookupErr := user.Lookup(name)
	if lookupErr != nil {
		return systemUser{}, false, nil
	}
	uid, uidErr := strconv.ParseUint(entry.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(entry.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return systemUser{}, false, errors.New("the account " + name + " is root's, or in its group: the web process can't have it")
	}
	return systemUser{name: name, uid: uint32(uid), gid: uint32(gid)}, true, nil
}

// numberedAccount is a number that no account has, the last one of a range that systems give to no one. Where numbers
// end at 65535, as in some containers, of another range.
func numberedAccount() (systemUser, error) {
	first, last := uint64(65536), uint64(99999)
	if mapped, err := os.ReadFile("/proc/self/uid_map"); err == nil && lastMappedID(string(mapped)) < last {
		first, last = 50000, 59999
	}
	for number := last; number >= first; number-- {
		text := strconv.FormatUint(number, 10)
		if _, err := user.LookupId(text); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(text); err == nil {
			continue
		}
		return systemUser{name: text, uid: uint32(number), gid: uint32(number)}, nil // #nosec G115 -- at most 99999
	}
	return systemUser{}, errors.New("there is no free number for the user of the web process")
}

// systemTool finds a program that manages accounts, also if the PATH hasn't its folder.
func systemTool(name string) (string, error) {
	for _, folder := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} {
		if info, err := os.Stat(folder + name); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return folder + name, nil
		}
	}
	return "", exec.ErrNotFound
}

func noLoginShell() string {
	if path, err := systemTool("nologin"); err == nil {
		return path
	}
	return "/bin/false"
}

// environment is Turbo's, with the user and the home of the account, and without a folder for temporary files that
// only root can use.
func (account systemUser) environment(home string) []string {
	var kept []string
	for _, variable := range os.Environ() {
		name, value, _ := strings.Cut(variable, "=")
		if name == "TMPDIR" || name == "TMP" || name == "TEMP" {
			if info, err := os.Stat(value); err != nil || !account.can(info, 0o3) {
				continue
			}
		}
		kept = append(kept, variable)
	}
	if entry, err := user.LookupId(account.name); err == nil && entry.HomeDir != "" {
		home = entry.HomeDir
	} else if entry, err := user.Lookup(account.name); err == nil && entry.HomeDir != "" {
		home = entry.HomeDir
	}
	return append(kept, "HOME="+home, "USER="+account.name, "LOGNAME="+account.name)
}

// can says whether the permissions of a file let an account do something with it: 4 to read, 2 to write, 1 to enter.
func (account systemUser) can(info fs.FileInfo, what fs.FileMode) bool {
	status, ok := sysStat(info)
	if !ok {
		return false
	}
	switch permissions := info.Mode().Perm(); {
	case status.Uid == account.uid:
		return permissions>>6&what == what
	case status.Gid == account.gid:
		return permissions>>3&what == what
	default:
		return permissions&what == what
	}
}

// warnAboutAccess logs what the web process won't reach, or could change and shouldn't, with the order that solves it.
func warnAboutAccess(dir string, account systemUser) {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		for folder := filepath.Dir(real); ; folder = filepath.Dir(folder) {
			if info, err := os.Stat(folder); err == nil && !account.can(info, 0o1) {
				slog.Warn("The user of the web process can't go through a folder above the sites directory. To let it: sudo chmod o+x "+folder, "user", account.name, "directory", dir)
			}
			if folder == filepath.Dir(folder) {
				break
			}
		}
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, entry := range entries {
			info, err := entry.Info()
			if status, ok := sysStat(info); err == nil && ok && status.Uid == 0 && strings.HasPrefix(entry.Name(), "turbo.") && entry.Name() != devGUIDirName {
				slog.Warn("The sites directory has files of root that Turbo may not be able to read or change. To give them to its owner: sudo chown -R "+account.name+": "+dir, "user", account.name, "one of them", entry.Name())
				break
			}
		}
	}
	if program, err := os.Executable(); err == nil {
		for path := program; ; path = filepath.Dir(path) {
			info, err := os.Stat(path)
			if status, ok := sysStat(info); err == nil && ok && (status.Uid == account.uid || account.can(info, 0o2) && info.Mode()&fs.ModeSticky == 0) {
				slog.Warn("The user of the web process can replace this program, which is started as root. Put it in a folder of root, as /usr/local/bin", "user", account.name, "program", program)
				break
			}
			if path == filepath.Dir(path) {
				break
			}
		}
	}
}
