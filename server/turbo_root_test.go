//go:build linux

package server

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testRootPair is a web process and a root process that talk to each other, both in the test's.
func testRootPair(t *testing.T) (*rootConnection, *rootServer) {
	t.Helper()
	ends, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var connections [2]*net.UnixConn
	for i, end := range ends {
		if connections[i], err = unixConnection(os.NewFile(uintptr(end), "test")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connections[i].Close() })
	}
	server := &rootServer{connection: connections[0]}
	go server.serve()
	web := newRootConnection(connections[1])
	web.stops.sendTo(make(chan os.Signal, 5)) // Without it, the end of the connection would end the tests, with a 0
	go web.read()
	return web, server
}

// The root process opens the two ports, says why it can't, and keeps no copy: closed, they can be opened again.
func TestRootProcessOpensThePorts(t *testing.T) {
	savedHTTP, savedHTTPS := httpAddr, httpsAddr
	t.Cleanup(func() { httpAddr, httpsAddr = savedHTTP, savedHTTPS })
	httpAddr, httpsAddr = "127.0.0.1:"+freePort(t), "127.0.0.1:"+freePort(t)
	web, server := testRootPair(t)
	for range 2 {
		for port, address := range map[string]string{"http": httpAddr, "https": httpsAddr} {
			listener, err := web.open(port)
			if err != nil {
				t.Fatalf("%s: %v", port, err)
			}
			go func() {
				if connection, err := listener.Accept(); err == nil {
					io.WriteString(connection, port)
					connection.Close()
				}
			}()
			connection, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatalf("%s: %v", port, err)
			}
			if got, _ := io.ReadAll(connection); string(got) != port {
				t.Errorf("%s says %q", port, got)
			}
			connection.Close()
			if _, err := web.open(port); err == nil || !strings.Contains(err.Error(), "address already in use") {
				t.Errorf("%s, already open: %v; expected why it can't be", port, err)
			}
			listener.Close()
		}
	}
	server.connection.Close()
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		if _, err := web.open("http"); errors.Is(err, errRootProcessGone) {
			return
		}
	}
	t.Error("with the root process gone, asking for a port doesn't say so")
}

// What the web process may ask for, and nothing else.
func TestRootRequests(t *testing.T) {
	for message, valid := range map[string]bool{
		`{"id":1,"do":"open","port":"http"}`: true, `{"id":2,"do":"open","port":"https"}`: true,
		`{"id":1,"do":"open","port":"ssh"}`: false, `{"id":0,"do":"open","port":"http"}`: false, `{"do":"open","port":"http"}`: false, `{"id":1}`: false, ``: false, `null`: false,
		`{"id":1,"do":"open","port":"http","address":":22"}`: false, `{"id":1,"do":"open","port":"http"}{"id":2,"do":"open","port":"http"}`: false,
		`{"id":-1,"do":"open","port":"http"}`: false, `[]`: false, `{"id":1,"do":"shell","site":"a.test"}`: false,
		`{"id":1,"do":"dir","dir":"/srv/"}`: true, `{"id":1,"do":"dir","dir":"srv"}`: false, `{"id":1,"do":"dir"}`: false,
		`{"id":1,"do":"user","site":"a.test"}`: true, `{"id":1,"do":"user","site":"#.a.test/shop"}`: true, `{"id":1,"do":"end","site":"localhost"}`: true,
		`{"id":1,"do":"user","site":"a.test","number":0}`: false, `{"id":1,"do":"run","site":""}`: false, `{"id":1,"do":"run","site":"a.test/"}`: false,
		`{"id":1,"do":"run","site":"a/b/c"}`: false, `{"id":1,"do":"run","site":"../etc"}`: false, `{"id":1,"do":"run","site":"a.test/.."}`: false,
		`{"id":1,"do":"run","site":"a.test/@"}`: false, `{"id":1,"do":"run","site":"A.test"}`: false, `{"id":1,"do":"run","site":"a\\nroot:x:0"}`: false, `{"id":1,"do":"run","site":"a:b"}`: false,
		`{"id":1,"do":"give","site":"a.test","folder":"/srv/a.test/@","writable":["uploads","/"]}`: true, `{"id":1,"do":"give","site":"a.test","folder":"/srv/a.test/@"}`: true,
		`{"id":1,"do":"give","site":"a.test","folder":"/srv/a.test/@","writable":["../b.test/@"]}`: false, `{"id":1,"do":"give","site":"a.test","folder":"/srv/a.test/@","writable":["/etc"]}`: false,
		`{"id":1,"do":"give","site":"a.test","folder":"a.test/@"}`: false, `{"id":1,"do":"take","folder":"/srv/a.test"}`: true, `{"id":1,"do":"take"}`: false,
		`{"id":1,"do":"kill","run":4}`: true, `{"id":1,"do":"release","run":4}`: true, `{"id":1,"do":"kill"}`: false, `{"id":1,"do":"kill","run":-4}`: false,
	} {
		if _, err := parseRootRequest([]byte(message)); (err == nil) != valid {
			t.Errorf("%s: %v; expected it to be valid: %v", message, err, valid)
		}
	}
}

func FuzzRootRequest(f *testing.F) {
	for _, message := range []string{`{"id":1,"do":"open","port":"http"}`, `{"id":2,"do":"user","site":"a.test/shop"}`, `{"id":1,"do":"give","site":"a","folder":"/a/@","writable":["b/c"]}`,
		`{"id":1,"do":"run","site":"a.test"}`, `{"id":1,"do":"open","port":22}`, `{}`, ``} {
		f.Add([]byte(message))
	}
	f.Fuzz(func(t *testing.T, message []byte) {
		request, err := parseRootRequest(message)
		if err != nil {
			return
		}
		wrong := request.ID == 0 || strings.Contains(request.Site, "..") && strings.Contains(request.Site, "/.") || strings.HasPrefix(request.Site, "/") && request.Do != "open"
		for _, folder := range request.Writable {
			wrong = wrong || request.Do == "give" && (strings.Contains("/"+folder+"/", "/../") || len(folder) > 1 && folder[0] == '/')
		}
		if known := " open dir user rename password give take run kill release end "; wrong || !strings.Contains(known, " "+request.Do+" ") {
			t.Errorf("%q is taken as %+v", message, request)
		}
	})
}

// One order to stop that arrives through two ways is one; the same way again is a second one, not to wait any more.
func TestStopRequests(t *testing.T) {
	for _, test := range []struct {
		sources  string
		expected int
	}{{"r", 1}, {"rr", 2}, {"dr", 1}, {"rd", 1}, {"drr", 2}, {"dd", 2}, {"re", 1}, {"e", 1}, {"dre", 1}} {
		stop := make(chan os.Signal, 5)
		var stops stopRequests
		stops.sendTo(stop)
		for _, source := range test.sources {
			stops.ask(string(source), syscall.SIGTERM)
		}
		if len(stop) != test.expected {
			t.Errorf("%s: %d orders; expected %d", test.sources, len(stop), test.expected)
		}
	}
}

// A sites directory of root is only given away if all that it has is Turbo's.
func TestNotTurbos(t *testing.T) {
	for _, test := range []struct{ things, foreign string }{
		{"", ""},
		{"turbo.config turbo.visits turbo.certificates/live/ turbo.dev/ lost+found/", ""},
		{"example.com/@/ #.example.org/@/ localhost/@/index.html shop.test/api/@/", ""},
		{"example.com/@/ .bashrc", ".bashrc"},
		{"example.com/@/ linked.test", ""}, // Below, a link to a site outside
		{"etc/", "etc"}, {"localhost/index.html", "localhost"}, {"example.com", "example.com"},
		{"turbo", "turbo"},
	} {
		dir := t.TempDir() + "/"
		for _, thing := range strings.Fields(test.things) {
			os.MkdirAll(filepath.Dir(dir+thing), 0755)
			if thing == "linked.test" {
				outside := t.TempDir()
				os.Mkdir(outside+"/@", 0755)
				os.Symlink(outside, dir+thing)
			} else if !strings.HasSuffix(thing, "/") {
				os.WriteFile(dir+thing, nil, 0644)
			}
		}
		inside, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer inside.Close()
		if foreign, err := notTurbos(inside, dir); err != nil || foreign != test.foreign {
			t.Errorf("%s: %q %v; expected %q", test.things, foreign, err, test.foreign)
		}
	}
}

// The highest number of a user, by the uid_map of the system, of a container of Docker, and of others.
func TestLastMappedID(t *testing.T) {
	for mapped, expected := range map[string]uint64{
		"         0          0 4294967295\n":                              4294967294,
		"         0     100000      65536\n":                              65535,
		"         0       1000          1\n":                              0,
		"         0       1000          1\n         1     100000 65536\n": 65536,
		"": 0, "nothing": 0,
	} {
		if last := lastMappedID(mapped); last != expected {
			t.Errorf("%q: %d; expected %d", mapped, last, expected)
		}
	}
}

// The argument of the web process is refused to anyone but the root process.
func TestWebProcessArgumentByHand(t *testing.T) {
	cmd := exec.Command(builtTurbo(t), webProcessArgument)
	cmd.Dir, cmd.Env = t.TempDir(), testEnviron()
	out, err := cmd.CombinedOutput()
	if cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "only for Turbo itself") {
		t.Errorf("%v\n%s", err, out)
	}
	if entries, _ := os.ReadDir(cmd.Dir); len(entries) != 0 {
		t.Errorf("it left %v", entries)
	}
}

// ---------------------------------------------------------------- As root (wsl -u root)

// rootTestUser is a number, without an account, that owns the sites directories of these tests: with one of root, Turbo
// would make an account in the system.
const rootTestUser = 54321

func needsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (wsl -u root)")
	}
}

// inOwnSystem runs a test that needs root again, in a process with an /etc of its own, a copy, and an empty /var/lib:
// the accounts that it makes, and what Turbo keeps, are only there, and go with it. It reports whether it did: the
// caller has nothing else to do then.
func inOwnSystem(t *testing.T) bool {
	t.Helper()
	needsRoot(t)
	if os.Getenv(ownSystemVariable) != "" {
		return false
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const script = `set -e; mount --make-rprivate /; cp -a /etc "$OWN/"; mount --bind "$OWN/etc" /etc; mount -t tmpfs -o mode=755 tmpfs /var/lib; exec "$@"`
	again := exec.Command("unshare", "--mount", "bash", "-c", script, "bash", program, "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1", "-test.timeout=5m")
	again.Env = append(os.Environ(), ownSystemVariable+"="+builtTurbo(t), "OWN="+t.TempDir())
	output, err := again.CombinedOutput()
	switch {
	case err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()) && !strings.Contains(string(output), "--- SKIP: "+t.Name()):
		t.Errorf("%v\n%s", err, output)
	case strings.Contains(string(output), "--- SKIP: "+t.Name()):
		t.Skipf("%s", output)
	default:
		t.Logf("%s", output)
	}
	return true
}

// rootSites is a sites directory of rootTestUser that it can reach, and a cgiecho that it can run.
func rootSites(t *testing.T) (dir string, cgiecho string) {
	t.Helper()
	folder, err := os.MkdirTemp("", "turbo-root-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	os.Chmod(folder, 0755)
	program, err := os.ReadFile(toolPath("cgiecho"))
	if err != nil {
		t.Fatal(err)
	}
	dir, cgiecho = folder+"/sites", folder+"/cgiecho"
	os.WriteFile(cgiecho, program, 0755)
	os.Mkdir(dir, 0755)
	os.Chown(dir, rootTestUser, rootTestUser)
	return dir, cgiecho
}

// giveSites makes a site with a script in dir, all of rootTestUser.
func giveSites(t *testing.T, dir string, cgiecho string) {
	t.Helper()
	os.MkdirAll(dir+"/localhost/@", 0755)
	os.WriteFile(dir+"/localhost/@/index.html", []byte("hello"), 0644)
	os.WriteFile(dir+"/localhost/@/x.cgi", []byte("the source"), 0644)
	os.WriteFile(dir+"/turbo.config", []byte(`{"^":{"v":"2"},"localhost":{"":{"?":{"cgi":"`+cgiecho+`"},"-":{"index.html":"1"}}}}`), 0600)
	filepath.WalkDir(dir, func(path string, _ os.DirEntry, _ error) error { return os.Lchown(path, rootTestUser, rootTestUser) })
}

// processStatus reads fields of /proc/<pid>/status.
func processStatus(t *testing.T, pid int, names ...string) string {
	t.Helper()
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, name := range names {
		_, rest, _ := strings.Cut("\n"+string(status), "\n"+name+":")
		line, _, _ := strings.Cut(rest, "\n")
		values = append(values, strings.Join(strings.Fields(line), " "))
	}
	return strings.Join(values, " | ")
}

// webProcessOf is the PID of the web process of a root process, which may have others: scripts, or a program that makes
// an account.
func webProcessOf(t *testing.T, root int) int {
	t.Helper()
	found, _ := exec.Command("pgrep", "-P", strconv.Itoa(root)).Output()
	for _, child := range strings.Fields(string(found)) {
		if arguments, _ := os.ReadFile("/proc/" + child + "/cmdline"); strings.Contains(string(arguments), "\x00"+webProcessArgument+"\x00") {
			pid, _ := strconv.Atoi(child)
			return pid
		}
	}
	t.Fatalf("the web process of %d isn't one of %q", root, found)
	return 0
}

func alive(pid int) bool {
	state, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(state), ") ")
	return !strings.HasPrefix(rest, "Z")
}

// startRootTurbo starts Turbo as root in dir, on a port below 1024, and waits until it answers.
func startRootTurbo(t *testing.T, dir string, environment ...string) *turboProcess {
	t.Helper()
	return startRootCommand(t, exec.Command(builtTurbo(t)), dir, environment...)
}

func startRootCommand(t *testing.T, command *exec.Cmd, dir string, environment ...string) *turboProcess {
	t.Helper()
	const addr = "127.0.0.1:987"
	p := &turboProcess{cmd: command, base: "http://" + addr, out: &syncBuffer{}, done: make(chan error, 1)}
	p.cmd.Dir = dir
	p.cmd.Env = append(append(testEnviron(), "TURBO_HTTP_ADDR="+addr, "TURBO_HTTPS_ADDR=127.0.0.1:988"), environment...)
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(p.stop)
	for start := time.Now(); time.Since(start) < 15*time.Second; time.Sleep(50 * time.Millisecond) {
		if _, ended := p.exited(); ended {
			return p
		}
		if response, err := (&http.Client{Timeout: time.Second}).Get(p.base + "/"); err == nil {
			response.Body.Close()
			return p
		}
	}
	t.Fatalf("Turbo doesn't answer\n%s", p.out.String())
	return nil
}

func (p *turboProcess) endsWithin(wait time.Duration) bool {
	for start := time.Now(); time.Since(start) < wait; time.Sleep(20 * time.Millisecond) {
		if _, ended := p.exited(); ended {
			return true
		}
	}
	return false
}

// As root there are two processes. The first one is root with six capabilities and no way to gain more; the web one has
// the user of the sites directory, no groups and no privileges, and serves a port that it couldn't open. A script runs
// as the user of its site, whatever the variable says. If its site can't have one, as that of the web process, if it is
// allowed to at all.
func TestTwoProcessesAsRoot(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	dir, cgiecho := rootSites(t)
	giveSites(t, dir, cgiecho)
	command := exec.Command(builtTurbo(t))
	if setpriv, err := exec.LookPath("setpriv"); err == nil { // What it is started with to be inherited goes too
		command = exec.Command(setpriv, "--inh-caps=+sys_admin,+chown", "--ambient-caps=+sys_admin", command.Path)
	}
	p := startRootCommand(t, command, dir)
	root := p.cmd.Process.Pid
	web := webProcessOf(t, root)
	if got, expected := processStatus(t, root, "Name", "Uid", "CapEff", "CapBnd", "CapInh", "CapAmb", "NoNewPrivs"), "turbo | 0 0 0 0 | 00000000000004e3 | 00000000000004e3 | 0000000000000000 | 0000000000000000 | 1"; got != expected {
		t.Errorf("the root process: %s\nexpected          %s", got, expected)
	}
	user := strings.TrimSpace(strings.Repeat(strconv.Itoa(rootTestUser)+" ", 4))
	if got, expected := processStatus(t, web, "Name", "Uid", "Gid", "Groups", "CapEff", "CapPrm", "NoNewPrivs"), "turbo | "+user+" | "+user+" |  | 0000000000000000 | 0000000000000000 | 1"; got != expected {
		t.Errorf("the web process: %s\nexpected         %s", got, expected)
	}
	runsAs := func(p *turboProcess, number int) {
		t.Helper()
		body := whenReady(t, p, "/x.cgi?procstatus=1")
		if user := strings.TrimSpace(strings.Repeat(strconv.Itoa(number)+" ", 4)); !strings.Contains(strings.ReplaceAll(body, "\t", " "), "Uid: "+user+"\n") {
			t.Errorf("a script: %s; expected it to run as %d", body, number)
		}
	}
	runsAs(p, 65536)
	if log := p.out.String(); !strings.Contains(log, "Per-user isolation of sites and subdomains") || strings.Count(log, "msg=Starting") != 1 {
		t.Errorf("the log:\n%s", log)
	}
	if sockets, _ := exec.Command("ss", "-Hltnp", "sport = :987").Output(); len(sockets) > 0 && strings.Contains(string(sockets), fmt.Sprintf("pid=%d,", root)) {
		t.Errorf("the root process keeps the port: %s", sockets)
	}

	p.stop()
	p = startRootTurbo(t, dir, withoutIsolationVariable+"=")
	runsAs(p, 65536)
	p.stop()
	os.WriteFile("/var/lib/not-a-folder", nil, 0600)
	p = startRootTurbo(t, dir, "STATE_DIRECTORY=/var/lib/not-a-folder")
	runsAs(p, rootTestUser)
	if log := p.out.String(); !strings.Contains(log, "/var/lib/not-a-folder can't be used") || !strings.Contains(log, "Scripts run as the user "+strconv.Itoa(rootTestUser)) {
		t.Errorf("the log:\n%s", log)
	}
	p.stop()
	p = startRootTurbo(t, dir, "STATE_DIRECTORY=/var/lib/not-a-folder", withoutIsolationVariable+"=")
	if response, body, err := rawGet(p.base, "localhost", "/x.cgi"); err != nil || response.StatusCode != 500 || strings.Contains(body, "the source") {
		t.Errorf("a script without the variable: %v %q; expected a 500", err, body)
	}
}

// whenReady is the answer to a request, once the user of its site is set.
func whenReady(t *testing.T, p *turboProcess, path string) string {
	t.Helper()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		response, body, err := rawGet(p.base, "localhost", path)
		if err == nil && response.StatusCode == 200 {
			return body
		}
		if err != nil || response.StatusCode != 503 || time.Since(start) > 10*time.Second {
			t.Fatalf("%s: %v %v %q\n%s", path, err, response, body, p.out.String())
		}
	}
}

// However Turbo ends, both processes do, and the exit code says whether it was asked to.
func TestBothProcessesEnd(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	for _, test := range []struct {
		what    string
		end     func(root, web int)
		code    int
		expects string
	}{
		{"SIGTERM to the first one", func(root, _ int) { syscall.Kill(root, syscall.SIGTERM) }, 0, "msg=Stopped"},
		{"SIGINT to the first one", func(root, _ int) { syscall.Kill(root, syscall.SIGINT) }, 0, "msg=Stopped"},
		{"SIGTERM to both", func(root, web int) { syscall.Kill(root, syscall.SIGTERM); syscall.Kill(web, syscall.SIGTERM) }, 0, "msg=Stopped"},
		{"SIGTERM to the web process", func(_, web int) { syscall.Kill(web, syscall.SIGTERM) }, 0, "msg=Stopped"},
		{"SIGKILL to the web process", func(_, web int) { syscall.Kill(web, syscall.SIGKILL) }, 1, "The web process was ended"},
		{"SIGKILL to the first one", func(root, _ int) { syscall.Kill(root, syscall.SIGKILL) }, -1, "The root process has ended"},
	} {
		dir, cgiecho := rootSites(t)
		giveSites(t, dir, cgiecho)
		p := startRootTurbo(t, dir)
		root := p.cmd.Process.Pid
		web := webProcessOf(t, root)
		test.end(root, web)
		if !p.endsWithin(8 * time.Second) {
			t.Fatalf("%s: Turbo goes on\n%s", test.what, p.out.String())
		}
		for start := time.Now(); alive(web) && time.Since(start) < 8*time.Second; time.Sleep(20 * time.Millisecond) {
		}
		if alive(web) {
			t.Errorf("%s: the web process goes on", test.what)
			syscall.Kill(web, syscall.SIGKILL)
		}
		if code := p.cmd.ProcessState.ExitCode(); code != test.code {
			t.Errorf("%s: exit code %d; expected %d", test.what, code, test.code)
		}
		log := p.out.String()
		if !strings.Contains(log, test.expects) || strings.Contains(log, "Second signal") {
			t.Errorf("%s: the log, where %q was expected:\n%s", test.what, test.expects, log)
		}
	}
}

// A request in progress is let end when Turbo is asked to stop, and not if it is asked twice.
func TestRequestsInProgressWhenRootIsStopped(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	for _, twice := range []bool{false, true} {
		dir, cgiecho := rootSites(t)
		giveSites(t, dir, cgiecho)
		p := startRootTurbo(t, dir)
		whenReady(t, p, "/x.cgi")
		answered := make(chan string, 1)
		go func() {
			_, body, err := rawGet(p.base, "localhost", "/x.cgi?sleep=2000")
			answered <- fmt.Sprint(len(body) > 0 && err == nil)
		}()
		time.Sleep(500 * time.Millisecond)
		syscall.Kill(p.cmd.Process.Pid, syscall.SIGINT)
		if twice {
			time.Sleep(200 * time.Millisecond)
			syscall.Kill(p.cmd.Process.Pid, syscall.SIGINT)
		}
		if whole := <-answered; whole != fmt.Sprint(!twice) {
			t.Errorf("asked twice: %v: the request in progress ended whole: %s\n%s", twice, whole, p.out.String())
		}
		if !p.endsWithin(10 * time.Second) {
			t.Errorf("asked twice: %v: Turbo goes on", twice)
		}
	}
}

// startInOwnSystem starts Turbo as root with an /etc of its own, a copy, in which it can make accounts.
func startInOwnSystem(t *testing.T, dir string, before string) (output string, code int, passwd string) {
	t.Helper()
	copied := t.TempDir()
	script := `set -e; mount --make-rprivate /; cp -a /etc "$COPY/"; mount --bind "$COPY/etc" /etc; ` + before + `
cd "$DIR"; "$TURBO" & turbo=$!
for i in $(seq 100); do kill -0 $turbo 2>/dev/null || break; curl -s -o /dev/null http://127.0.0.1:987/ && break; sleep 0.1; done
ps -o user:32=,args= --ppid $turbo || true
kill $turbo 2>/dev/null || true; wait $turbo`
	cmd := exec.Command("unshare", "--mount", "bash", "-c", script)
	cmd.Env = append(testEnviron(), "COPY="+copied, "DIR="+dir, "TURBO="+builtTurbo(t), "STATE_DIRECTORY="+copied+"/data", "TURBO_HTTP_ADDR=127.0.0.1:987", "TURBO_HTTPS_ADDR=127.0.0.1:988")
	out, _ := cmd.CombinedOutput()
	entries, _ := os.ReadFile(copied + "/etc/passwd")
	return string(out), cmd.ProcessState.ExitCode(), string(entries)
}

func ownerNumbers(path string) string {
	var info syscall.Stat_t
	if err := syscall.Lstat(path, &info); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%d:%d", info.Uid, info.Gid)
}

// A sites directory of root is given to the account turbo, made for it, unless it has something that isn't Turbo's:
// then nothing changes and Turbo doesn't start.
func TestSitesDirectoryOfRoot(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	real, _ := os.ReadFile("/etc/passwd")
	setup := func() string {
		dir, cgiecho := rootSites(t)
		giveSites(t, dir, cgiecho)
		os.MkdirAll(dir+"/turbo.dev", 0755)
		os.MkdirAll(dir+"/turbo.certificates/live", 0700)
		os.Symlink("/etc/hostname", dir+"/localhost/@/link")
		filepath.WalkDir(dir, func(path string, _ os.DirEntry, _ error) error { return os.Lchown(path, 0, 0) })
		return dir
	}
	outside := ownerNumbers("/etc/hostname")

	dir := setup()
	output, code, passwd := startInOwnSystem(t, dir, "")
	_, entry, made := strings.Cut("\n"+passwd, "\nturbo:x:")
	if !made && !strings.HasPrefix(string(real), "turbo:") {
		t.Fatalf("no account turbo:\n%s", output)
	}
	if fields := strings.Split(entry, ":"); made {
		for _, path := range []string{"", "/turbo.config", "/turbo.certificates/live", "/localhost"} {
			if got := ownerNumbers(dir + path); got != fields[0]+":"+fields[1] {
				t.Errorf("%s%s is of %s; expected %s:%s", dir, path, got, fields[0], fields[1])
			}
		}
	}
	for path, owner := range map[string]string{"/localhost/@/index.html": "65536:65536", "/localhost/@/link": "65536:65536"} { // It has scripts, and no "D": they write in all of its @
		if got := ownerNumbers(dir + path); got != owner {
			t.Errorf("%s%s is of %s; expected %s", dir, path, got, owner)
		}
	}
	if got := ownerNumbers(dir + "/turbo.dev"); got != "0:0" {
		t.Errorf("turbo.dev, which changes the panel, is of %s; expected root", got)
	}
	if code != 0 || !strings.Contains(output, "turbo                            ") || !strings.Contains(output, webProcessArgument) || !strings.Contains(output, "Account made for the web process") {
		t.Errorf("exit code %d:\n%s", code, output)
	}
	if now := ownerNumbers("/etc/hostname"); now != outside {
		t.Errorf("a file outside, through a link, is of %s", now)
	}

	// Without the tools for accounts, a number
	dir = setup()
	output, code, _ = startInOwnSystem(t, dir, "mkdir $COPY/none; for f in /usr/sbin /sbin; do [ -L $f ] || mount --bind $COPY/none $f; done;")
	if got := ownerNumbers(dir); got != "99999:99999" || code != 0 {
		t.Errorf("without useradd, the directory is of %s, exit code %d:\n%s", got, code, output)
	}

	dir = setup()
	os.WriteFile(dir+"/notes.txt", nil, 0644)
	output, code, _ = startInOwnSystem(t, dir, "")
	if code != 1 || !strings.Contains(output, "notes.txt") || ownerNumbers(dir) != "0:0" || ownerNumbers(dir+"/turbo.config") != "0:0" {
		t.Errorf("with something that isn't Turbo's: exit code %d, the directory of %s\n%s", code, ownerNumbers(dir), output)
	}
	if now, _ := os.ReadFile("/etc/passwd"); string(now) != string(real) {
		t.Error("the accounts of the system changed")
	}
}

// The turbo.config of a start directory of root may lead to another directory, but not one that someone else can write.
func TestSitesDirOfRoot(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	names := func(dir string) string { return `{"^":{"v":"2"},".":{"M":"` + dir + `"}}` }
	for _, test := range []struct {
		what   string
		change func(first, second string)
		end    int // Which directory it leads to
	}{
		{"a pointer", func(_, _ string) {}, 2},
		{"a pointer in a folder that others can write", func(first, _ string) { os.Chmod(first, 0777) }, 0},
		{"a pointer that others can write", func(first, _ string) { os.Chmod(first+configFileName, 0666) }, 0},
		{"a pointer of someone else", func(first, _ string) { os.Chown(first+configFileName, rootTestUser, rootTestUser) }, 0},
		{"a second one of someone else", func(_, second string) { os.Chown(second, rootTestUser, rootTestUser) }, 1},
	} {
		folder := t.TempDir()
		dirs := []string{folder + "/a/", folder + "/b/", folder + "/c/"}
		for i, dir := range dirs {
			os.Mkdir(dir, 0755)
			config := `{"^":{"v":"2"}}`
			if i < 2 {
				config = names(dirs[i+1])
			}
			os.WriteFile(dir+configFileName, []byte(config), 0600)
		}
		test.change(dirs[0], dirs[1])
		if got := sitesDirOfRoot(dirs[0]); got != dirs[test.end] {
			t.Errorf("%s leads to %s; expected %s", test.what, got, dirs[test.end])
		}
	}
	dir, next := t.TempDir()+"/", t.TempDir()+"/"
	for _, config := range []string{names(next), `{"^":{"v":"2"},".":{"M":"` + next + `"},"localhost":{"":{}}}`} {
		os.WriteFile(dir+configFileName, []byte(config), 0600)
		if got := sitesDirOfRoot(dir); got != dir {
			t.Errorf("%s leads to %s, without a turbo.config: Turbo would start with the default settings", config, got)
		}
	}
}

// A folder is given without following its links, and without the files that have another name elsewhere.
func TestGiveFolder(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	folder := t.TempDir()
	os.MkdirAll(folder+"/sites/example.com/@", 0755)
	for _, name := range []string{"/secret", "/linked", "/sites/example.com/@/index.html", "/sites/example.com/@/other"} {
		os.WriteFile(folder+name, nil, 0600)
	}
	os.Chown(folder+"/sites/example.com/@/other", 54322, 54322)
	os.Link(folder+"/linked", folder+"/sites/example.com/@/hard")
	os.Symlink(folder+"/secret", folder+"/sites/example.com/@/soft")
	inside, err := os.OpenRoot(folder + "/sites")
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	left, err := giveFolder(inside, systemUser{uid: rootTestUser, gid: rootTestUser})
	if left != 1 || err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Errorf("%d left, %v; expected only the one with two hard links", left, err)
	}
	given := fmt.Sprintf("%d:%d", rootTestUser, rootTestUser)
	for name, owner := range map[string]string{"/sites": given, "/sites/example.com/@/index.html": given, "/sites/example.com/@/soft": given, "/sites/example.com/@/other": "54322:54322", "/linked": "0:0", "/secret": "0:0"} {
		if got := ownerNumbers(folder + name); got != owner {
			t.Errorf("%s is of %s; expected %s", name, got, owner)
		}
	}
}

// A root that can't change to other users is a single process, as before, that runs no script.
func TestRootThatCantChangeUsers(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("no setpriv")
	}
	dir, cgiecho := rootSites(t)
	giveSites(t, dir, cgiecho)
	p := startRootCommand(t, exec.Command(setpriv, "--bounding-set=-setuid", builtTurbo(t)), dir)
	response, _, err := rawGet(p.base, "localhost", "/x.cgi")
	if err != nil || response.StatusCode != 500 {
		t.Errorf("a script: %v %v; expected a 500", err, response)
	}
	if log := p.out.String(); !strings.Contains(log, "CAP_SETUID and CAP_SETGID") || !strings.Contains(log, "Scripts aren't run") {
		t.Errorf("the log:\n%s", log)
	}
}
