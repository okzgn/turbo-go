//go:build linux || windows

package server

// What the two processes have in common on Linux and Windows. The rest is in turbo_root_test.go and
// turbo_root_windows_test.go.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// testRootPair is a web process and a root process that talk to each other, both in the test's. ready has the root
// process as the test needs it, before it answers.
func testRootPair(t *testing.T, ready ...func(server *rootServer)) (*rootConnection, *rootServer) {
	t.Helper()
	ofRoot, ofWeb := testChannels(t)
	t.Cleanup(func() { ofRoot.Close(); ofWeb.Close() })
	server := &rootServer{channel: ofRoot, runs: map[uint64]*rootRun{}}
	for _, set := range ready {
		set(server)
	}
	go server.serve()
	web := newRootConnection(ofWeb)
	web.stops.sendTo(make(chan os.Signal, 5)) // Without it, the end of the connection would end the tests, with a 0
	go web.read()
	return web, server
}

// pretendRootProcess has the sites have users, with a root process that only answers what answer says. Until the test
// ends, the permissions that the sites have are forgotten.
func pretendRootProcess(t *testing.T, answer func(request rootRequest) rootMessage) {
	t.Helper()
	ofRoot, ofWeb := testChannels(t)
	web, done := newRootConnection(ofWeb), make(chan struct{})
	web.stops.sendTo(make(chan os.Signal, 5))
	go web.read()
	var answering sync.Mutex
	go func() {
		defer close(done)
		for {
			message, files, err := ofRoot.receive()
			var request rootRequest
			if closeAll(files...); err != nil || json.Unmarshal(message, &request) != nil {
				return
			}
			go func() {
				given := answer(request)
				given.ID = request.ID
				encoded, _ := json.Marshal(given)
				answering.Lock()
				defer answering.Unlock()
				_ = ofRoot.send(encoded, nil)
			}()
		}
	}()
	rootBefore, stateBefore := rootProcess, isolationInUse.Load()
	rootProcess = web
	isolationInUse.Store(&isolationState{scripts: true})
	t.Cleanup(func() {
		eventually(3*time.Second, func() bool { // What is still asking for something
			siteAccesses.Lock()
			defer siteAccesses.Unlock()
			for _, access := range siteAccesses.sites {
				if access.setting {
					return false
				}
			}
			siteAccesses.sites = map[string]*siteAccess{}
			return true
		})
		rootProcess = rootBefore
		isolationInUse.Store(stateBefore)
		_ = ofRoot.Close()
		_ = ofWeb.Close()
		<-done
	})
}

// wholeFolder is the beginning of a whole path.
var wholeFolder = map[bool]string{false: "/srv", true: "C:/srv"}[runtime.GOOS == "windows"]

// What the web process may ask for, and nothing else.
func TestRootRequests(t *testing.T) {
	for message, valid := range map[string]bool{
		`{"id":1,"do":"open","port":"ssh"}`: false, `{"id":0,"do":"end","site":"a.test"}`: false, `{"do":"end","site":"a.test"}`: false, `{"id":1}`: false, ``: false, `null`: false,
		`{"id":1,"do":"end","site":"a.test","address":":22"}`: false, `{"id":1,"do":"end","site":"a.test"}{"id":2,"do":"end","site":"a.test"}`: false,
		`{"id":-1,"do":"end","site":"a.test"}`: false, `[]`: false, `{"id":1,"do":"shell","site":"a.test"}`: false,
		`{"id":1,"do":"dir","dir":"{srv}/"}`: true, `{"id":1,"do":"dir","dir":"srv"}`: false, `{"id":1,"do":"dir"}`: false,
		`{"id":1,"do":"user","site":"a.test"}`: true, `{"id":1,"do":"user","site":"#.a.test/shop"}`: true, `{"id":1,"do":"end","site":"localhost"}`: true, `{"id":1,"do":"stop","site":"a.test/shop"}`: true, `{"id":1,"do":"stop"}`: false,
		`{"id":1,"do":"user","site":"a.test","number":0}`: false, `{"id":1,"do":"run","site":""}`: false, `{"id":1,"do":"run","site":"a.test/"}`: false,
		`{"id":1,"do":"run","site":"a/b/c"}`: false, `{"id":1,"do":"run","site":"../etc"}`: false, `{"id":1,"do":"run","site":"a.test/.."}`: false,
		`{"id":1,"do":"run","site":"a.test/@"}`: false, `{"id":1,"do":"run","site":"A.test"}`: false, `{"id":1,"do":"run","site":"a\\nroot:x:0"}`: false, `{"id":1,"do":"run","site":"a:b"}`: false,
		`{"id":1,"do":"give","site":"a.test","folder":"{srv}/a.test/@","writable":["uploads","/"]}`: true, `{"id":1,"do":"give","site":"a.test","folder":"{srv}/a.test/@"}`: true,
		`{"id":1,"do":"give","site":"a.test","folder":"{srv}/a.test/@","writable":["../b.test/@"]}`: false, `{"id":1,"do":"give","site":"a.test","folder":"{srv}/a.test/@","writable":["/etc"]}`: false,
		`{"id":1,"do":"give","site":"a.test","folder":"a.test/@"}`: false, `{"id":1,"do":"take","folder":"{srv}/a.test"}`: true, `{"id":1,"do":"take"}`: false,
		`{"id":1,"do":"user","site":"turbo.dev"}`: false, `{"id":1,"do":"run","site":"turbo.panel/x"}`: false, `{"id":1,"do":"end","site":"a.test/privkey.pem"}`: false, `{"id":1,"do":"user","site":"a.test."}`: false, `{"id":1,"do":"user","site":"a.test/shop."}`: false,
		`{"id":1,"do":"kill","run":4}`: true, `{"id":1,"do":"release","run":4}`: true, `{"id":1,"do":"kill"}`: false, `{"id":1,"do":"kill","run":-4}`: false,
	} {
		message = strings.ReplaceAll(message, "{srv}", wholeFolder)
		if _, err := parseRootRequest([]byte(message)); (err == nil) != valid {
			t.Errorf("%s: %v; expected it to be valid: %v", message, err, valid)
		}
	}
}

func FuzzRootRequest(f *testing.F) {
	for _, message := range []string{`{"id":1,"do":"open","port":"http"}`, `{"id":2,"do":"user","site":"a.test/shop"}`, `{"id":1,"do":"give","site":"a","folder":"` + wholeFolder + `/a/@","writable":["b/c"]}`,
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
		if known := " open dir user rename password give take run kill release stop end whose certbot certbot-stop "; wrong || !strings.Contains(known, " "+request.Do+" ") {
			t.Errorf("%q is taken as %+v", message, request)
		}
	})
}

// A program goes whole to the root process: its arguments and variables, empty ones and line breaks included.
func TestProgramDescription(t *testing.T) {
	for _, program := range []customNetHttp.TurboProgram{
		{Path: "/usr/bin/php-cgi", Args: []string{"php-cgi"}, Dir: "/usr/bin", Env: []string{"A=1", "B=", "C=two\nlines", "D=ñ\xff"}},
		{Path: "/bin/dx", Args: []string{"dx", "", "-x"}, Worker: true},
	} {
		description, err := describeProgram(program)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseProgram(description)
		if len(got.Env) == 0 {
			got.Env = nil
		}
		if err != nil || !reflect.DeepEqual(got, program) {
			t.Errorf("%+v %v; expected %+v", got, err, program)
		}
	}
	if _, err := describeProgram(customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}, Env: []string{"A=1\x00B=2"}}); err == nil {
		t.Error("a variable with a zero byte would become two")
	}
	if _, err := describeProgram(customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}, Env: []string{strings.Repeat("a", maxProgram)}}); err == nil {
		t.Error("a description without an end is taken")
	}
	for _, wrong := range []string{"", "\x00", "0\x00/bin/true\x00\x001\x00true", "2\x00/bin/true\x00\x001\x00true\x00", "0\x00\x00\x001\x00true\x00", "0\x00/bin/true\x00\x000\x00",
		"0\x00/bin/true\x00\x002\x00true\x00", "0\x00/bin/true\x00\x00-1\x00true\x00", "0\x00/bin/true\x00\x0099999999999999999999\x00true\x00"} {
		if program, err := parseProgram([]byte(wrong)); err == nil {
			t.Errorf("%q is taken as %+v", wrong, program)
		}
	}
}

func FuzzProgramDescription(f *testing.F) {
	f.Add([]byte("0\x00/bin/true\x00\x001\x00true\x00A=1\x00"))
	f.Add([]byte("1\x00a\x00b\x003\x00c\x00\x00d\x00"))
	f.Fuzz(func(t *testing.T, description []byte) {
		program, err := parseProgram(description)
		if err != nil {
			return
		}
		if program.Path == "" || len(program.Args) == 0 {
			t.Fatalf("%q is taken as %+v", description, program)
		}
		if again, err := describeProgram(program); err != nil {
			t.Fatal(err)
		} else if other, err := parseProgram(again); err != nil || !reflect.DeepEqual(other, program) {
			t.Fatalf("%+v becomes %+v", program, other)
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
		{"turbo.config turbo.visits turbo.certificates/live/ turbo.dev/ " + strings.ReplaceAll(diskFolders[0], " ", "") + "/", ""},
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
				linkFolder(t, outside, dir+thing)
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

// A root process without users for the sites says why, and does nothing for them.
func TestRootProcessWithoutUsers(t *testing.T) {
	web, _ := testRootPair(t, func(server *rootServer) { server.withoutUsers = "the reason" })
	if problem := web.useDir(t.TempDir()); !strings.Contains(problem, "the reason") {
		t.Errorf("the sites directory: %q", problem)
	}
	for _, request := range []rootRequest{{Do: "user", Site: "a.test"}, {Do: "rename", Site: "a.test"}, {Do: "password", Site: "a.test"},
		{Do: "give", Site: "a.test", Folder: t.TempDir()}, {Do: "take", Folder: t.TempDir()}, {Do: "end", Site: "a.test"}} {
		if _, err := web.ask(request); err == nil {
			t.Errorf("%+v is done", request)
		}
	}
	if process, err := web.run("a.test", customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}}); err == nil || process != nil {
		t.Errorf("a program runs: %v %v", process, err)
	}
	web.mutex.Lock()
	defer web.mutex.Unlock()
	if len(web.programs) != 0 || len(web.waiting) != 0 {
		t.Errorf("%d programs and %d answers are still waited for", len(web.programs), len(web.waiting))
	}
}

// Two sites whose @ is the same folder, or one inside the other, have the user of one of them, the same for both.
func TestSharedPublicFolder(t *testing.T) {
	dir := initForTest(t)
	outside := t.TempDir()
	os.MkdirAll(dir+"real.test/@/app/public", 0755)
	os.MkdirAll(outside+"/site/@", 0755)
	for _, site := range []string{"same.test", "inside.test", "one.test", "two.test", "alone.test"} {
		os.MkdirAll(dir+site, 0755)
	}
	linkFolder(t, dir+"real.test/@", dir+"same.test/@")
	linkFolder(t, dir+"real.test/@/app/public", dir+"inside.test/@")
	linkFolder(t, outside+"/site", dir+"one.test/@")
	linkFolder(t, outside+"/site", dir+"two.test/@")
	linkFolder(t, outside, dir+"alone.test/@")
	linkFolder(t, outside+"/site", dir+"linked.test")
	checkSitesTwice(t)
	for site, expected := range map[string]string{"real.test": "", "same.test": "real.test", "inside.test": "real.test", "one.test": "alone.test", "two.test": "alone.test", "alone.test": "", "linked.test": "alone.test", "localhost": ""} {
		if got := sharedPublicFolder(dir, site); got != expected {
			t.Errorf("%s: %q; expected %q", site, got, expected)
		}
	}
	os.Remove(dir + "alone.test/@")
	for site, expected := range map[string]string{"one.test": "", "two.test": "one.test", "linked.test": "one.test"} {
		if got := sharedPublicFolder(dir, site); got != expected {
			t.Errorf("without the outer one, %s: %q; expected %q", site, got, expected)
		}
	}
}

// uploadForm uploads files (name and content) with an action of the panel, with the default password.
func uploadForm(t *testing.T, base string, path string, token string, files [][2]string) (status int, answer string) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("b", "Admin")
	for _, file := range files {
		header := textproto.MIMEHeader{"Content-Disposition": {fmt.Sprintf(`form-data; name="f"; filename="%s"`, file[0])}}
		part, _ := form.CreatePart(header)
		io.WriteString(part, file[1])
	}
	form.Close()
	request, _ := http.NewRequest("POST", base+path, &body)
	request.Host = "localhost"
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.Header.Set("ok", token)
	response, err := (&http.Client{Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	content, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(content)
}
