package server

// The tests of B17 of the review of v2.5.5: what a site has and can't be read (its permissions, a file that another program
// keeps for itself, no descriptors left, a network disk that doesn't answer) was answered 404, as what it doesn't have, with
// nothing in the log; and the page of a folder whose index couldn't be read was its next index.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255Contents is the site localhost, with something of each kind that a site has.
type r255Contents struct {
	t         *testing.T
	dir, root string // The directory of the sites, and the public folder of the site (@), each with a final "/"
	logs      *syncBuffer
}

func r255ContentsSite(t *testing.T) *r255Contents {
	t.Helper()
	dir := initForTest(t)
	c := &r255Contents{t: t, dir: dir, root: dir + "localhost/@/"}
	for name, content := range map[string]string{
		"index.html": "FIRST", "home.html": "SECOND", "page.html": "PAGE", "run.cgi": "SOURCE OF THE SCRIPT", "app.js": "AS IT IS", "app.js.br": "COMPRESSED",
		"docs/index.html": "DOCS", "docs/home.html": "SECOND OF DOCS", "docs/guide.html": "GUIDE",
		"other/home.html": "THE ONLY ONE", "folders/index.html/x.txt": "x", "folders/home.html": "THE FIRST THAT IS A FILE", "none/x.txt": "x",
		".well-known/acme-challenge/token": "PROOF",
	} {
		c.write(name, content)
	}
	withGlobalLock(func() {
		indexFiles["localhost"] = map[string]int{}
		addIndex("localhost", "index.html")
		addIndex("localhost", "home.html")
		if ok, message := subdomainContentCheckers["?"](true, map[string]interface{}{"cgi": toolPath("cgiecho")}, false, "localhost", ""); !ok {
			t.Fatal(message)
		}
	})
	addSiteHeaders(t, map[string]string{"Cache-Control": "public, max-age=3600"})
	addSiteRewrites(t, map[string]string{
		"/chosen": "=HEADER('X-Page') == '' ? '/page.html' : '/home.html'", "/chosen-folder": "=HEADER('X-Page') == '' ? '/docs/' : '/other/'",
	})
	c.logs = captureLog(t)
	return c
}

func (c *r255Contents) write(name, content string) {
	c.t.Helper()
	path := c.root + name
	if err := os.MkdirAll(path[:strings.LastIndexByte(path, '/')], 0755); err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		c.t.Fatal(err)
	}
}

// ask is what a visitor gets.
func (c *r255Contents) ask(method, path string, headers ...string) *responseRecorder {
	answer, request := &responseRecorder{}, benchRequest("localhost", path, "203.0.113.9:40000")
	request.Method, request.Body = method, customNetHttp.NoBody
	for i := 0; i < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}
	serverHandlerFn(false)(answer, request)
	return answer
}

// gives checks what the page at path says.
func (c *r255Contents) gives(t *testing.T, when, path, content string) {
	t.Helper()
	if answer := c.ask("GET", path); answer.code != 200 || !strings.Contains(answer.body.String(), content) || strings.Contains(answer.body.String(), "SOURCE") {
		t.Errorf("%s, %s: %d %.80q; expected %q", when, path, answer.code, answer.body.String(), content)
	}
}

// reported are the lines of the log about what can't be read.
func (c *r255Contents) reported() []string { return r255Lines(c.logs, "can't be read: 503") }

// r255Way is a way to keep a file or a folder from being opened, until the function that take returns is called.
type r255Way struct {
	what string
	take func(t *testing.T, path string) (release func())
}

// r255Taken keeps the file or the folder at path from being opened, by the first of ways that does it: root reads
// everything, and the CI's Windows what another program has open only for itself (r255HoldConfig).
func r255Taken(t *testing.T, path string, ways ...r255Way) (release func()) {
	t.Helper()
	path = strings.TrimSuffix(path, "/")
	folder, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	for _, way := range ways {
		release := sync.OnceFunc(way.take(t, path))
		t.Cleanup(release)
		file, err := folder.Open(filepath.Base(path))
		if err != nil {
			return release
		}
		file.Close()
		release()
	}
	t.Skip("it is opened all the same here")
	return nil
}

// r255PanelHost makes host the one of the panel, while the test lasts.
func r255PanelHost(t *testing.T, host string) {
	t.Helper()
	list, problem := parsePanelAccess(host)
	if list == nil {
		t.Fatal(problem)
	}
	previous := panelAccess.Load()
	panelAccess.Store(list)
	t.Cleanup(func() { panelAccess.Store(previous) })
}

// B17: what a site has and can't be read now gets 503, and when to ask again, for the page, for the folder on the way to it,
// for the script, whose source is never given, and for the folder of the site; neither the next index of a folder nor
// anything of the site goes in its place. The log says once what it was and why, and it is served again once it can be read.
func TestR255_B17_WhatCantBeReadIsNotMissing(t *testing.T) {
	c := r255ContentsSite(t)
	clock := r255Clock(t)
	check := func(t *testing.T, way r255Way, path, taken, logged, content string) {
		*clock += int64(time.Minute) // The line of the one before counts no more
		before := len(c.reported())
		release := r255Taken(t, c.root+taken, way)
		for _, method := range []string{"GET", "HEAD", "POST"} {
			answer := c.ask(method, path)
			if answer.code != 503 || answer.header.Get("Retry-After") != "2" || !isTemplate(answer.body.String(), "503") {
				t.Errorf("%s: %d, Retry-After %q, %.60q; expected 503", method, answer.code, answer.header.Get("Retry-After"), answer.body.String())
			}
			if kept := answer.header.Get("Cache-Control"); kept != "" {
				t.Errorf("%s: a 503 to be kept: Cache-Control %q", method, kept)
			}
			if vary := headerListHas(answer.header.Values("Vary"), "X-Page"); vary != strings.HasPrefix(path, "/chosen") {
				t.Errorf("%s: Vary %q", method, answer.header.Values("Vary"))
			}
		}
		release()
		lines := c.reported()[before:]
		if len(lines) != 1 || !strings.Contains(lines[0], "path="+logged+" ") || !strings.Contains(lines[0], "localhost/@") || strings.Contains(lines[0], `reason=""`) {
			t.Errorf("the log: %q; expected a line with %s", lines, logged)
		}
		if content != "" {
			c.gives(t, "once it can be read", path, content)
		}
	}
	for _, test := range []struct{ what, path, taken, logged, content string }{
		{"a page", "/page.html", "page.html", "/page.html", "PAGE"},
		{"the index of the site", "/", "index.html", "/index.html", "FIRST"},
		{"the index of a folder", "/docs/", "docs/index.html", "/docs/index.html", "DOCS"},
		{"the index of a folder without its bar", "/docs", "docs/index.html", "/docs/index.html", ""},
		{"a page of a folder", "/docs/guide.html", "docs", "/docs/guide.html", "GUIDE"},
		{"a folder", "/docs/", "docs", "/docs/", "DOCS"},
		{"what isn't in a folder", "/docs/nothing.html", "docs", "/docs/nothing.html", ""},
		{"a script", "/run.cgi", "run.cgi", "/run.cgi", "SCRIPT_FILENAME"},
		{"a page that an expression chose", "/chosen", "page.html", "/page.html", "PAGE"},
		{"the index of a folder that it chose", "/chosen-folder", "docs/index.html", "/docs/index.html", "DOCS"},
		{"what it chose in the folder of the site", "/chosen", "", "/", "PAGE"},
		{"the folder of the site", "/page.html", "", "/", "PAGE"},
	} {
		for _, way := range r255Ways {
			t.Run(test.what+" "+way.what, func(t *testing.T) { check(t, way, test.path, test.taken, test.logged, test.content) })
		}
	}
}

// B17: what a site doesn't have is still a 404, with nothing in the log, whatever the system calls it: also a name that it
// doesn't take, and a link that leads out of the site or nowhere. An index that isn't there, or that is a folder, still
// leaves its place to the next one.
func TestR255_B17_WhatASiteDoesNotHave(t *testing.T) {
	c := r255ContentsSite(t)
	missing := func(t *testing.T, what, path string) {
		t.Helper()
		if answer := c.ask("GET", path); answer.code != 404 || answer.header.Get("Retry-After") != "" {
			t.Errorf("%s: %d, Retry-After %q; expected 404", what, answer.code, answer.header.Get("Retry-After"))
		}
	}
	for what, path := range map[string]string{
		"nothing": "/nothing.html", "a page of a folder that isn't there": "/nothing/page.html", "a page inside a page": "/page.html/page.html",
		"a page as a folder": "/page.html/", "a script as a folder": "/run.cgi/", "a folder without an index": "/none/", "a name too long": "/" + strings.Repeat("a", 300),
		"a name too long for some systems": "/" + strings.Repeat("%C3%B1", 200), "a folder with a name too long": "/" + strings.Repeat("a", 300) + "/page.html",
		"a thousand folders": "/" + strings.Repeat("d/", 1000), "characters that some systems don't take": "/%3Ca%3E%7C%22b%22%2A.html", "a stream": "/page.html:x", "a name that isn't UTF-8": "/%FF%FE.html",
	} {
		missing(t, what, path)
	}
	c.gives(t, "without its first index", "/other/", "THE ONLY ONE")
	c.gives(t, "with a folder in the place of its first index", "/folders/", "THE FIRST THAT IS A FILE")
	t.Run("links", func(t *testing.T) {
		if err := os.MkdirAll(c.dir+"outside", 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(c.dir+"outside/page.html", []byte("OF NOBODY"), 0644); err != nil {
			t.Fatal(err)
		}
		r255Link(t, c.dir+"outside", c.root+"out")
		r255Link(t, c.dir+"nowhere", c.root+"dangling")
		for what, path := range map[string]string{"a link that leads out": "/out/page.html", "the folder that it leads to": "/out/", "a link that leads nowhere": "/dangling", "a page through it": "/dangling/page.html"} {
			missing(t, what, path)
		}
	})
	if lines := c.reported(); len(lines) != 0 {
		t.Errorf("the log: %q; expected nothing of what isn't there", lines)
	}
}

// B17: which errors of the system say that a site doesn't have a name, and which that it can't be read, however Go wraps
// them. One that this list doesn't know is of the second kind. Go calls "not found" also that of a network share whose
// server doesn't answer.
func TestR255_B17_TheErrorsOfTheSystem(t *testing.T) {
	missing := []syscall.Errno{syscall.ENOENT, syscall.ENOTDIR, syscall.EINVAL, syscall.ELOOP}
	unreadable := []syscall.Errno{syscall.EACCES, syscall.EPERM, syscall.EIO, syscall.EMFILE, syscall.ENFILE, syscall.ENOMEM, syscall.EAGAIN, syscall.EBUSY, syscall.ETIMEDOUT, syscall.Errno(99999)}
	if runtime.GOOS == "windows" {
		missing = append(missing, 2, 3, 123, 161, 206, 267)
		// Too many open files, access denied, not enough memory, a drive that isn't ready, a cyclic redundancy check, a file open by another program and one
		// locked, the network path, the network, the network name (deleted and not found), the semaphore of the network, a virus, a file about to be deleted, the
		// device, the location of the network, no resources, and a file that the system can't access
		unreadable = append(unreadable, 4, 5, 8, 21, 23, 32, 33, 53, 59, 64, 67, 121, 225, 303, 1117, 1231, 1450, 1920)
	} else {
		missing = append(missing, syscall.ENAMETOOLONG, syscall.EILSEQ, syscall.ENXIO, syscall.ENODEV, syscall.EOPNOTSUPP)
		unreadable = append(unreadable, syscall.ESTALE, syscall.EHOSTDOWN, syscall.ENOTCONN)
	}
	for expected, numbers := range map[bool][]syscall.Errno{true: missing, false: unreadable} {
		for _, number := range numbers {
			for _, err := range []error{number, &fs.PathError{Op: "openat", Path: "page.html", Err: number}, fmt.Errorf("wrapped: %w", os.NewSyscallError("stat", number))} {
				if got := contentMissing(err); got != expected {
					t.Errorf("%d (%v): missing %v; expected %v", uintptr(number), err, got, expected)
				}
			}
		}
	}
	if !contentMissing(fs.ErrNotExist) || !contentMissing(&fs.PathError{Op: "openat", Path: "out", Err: errors.New("path escapes from parent")}) {
		t.Error("what is never served (openSiteFile), and a link that leads out of the site, are what the site doesn't have")
	}
}

// B17: the log says once a minute, for each site and reason, what couldn't be read, however many files and requests there are.
func TestR255_B17_TheLogSaysItOnceAMinute(t *testing.T) {
	c := r255ContentsSite(t)
	clock := r255Clock(t)
	denied, busy := &fs.PathError{Op: "openat", Path: "page.html", Err: syscall.EACCES}, syscall.EMFILE
	for _, step := range []struct {
		when   string
		after  time.Duration
		site   string
		path   string
		err    error
		logged int // In all
	}{
		{"the first", 0, "one", "/page.html", denied, 1},
		{"again", 0, "one", "/page.html", denied, 1},
		{"another file", 0, "one", "/home.html", denied, 1},
		{"another reason", 0, "one", "/page.html", busy, 2},
		{"another site", 0, "two", "/page.html", denied, 3},
		{"an error without a number", 0, "two", "/", errors.New("not a directory"), 4},
		{"a moment before the minute", time.Minute - time.Millisecond, "one", "/page.html", denied, 4},
		{"a minute later", time.Millisecond, "one", "/other.html", denied, 5},
	} {
		*clock += int64(step.after)
		answer := &responseRecorder{}
		contentUnreadable(answer, c.root+step.site, step.path, step.err)
		if answer.code != 503 || answer.header.Get("Retry-After") != "2" {
			t.Errorf("%s: %d, Retry-After %q", step.when, answer.code, answer.header.Get("Retry-After"))
		}
		if lines := c.reported(); len(lines) != step.logged {
			t.Errorf("%s: %d lines in the log; expected %d: %q", step.when, len(lines), step.logged, lines)
		}
	}
	lines := c.reported()
	if first := lines[0]; !strings.Contains(first, "path=/page.html") || !strings.Contains(first, fmt.Sprintf("reason=%q", syscall.EACCES.Error())) || strings.Contains(first, "openat") {
		t.Errorf("the line %q; expected the path and the reason, once", first)
	}
	if last := lines[4]; !strings.Contains(last, "path=/other.html") {
		t.Errorf("the line %q; expected the file of that request", last)
	}
}

// B17: a site in use whose folder isn't there gets 503 until Turbo looks at the disk again, and then 404, once it is
// deactivated; while it is the disk that isn't there, 503 all the time. It is served again when it comes back.
func TestR255_B17_ASiteWithoutItsFolder(t *testing.T) {
	for _, test := range []struct {
		what, from, to string
		file           bool // In its place
		then           int  // Once Turbo has looked
	}{
		{"its public folder moved away", "localhost/@", "localhost/away", false, 404},
		{"a file in the place of its public folder", "localhost/@", "localhost/away", true, 404},
		{"its folder moved away", "localhost", "", false, 404},
		{"the disk of the sites gone", "", "", false, 503},
	} {
		t.Run(test.what, func(t *testing.T) {
			c := r255ContentsSite(t)
			from, to := strings.TrimSuffix(c.dir+test.from, "/"), c.dir+test.to
			if test.to == "" {
				to = t.TempDir() + "/away"
			}
			r255Move(t, from, to)
			back := func() {
				if to != "" {
					os.Remove(from) // The file, if there is one
					r255Move(t, to, from)
					to = ""
				}
			}
			t.Cleanup(back)
			if test.file {
				if err := os.WriteFile(from, []byte("a file"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if answer := c.ask("GET", "/page.html"); answer.code != 503 || answer.header.Get("Retry-After") != "2" {
				t.Errorf("at first: %d, Retry-After %q; expected 503", answer.code, answer.header.Get("Retry-After"))
			}
			if lines := c.reported(); len(lines) != 1 || !strings.Contains(lines[0], "path=/ ") {
				t.Errorf("the log: %q; expected a line with the folder", lines)
			}
			_ = updateSettings(true) // An error, while the disk isn't there
			if answer := c.ask("GET", "/page.html"); answer.code != test.then {
				t.Errorf("once Turbo has looked: %d; expected %d", answer.code, test.then)
			}
			back()
			if err := updateSettings(true); err != nil {
				t.Fatal(err)
			}
			c.gives(t, "back", "/page.html", "PAGE")
		})
	}
}

// B17: over the network, with both protocols, the visitor gets the 503 and its connection goes on.
func TestR255_B17_AVisitorGetsIt(t *testing.T) {
	c := r255ContentsSite(t)
	servers := r255Servers(t)
	for protocol, server := range servers {
		if response, body, _, err := r255Get(server, "GET", "/page.html"); err != nil || response.StatusCode != 200 || body != "PAGE" {
			t.Fatalf("%s: %v %v %q", protocol, err, response, body)
		}
	}
	release := r255Taken(t, c.root+"page.html", r255Ways...)
	for protocol, server := range servers {
		for _, method := range []string{"GET", "HEAD"} {
			response, body, opened, err := r255Get(server, method, "/page.html")
			if err != nil {
				t.Fatalf("%s, %s: %v", protocol, method, err)
			}
			if response.StatusCode != 503 || response.Header.Get("Retry-After") != "2" || (method == "GET") != isTemplate(body, "503") || opened {
				t.Errorf("%s, %s: %d, Retry-After %q, %q, a new connection %v", protocol, method, response.StatusCode, response.Header.Get("Retry-After"), body, opened)
			}
		}
	}
	release()
	for protocol, server := range servers {
		if response, body, opened, err := r255Get(server, "GET", "/page.html"); err != nil || response.StatusCode != 200 || body != "PAGE" || opened {
			t.Errorf("%s, once it can be read: %v %v %q, a new connection %v", protocol, err, response, body, opened)
		}
	}
}

// B17: the copy already compressed of a file is one more way to serve it: if it can't be read, the file goes as it is.
func TestR255_B17_ACompressedCopyThatCantBeRead(t *testing.T) {
	c := r255ContentsSite(t)
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	check := func(when, content, encoding string) {
		t.Helper()
		if answer := c.ask("GET", "/app.js", "Accept-Encoding", "br"); answer.code != 200 || answer.body.String() != content || answer.header.Get("Content-Encoding") != encoding {
			t.Errorf("%s: %d %q, Content-Encoding %q; expected %q", when, answer.code, answer.body.String(), answer.header.Get("Content-Encoding"), content)
		}
	}
	check("at first", "COMPRESSED", "br")
	release := r255Taken(t, c.root+"app.js.br", r255Ways...)
	check("without its copy", "AS IT IS", "")
	release()
	check("with it again", "COMPRESSED", "br")
}

// B17: the file of an ACME challenge that can't be read gets 503, with why in the log: that of a site, which its front
// controller doesn't answer, and that of the panel. One that isn't there is still what it was: the site's own answer, and 404.
func TestR255_B17_TheChallengesOfTheCertificates(t *testing.T) {
	c := r255ContentsSite(t)
	addSiteRewrites(t, map[string]string{"/": "/home.html"})
	r255PanelHost(t, "panel.r255.test")
	panel := c.dir + "turbo.panel/webroot/.well-known/acme-challenge/"
	ask := func(host, token string) *responseRecorder {
		answer := &responseRecorder{}
		request := benchRequest(host, acmeChallengePath+token, "203.0.113.9:40000")
		serverHandlerFn(false)(answer, request)
		return answer
	}
	if answer := ask("panel.r255.test", "token"); answer.code != 404 {
		t.Errorf("the panel, with no certificate being issued: %d; expected 404", answer.code)
	}
	if err := os.MkdirAll(panel, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(panel+"token", []byte("PROOF"), 0644); err != nil {
		t.Fatal(err)
	}
	for host, other := range map[string]string{"localhost": "SECOND", "panel.r255.test": ""} {
		folder := map[bool]string{true: c.root + ".well-known/acme-challenge/", false: panel}[host == "localhost"]
		if answer := ask(host, "token"); answer.code != 200 || answer.body.String() != "PROOF" {
			t.Errorf("%s: %d %q; expected the file", host, answer.code, answer.body.String())
		}
		if answer := ask(host, "another"); other != "" && answer.body.String() != other || other == "" && answer.code != 404 {
			t.Errorf("%s, a token that isn't there: %d %q", host, answer.code, answer.body.String())
		}
		if lines := c.reported(); len(lines) != 0 {
			t.Errorf("%s: the log says %q of what isn't there", host, lines)
		}
		t.Run(host, func(t *testing.T) {
			release := r255Taken(t, folder+"token", r255Ways...)
			if answer := ask(host, "token"); answer.code != 503 || answer.header.Get("Retry-After") != "2" {
				t.Errorf("a file that can't be read: %d %q; expected 503", answer.code, answer.body.String())
			}
			release()
			if lines := c.reported(); len(lines) != 1 || !strings.Contains(lines[0], "token ") {
				t.Errorf("the log: %q; expected a line with the file", lines)
			}
		})
		c.logs.Reset()
	}
}
