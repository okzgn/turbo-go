//go:build windows

package server

// The tests of I30 of the review of v2.5.5 with a file that another program works with: it opens, and a part of it can't be
// read.

import (
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// r255LockPart keeps a part of the file at path from being read, as a program that is writing it, until release is called.
func r255LockPart(t *testing.T, path string, from, size uint32) (release func()) {
	t.Helper()
	const exclusiveAtOnce = 2 | 1
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	part := syscall.Overlapped{Offset: from}
	if locked, _, err := r255LockFile.Call(file.Fd(), exclusiveAtOnce, 0, uintptr(size), 0, uintptr(unsafe.Pointer(&part))); locked == 0 {
		file.Close()
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() {
		r255UnlockFile.Call(file.Fd(), 0, uintptr(size), 0, uintptr(unsafe.Pointer(&part))) // At once: closing it may take a while
		file.Close()
	})
	t.Cleanup(release)
	return release
}

const r255Locked = syscall.Errno(33) // ERROR_LOCK_VIOLATION

// I30: a page of a site that another program keeps a part of for itself gets 503, as one that it has all of, and the page
// again once it is free; the compressed copy of a file goes only if it can be read.
func TestR255_I30_APartInAnotherProgram(t *testing.T) {
	c := r255ContentsSite(t)
	clock := r255Clock(t)
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	addSiteRewrites(t, map[string]string{"/moved/index.html": "/big.html"})
	page := r255Noise(200000)
	copy(page, "<!doctype html>")
	for name, content := range map[string]string{"big.html": string(page), "page.css": "THE PAGE", "page.css.br": string(page), "NOTICE": string(page[:2000]), "NOTICE.br": "COMPRESSED"} {
		c.write(name, content)
	}
	servers, ends := r255FileServers(t, serverHandlerFn)
	for _, test := range []struct {
		what, path, name string
		from             uint32
		status           int
		cut              bool
		content          string // Of a 200 that isn't cut
	}{
		{"its first byte", "/big.html", "big.html", 0, 503, false, ""},
		{"a part of its first piece", "/big.html", "big.html", 20000, 503, false, ""},
		{"a part after it", "/big.html", "big.html", 150000, 200, true, ""},
		{"the target of a rewrite", "/moved/index.html", "big.html", 0, 503, false, ""},
		{"the target of a rewrite, after its first piece", "/moved/index.html", "big.html", 150000, 200, true, ""},
		{"a compressed copy", "/page.css", "page.css.br", 0, 200, false, "THE PAGE"},
		{"a compressed copy, after its first piece", "/page.css", "page.css.br", 150000, 200, true, ""},
		{"the compressed copy of a file whose type is in what it has", "/NOTICE", "NOTICE.br", 0, 200, false, string(page[:2000])},
		{"a file whose type is in what it has, with a compressed copy", "/NOTICE", "NOTICE", 0, 503, false, ""},
		{"a file with a compressed copy", "/page.css", "page.css", 0, 200, false, string(page)},
	} {
		for protocol, server := range servers {
			atomic.AddInt64(clock, int64(time.Minute))
			c.logs.Reset()
			release := r255LockPart(t, c.root+test.name, test.from, 1)
			for _, method := range []string{"GET", "HEAD"} {
				answer, cut := r255AskFile(t, server, method, test.path, nil, "Accept-Encoding", "br"), test.cut && method == "GET"
				if ended := <-ends; answer.status != test.status || answer.cut != cut || ended != cut {
					t.Errorf("%s, %s %s: %d, cut %v (for the server, %v); expected %d, cut %v", test.what, method, protocol, answer.status, answer.cut, ended, test.status, cut)
				}
				if method == "GET" && test.status == 200 && !cut && string(answer.body) != test.content {
					t.Errorf("%s, %s: %d bytes, which aren't those expected", test.what, protocol, len(answer.body))
				}
				if test.status == 503 && (answer.header.Get("Cache-Control") != "" || answer.header.Get("Etag") != "" || answer.header.Get("Retry-After") != "2") {
					t.Errorf("%s, %s %s: the headers of the 503: %v", test.what, method, protocol, answer.header)
				}
				if test.status == 200 && !test.cut {
					encoding, etag, length := answer.header.Get("Content-Encoding"), answer.header.Get("Etag"), answer.header.Get("Content-Length")
					if asIs := test.name != "page.css"; asIs != (encoding == "") || asIs != (etag == "") || asIs != (answer.header.Get("Accept-Ranges") == "bytes") || length == "" {
						t.Errorf("%s, %s %s: the headers of another file: %v", test.what, method, protocol, answer.header)
					}
				}
				if kind, page := answer.header.Get("Content-Type"), test.path == "/NOTICE" && test.status == 200; page && !strings.HasPrefix(kind, "text/html") {
					t.Errorf("%s, %s %s: Content-Type %q", test.what, method, protocol, kind)
				}
			}
			release()
			said := map[bool]string{false: "can't be read: 503", true: "its answer was cut"}[test.cut]
			lines := r255Lines(c.logs, said, "path=/"+test.name+" ", r255Locked.Error())
			if expected := test.status == 503 || test.cut; expected != (len(lines) == 1) || strings.Count(c.logs.String(), "\n") != len(lines) {
				t.Errorf("%s, %s: the log: %q", test.what, protocol, c.logs)
			}
			if answer := r255AskFile(t, server, "GET", test.path, nil); answer.status != 200 || answer.cut || <-ends {
				t.Errorf("%s, %s, once it is free: %d, cut %v", test.what, protocol, answer.status, answer.cut)
			}
		}
	}
}

// I30: nothing of the compressed copy that can't be read stays in the answer of the file that goes in its place, whatever it
// is: neither its length in a 412, which has none, nor its date, where the file has none to say.
func TestR255_I30_NothingOfTheCopyStays(t *testing.T) {
	c := r255ContentsSite(t)
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	if err := os.Chtimes(c.root+"app.js", time.Unix(0, 0), time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	servers, ends := r255FileServers(t, serverHandlerFn)
	for protocol, server := range servers {
		copied := r255AskFile(t, server, "GET", "/app.js", nil, "Accept-Encoding", "br")
		<-ends
		if string(copied.body) != "COMPRESSED" || copied.header.Get("Etag") == "" || copied.header.Get("Last-Modified") == "" {
			t.Fatalf("%s: %q, %v; expected its compressed copy", protocol, copied.body, copied.header)
		}
		release := r255LockPart(t, c.root+"app.js.br", 0, 1)
		answer := r255AskFile(t, server, "GET", "/app.js", nil, "Accept-Encoding", "br")
		if ended := <-ends; ended || answer.status != 200 || string(answer.body) != "AS IT IS" || answer.header.Get("Last-Modified") != "" || answer.header.Get("Etag") != "" {
			t.Errorf("%s: %d %q, %v; expected the file as it is", protocol, answer.status, answer.body, answer.header)
		}
		answer = r255AskFile(t, server, "GET", "/app.js", nil, "Accept-Encoding", "br", "If-Match", copied.header.Get("Etag"))
		if ended := <-ends; ended || answer.cut || answer.status != 412 || answer.header.Get("Content-Length") != "0" {
			t.Errorf("%s, with the Etag of its copy: %d, cut %v, %v; expected an empty 412", protocol, answer.status, answer.cut, answer.header)
		}
		release()
	}
}

// I30: the same for the challenge of the certificate of the panel: with nothing of it, Certbot gave the fault to its content.
func TestR255_I30_AChallengeInAnotherProgram(t *testing.T) {
	c := r255ContentsSite(t)
	r255PanelHost(t, "panel.r255.test")
	folder := c.dir + "turbo.panel/webroot/.well-known/acme-challenge/"
	if err := os.MkdirAll(folder, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(folder+"token", []byte("PROOF"), 0644); err != nil {
		t.Fatal(err)
	}
	r255Challenge(t, c, "token", func() func() { return r255LockPart(t, folder+"token", 0, 1) }, r255Locked, "PROOF")
}
