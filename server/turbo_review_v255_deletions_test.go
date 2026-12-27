package server

// The tests of B32 of the review of v2.5.5: on Windows, a site with something open (a file on its way to a visitor, a script
// that works in its folder) couldn't be deleted from the panel, and neither the answer nor the log said why. And that of I24:
// of two sites deleted at the same instant, the second one couldn't be moved aside while the first was there.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// r255Leaving are the sites localhost (with its subdomain www) and other.test, each with its page, and a session of the
// panel to delete them.
type r255Leaving struct {
	t                *testing.T
	dir, base, token string
	logs             *syncBuffer
	busy             atomic.Bool // The test itself has the global lock
}

func r255LeavingSites(t *testing.T) *r255Leaving {
	t.Helper()
	r255QuickPasswords(t)
	d := &r255Leaving{t: t, dir: initForTest(t)}
	for _, folder := range []string{"localhost/www/@", "other.test/@"} {
		if err := os.MkdirAll(d.dir+folder, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.dir+folder+"/index.html", []byte("hello"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	updateSettings(true)
	d.base = startServer(t)
	d.token = login(t, d.base)
	d.logs = captureLog(t)
	return d
}

// waits changes for how long a deletion waits for what is open, while the test lasts.
func (d *r255Leaving) waits(wait time.Duration) {
	previous := publicDirWait
	d.t.Cleanup(func() { publicDirWait = previous })
	publicDirWait = wait
}

// moves puts in the place of each rename of the folder of a site ("localhost", "localhost/www") by its deletion what move
// does of it, while the test lasts: do makes it. No request may be waiting for it: the global lock is free.
func (d *r255Leaving) moves(folder string, move func(do func() error) error) {
	d.t.Helper()
	previous := renameFile
	d.t.Cleanup(func() { renameFile = previous })
	renameFile = func(from, to string) error {
		if from != d.dir+folder || !strings.Contains(to, deletedFolderMark) {
			return previous(from, to)
		}
		if !d.busy.Load() && r255LockHeld() {
			d.t.Errorf("%s is moved with the global lock held", folder)
		}
		return move(func() error { return previous(from, to) })
	}
}

// open has something of the folder of a site open until the function that it returns is called: tried is closed once a
// deletion has tried to move it.
func (d *r255Leaving) open(folder string) (tried <-chan struct{}, closes func()) {
	d.t.Helper()
	var closed atomic.Bool
	first, once := make(chan struct{}), sync.Once{}
	d.moves(folder, func(do func() error) error {
		defer once.Do(func() { close(first) })
		if _, err := os.Lstat(d.dir + folder); closed.Load() || err != nil {
			return do()
		}
		return r255Open(5)
	})
	return first, func() { closed.Store(true) }
}

// deleting starts the deletion of a site through server, whose client leaves when ctx ends.
func (d *r255Leaving) deleting(ctx context.Context, server r255Server, domain, subdomain string) <-chan r255Uploaded {
	d.t.Helper()
	form := url.Values{"s": {domain}, "d": {subdomain}, "b": {"Admin"}}
	request, err := http.NewRequestWithContext(ctx, "POST", server.base+"/admin:inside:delSite", strings.NewReader(form.Encode()))
	if err != nil {
		d.t.Fatal(err)
	}
	request.Host = "localhost"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("ok", d.token)
	answers := make(chan r255Uploaded, 1)
	go func() {
		response, err := server.client.Do(request)
		if err != nil {
			answers <- r255Uploaded{err: err}
			return
		}
		defer response.Body.Close()
		text, err := io.ReadAll(response.Body)
		answers <- r255Uploaded{response.StatusCode, string(text), response.Header, err}
	}()
	return answers
}

// served is the code that the page of a host gives, and when it says to come back.
func (d *r255Leaving) served(host, path string) (code int, retryAfter string) {
	d.t.Helper()
	request, _ := http.NewRequest("GET", d.base+path, nil)
	request.Host = host
	response, err := (&http.Client{Timeout: clientTimeout()}).Do(request)
	if err != nil {
		d.t.Fatal(err)
	}
	response.Body.Close()
	return response.StatusCode, response.Header.Get("Retry-After")
}

// expect checks what each host gives now: 503 is that of a site that is being deleted.
func (d *r255Leaving) expect(when string, codes map[string]int) {
	d.t.Helper()
	for host, wanted := range codes {
		if code, retryAfter := d.served(host, "/"); code != wanted || (wanted == 503) != (retryAfter != "") {
			d.t.Errorf("%s, %s: %d, Retry-After %q; expected %d", when, host, code, retryAfter, wanted)
		}
	}
}

// isDeleted checks whether a site is deleted, in the state of Turbo and on the disk, and that no folder is left aside.
func (d *r255Leaving) isDeleted(when, domain, subdomain string, deleted bool) {
	d.t.Helper()
	state, folder := "active", d.dir+strings.TrimSuffix(siteFolder(domain, subdomain), "/")
	if deleted {
		state = "none"
	}
	if now := r255Site(domain, subdomain); now != state || dirExists(folder) == deleted {
		d.t.Errorf("%s: the site is %s, and its folder is there: %v; expected %s", when, now, dirExists(folder), state)
	}
	for _, parent := range []string{d.dir, d.dir + "localhost/"} {
		entries, _ := os.ReadDir(parent)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), deletedFolderMark) {
				d.t.Errorf("%s: %s is left in %s", when, entry.Name(), parent)
			}
		}
	}
}

// B32: on Windows, the folder of a site can't be moved while something of it is open, and its deletion was refused at the
// first try, with "Error deleting" and nothing in the log. Now it is waited for. Any other error is final, and the answer
// and the log say which.
func TestR255_B32_WhatIsOpenIsWaitedFor(t *testing.T) {
	const open = 150 * time.Millisecond // Since the first try
	for _, c := range []struct {
		code      syscall.Errno
		subdomain string
	}{{5, ""}, {32, ""}, {5, "www"}, {33, ""}, {33, "www"}, {145, ""}, {2, ""}, {2, "www"}} {
		t.Run(fmt.Sprintf("error %d, %q", c.code, c.subdomain), func(t *testing.T) {
			d := r255LeavingSites(t)
			folder, name, what := "localhost", "localhost", "Site"
			if c.subdomain != "" {
				folder, name, what = "localhost/www", "www.localhost", "Subdomain"
			}
			tries := 0
			var until time.Time
			d.moves(folder, func(do func() error) error {
				if tries++; tries == 1 {
					until = time.Now().Add(open)
				}
				if time.Now().Before(until) {
					return r255Open(c.code)
				}
				return do()
			})
			answer := <-d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", c.subdomain)
			if runtime.GOOS == "windows" && (c.code == 5 || c.code == 32) {
				if answer.err != nil || answer.code != 200 || answer.body != what+" deleted" || strings.Contains(d.logs.String(), "delSite") {
					t.Errorf("%+v, and the log says %q; expected 200, and nothing in the log", answer, d.logs.String())
				}
				d.isDeleted("after its deletion", "localhost", c.subdomain, true)
				d.expect("after its deletion", map[string]int{name: 404, "other.test": 200})
				return
			}
			reason, lines := "Error deleting: the folder of "+name+" can't be moved ("+c.code.Error()+"): nothing is deleted", 1
			if c.code == 2 { // Not found, and there when it is looked at: nothing to say in the log
				reason, lines = "Error deleting: the folder of "+name+" wasn't found to be moved, and now it is there: nothing is deleted. Try again", 0
			}
			if answer.err != nil || answer.code != 400 || answer.body != reason || tries != 1 {
				t.Errorf("%+v after %d tries; expected 400 %q after one", answer, tries, reason)
			}
			if said := r255Lines(d.logs, "level=ERROR", "delSite", folder, c.code.Error()); len(said) != lines {
				t.Errorf("the log says %q; expected %d lines with the reason", d.logs.String(), lines)
			}
			d.isDeleted("after the error", "localhost", c.subdomain, false)
			d.expect("after the error", map[string]int{"localhost": 200, "www.localhost": 200, "other.test": 200})
		})
	}
}

// B32: what stays open is given up once the wait is over, with why in the answer and in the log. The site is as it was,
// and is served again. Meanwhile it is tried now and then, not without stopping, and it can be deleted later.
func TestR255_B32_WhatStaysOpen(t *testing.T) {
	r255OnWindows(t)
	const waits = 500 * time.Millisecond
	d := r255LeavingSites(t)
	d.waits(waits)
	tries, open := 0, true
	var first, last time.Time
	d.moves("localhost", func(do func() error) error {
		if !open {
			return do()
		}
		if last = time.Now(); tries == 0 {
			first = last
		}
		tries++
		return r255Open(5)
	})
	r255DeleteSite(t, d.base, d.token, "with something open", "localhost", "", 400, "Error deleting: the folder of localhost can't be moved, as while a download, a script or another program has something of it open: nothing is deleted. Try again later")
	if most := int(waits/publicDirPause) + 2; tries > most || last.Sub(first) < waits {
		t.Errorf("%d tries in %v; expected %d at most, for %v at least", tries, last.Sub(first), most, waits)
	}
	if said := r255Lines(d.logs, "level=ERROR", "delSite", "localhost", "rename @ @.previous"); len(said) != 1 {
		t.Errorf("the log says %q; expected a line with the reason", d.logs.String())
	}
	d.isDeleted("given up", "localhost", "", false)
	d.expect("given up", map[string]int{"localhost": 200, "www.localhost": 200, "other.test": 200})
	open = false
	r255DeleteSite(t, d.base, d.token, "with nothing open", "localhost", "", 200, "Site deleted")
	d.isDeleted("at the second time", "localhost", "", true)
}

// B32: from when a site begins to be deleted nothing of it is served, so nobody opens anything else of it: 503, which no
// cache keeps, with its subdomains, whose folders go with its own. The other sites are, and those that the deletion of a
// subdomain leaves. So are all of them, on a slow disk, while the folder is moved.
func TestR255_B32_NothingElseOfItIsOpened(t *testing.T) {
	for _, c := range []struct {
		subdomain    string
		while, after map[string]int
	}{
		{"", map[string]int{"localhost": 503, "www.localhost": 503, "any.localhost": 503, "alias.test": 503, "other.test": 200},
			map[string]int{"localhost": 404, "www.localhost": 404, "any.localhost": 404, "alias.test": 404, "other.test": 200}},
		{"www", map[string]int{"localhost": 200, "www.localhost": 503, "any.localhost": 200, "alias.test": 200, "other.test": 200},
			map[string]int{"localhost": 200, "www.localhost": 200, "any.localhost": 200, "alias.test": 200, "other.test": 200}}, // By the wildcard
		{"*", map[string]int{"localhost": 200, "www.localhost": 200, "any.localhost": 503, "alias.test": 200, "other.test": 200},
			map[string]int{"localhost": 200, "www.localhost": 200, "any.localhost": 404, "alias.test": 200, "other.test": 200}},
	} {
		t.Run(fmt.Sprintf("subdomain %q", c.subdomain), func(t *testing.T) {
			d := r255LeavingSites(t)
			for _, file := range []string{"localhost/@" + acmeChallengePath + "token", siteFolder("localhost", "*") + "@/index.html"} {
				if err := os.MkdirAll(filepath.Dir(d.dir+file), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(d.dir+file, []byte("token.key"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			updateSettings(true)
			if code, body, err := post(d.base, "/admin:inside:addAlias?s=localhost&d=&a=alias.test", d.token); err != nil || code != 200 {
				t.Fatalf("the alias: %d %q %v", code, body, err)
			}
			d.expect("before", map[string]int{"localhost": 200, "www.localhost": 200, "any.localhost": 200, "alias.test": 200, "other.test": 200})
			moving, moved, once := make(chan struct{}), make(chan struct{}), sync.Once{}
			d.moves(strings.TrimSuffix(siteFolder("localhost", c.subdomain), "/"), func(do func() error) error {
				once.Do(func() { close(moving) })
				<-moved
				return do()
			})
			answers := d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", c.subdomain)
			<-moving
			d.expect("while it is moved", c.while)
			if code, _ := d.served("localhost", acmeChallengePath+"token"); code != c.while["localhost"] {
				t.Errorf("an ACME challenge while it is moved: %d; expected %d", code, c.while["localhost"])
			}
			close(moved)
			if answer := <-answers; answer.err != nil || answer.code != 200 {
				t.Errorf("%+v; expected 200", answer)
			}
			d.expect("after its deletion", c.after)
		})
	}
}

// B32: while a deletion waits, the reloads and the other actions of the panel go on, without waiting for it, and a reload
// doesn't have its site served again.
func TestR255_B32_TheReloadsGoOn(t *testing.T) {
	r255OnWindows(t)
	d := r255LeavingSites(t)
	d.waits(time.Minute)
	tried, closes := d.open("localhost")
	answers := d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", "")
	<-tried
	for range 3 {
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
		if ok, message := addSiteFromPanel("later.test", ""); !ok {
			t.Fatal(message)
		}
		if deleted, message, _ := deleteSiteFromPanel("later.test", ""); !deleted {
			t.Fatal(message)
		}
	}
	d.expect("while it waits", map[string]int{"localhost": 503, "www.localhost": 503, "other.test": 200})
	free := 0
	for range 50 {
		if settingsUpdateMutex.TryLock() {
			settingsUpdateMutex.Unlock()
			free++
		}
		time.Sleep(time.Millisecond)
	}
	if free < 25 { // Only each try has it, for an instant
		t.Errorf("the lock of the reloads is free %d times of 50, while a deletion waits", free)
	}
	select {
	case answer := <-answers:
		t.Fatalf("%+v; expected it to wait", answer)
	default:
	}
	closes()
	if answer := <-answers; answer.err != nil || answer.code != 200 || answer.body != "Site deleted" {
		t.Errorf("%+v; expected 200", answer)
	}
}

// B32: each time that it is tried, a deletion looks again at what may have changed since: its session, its client (what is
// cancelled can't be deleted seconds later), the directory of the sites, and its site. Another one with its name, that of
// another directory or one made later, isn't the one to delete.
func TestR255_B32_WhatChangesWhileItWaits(t *testing.T) {
	r255OnWindows(t)
	const session, client, directory, kept = "its session is closed", "its client leaves", "the directory of the sites is another", "it is only kept in another directory"
	const again, hand, twice = "it is deleted and made again", "its folder is deleted by hand", "it is deleted twice at once"
	for _, c := range []struct {
		name, protocol string
		code           int // 0: no answer comes
		body           string
	}{
		{session, "HTTP/1", 0, ""},
		{client, "HTTP/1", 0, ""},
		{client, "HTTP/2", 0, ""},
		{directory, "HTTP/1", 400, "The sites directory changed meanwhile: nothing is deleted"},
		{kept, "HTTP/1", 400, "The sites directory changed meanwhile: nothing is deleted"},
		{again, "HTTP/1", 400, "The folder of localhost is another one since its deletion was asked for: nothing is deleted"},
		{hand, "HTTP/1", 200, "Site deleted"},
		{twice, "HTTP/1", 400, "Site not found"},
	} {
		t.Run(c.name+" over "+c.protocol, func(t *testing.T) {
			other := filepath.ToSlash(t.TempDir()) + "/" // Before the state of the test: its logs are closed before it goes
			d := r255LeavingSites(t)
			d.waits(time.Minute)
			servers := r255Servers(t)
			tried, closes := d.open("localhost")
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			answers := d.deleting(ctx, servers[c.protocol], "localhost", "")
			<-tried
			deleted := false
			switch c.name {
			case session:
				withGlobalLock(closeSessionsLocked)
			case client:
				leave()
			case directory, kept:
				folder := map[string]string{directory: "localhost/@", kept: "elsewhere.test/@"}[c.name]
				if err := os.MkdirAll(other+folder, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(other+configFileName, []byte(`{"^":{"v":"2"},"localhost":{"":{"-":{"kept.html":"1"}}}}`), 0600); err != nil {
					t.Fatal(err)
				}
				if ok, message := setSitesDir(other, ""); !ok {
					t.Fatal(message)
				}
				defer func() {
					if state := map[string]string{directory: "active", kept: "kept"}[c.name]; r255Site("localhost", "") != state {
						t.Errorf("the site of the other directory is %s; expected %s", r255Site("localhost", ""), state)
					}
				}()
			case again, hand: // Between two tries
				settingsUpdateMutex.Lock()
				r255Move(t, d.dir+"localhost", d.dir+"localhost.away")
				if deleted = c.name == hand; !deleted {
					r255Move(t, d.dir+"other.test", d.dir+"localhost") // Active all the time, as one that is added again
				}
				settingsUpdateMutex.Unlock()
			case twice:
				second := d.deleting(context.Background(), servers["HTTP/1"], "localhost", "")
				if !eventually(20*time.Second, func() (both bool) {
					withReadLock(func() { both = sitesLeaving[diskSite{"localhost", ""}] == 2 })
					return both
				}) {
					t.Fatal("the second one doesn't wait")
				}
				closes()
				first, other := <-answers, <-second
				if deleted = true; first.code == 200 { // Either may be the one that does it
					first, other = other, first
				}
				if other.code != 200 || other.body != "Site deleted" {
					t.Errorf("the one that deletes it: %+v; expected 200", other)
				}
				ended := make(chan r255Uploaded, 1)
				ended <- first
				answers = ended
			}
			// It gives up at once, with its folder still open, and the site is served as any other
			if !eventually(20*time.Second, func() (none bool) {
				withReadLock(func() { none = len(sitesLeaving) == 0 })
				return none
			}) {
				t.Fatal("the deletion goes on waiting")
			}
			closes()
			answer := <-answers
			switch c.name {
			case session:
				if answer.err != nil || answer.header.Get("X-Turbo-Login") != "required" {
					t.Errorf("%+v; expected to sign in again", answer)
				}
			case client:
				if !errors.Is(answer.err, context.Canceled) {
					t.Errorf("%+v; expected none", answer)
				}
			default:
				if answer.err != nil || answer.code != c.code || answer.body != c.body {
					t.Errorf("%+v; expected %d %q", answer, c.code, c.body)
				}
			}
			if c.name == directory || c.name == kept {
				if !dirExists(d.dir + "localhost/@") {
					t.Error("the folder of the site in the first directory is gone")
				}
				return
			}
			d.isDeleted("afterwards", "localhost", "", deleted)
			if !deleted {
				d.expect("afterwards", map[string]int{"localhost": 200})
			}
		})
	}
}

// B32: a site that is deleted twice at once isn't served while one of the two waits, though the other has ended.
func TestR255_B32_NotServedWhileAnyWaits(t *testing.T) {
	r255OnWindows(t)
	d := r255LeavingSites(t)
	d.waits(time.Minute)
	tried, closes := d.open("localhost")
	waiting := func(expected int) {
		t.Helper()
		if !eventually(20*time.Second, func() (these bool) {
			withReadLock(func() { these = sitesLeaving[diskSite{"localhost", ""}] == expected })
			return these
		}) {
			t.Fatalf("there aren't %d deletions waiting", expected)
		}
	}
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	first := d.deleting(ctx, r255Server{d.base, http.DefaultClient}, "localhost", "")
	<-tried
	second := d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", "")
	waiting(2)
	leave()
	<-first
	waiting(1)
	d.expect("with one of the two given up", map[string]int{"localhost": 503, "www.localhost": 503, "other.test": 200})
	closes()
	if answer := <-second; answer.err != nil || answer.code != 200 || answer.body != "Site deleted" {
		t.Errorf("%+v; expected 200", answer)
	}
}

// B32: an upload to a site that is being deleted is refused, and one that was waiting for the same open file, too. The
// folder of the site, which is moved without the global lock, could go between the two renames of the upload: its answer
// was then that what the site was missing was in a folder that was no longer there.
func TestR255_B32_AnUploadMeanwhile(t *testing.T) {
	const refused = "The site is being deleted: nothing was replaced"
	d := r255LeavingSites(t)
	u := &r255Uploads{t: t, folder: d.dir + "localhost/", base: d.base, token: d.token}
	u.write("www/@/css/a.css", "the previous one")
	moving, moved, once := make(chan struct{}), make(chan struct{}), sync.Once{}
	d.moves("localhost", func(do func() error) error {
		once.Do(func() { close(moving) })
		<-moved
		return do()
	})
	answers := d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", "")
	<-moving
	if code, body := u.upload("index.html"); code != 400 || body != refused {
		t.Errorf("an upload while the site is moved: %d %q; expected 400 %q", code, body, refused)
	}
	if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
		t.Errorf("left next to @: %v %v", uploads, previous)
	}
	close(moved)
	if answer := <-answers; answer.err != nil || answer.code != 200 {
		t.Errorf("%+v; expected 200", answer)
	}
	if said := r255Lines(d.logs, "level=ERROR"); len(said) > 0 {
		t.Errorf("the log says %q", said)
	}
}

// B32: the same, for an upload that waited already when the deletion of its site began.
func TestR255_B32_AnUploadThatWaited(t *testing.T) {
	r255OnWindows(t)
	d := r255LeavingSites(t)
	d.waits(time.Minute)
	u := &r255Uploads{t: t, folder: d.dir + "localhost/", base: d.base, token: d.token}
	u.insists(50 * time.Millisecond)
	tried, closes := d.open("localhost")
	waiting, once := make(chan struct{}), sync.Once{}
	u.renames(func(from, to string, do func() error) error {
		if from != "@" {
			return do()
		}
		once.Do(func() { close(waiting) })
		return r255Open(5)
	})
	upload := u.uploading(context.Background(), r255Server{d.base, http.DefaultClient}, "index.html")
	<-waiting
	deletion := d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", "")
	<-tried
	if answer := <-upload; answer.err != nil || answer.code != 400 || answer.body != "The site is being deleted: nothing was replaced" {
		t.Errorf("the upload: %+v; expected 400, while the deletion waits", answer)
	}
	closes()
	if answer := <-deletion; answer.err != nil || answer.code != 200 {
		t.Errorf("the deletion: %+v; expected 200", answer)
	}
	d.isDeleted("afterwards", "localhost", "", true)
}

// B32: the pause between two tries is that of the disk. What the last one waited for a lock, for as long as a reload or an
// upload had it, was counted as if the disk were slow, and the next one came four times that later.
func TestR255_B32_TheQueueForALockIsNotTheDisks(t *testing.T) {
	r255OnWindows(t)
	const busy, soon = 700 * time.Millisecond, 1500 * time.Millisecond // Less than four times it
	for _, c := range []struct {
		name string
		lock sync.Locker
	}{{"a deletion", &settingsUpdateMutex}, {"a deletion", &globalMutex}, {"an upload", &globalMutex}} {
		t.Run(c.name, func(t *testing.T) {
			d := r255LeavingSites(t)
			d.waits(time.Minute)
			u := &r255Uploads{t: t, folder: d.dir + "localhost/", base: d.base, token: d.token}
			u.insists(0)
			tried, closes := d.open("localhost")
			var answers <-chan r255Uploaded
			if c.name == "an upload" {
				var closed atomic.Bool
				first, once := make(chan struct{}), sync.Once{}
				tried, closes = first, func() { closed.Store(true) }
				u.renames(func(from, to string, do func() error) error {
					defer once.Do(func() { close(first) })
					if from == "@" && !closed.Load() {
						return r255Open(5)
					}
					return do()
				})
				answers = u.uploading(context.Background(), r255Server{d.base, http.DefaultClient}, "index.html")
			} else {
				answers = d.deleting(context.Background(), r255Server{d.base, http.DefaultClient}, "localhost", "")
			}
			<-tried
			time.Sleep(2 * publicDirPause)
			d.busy.Store(true)
			c.lock.Lock()
			time.Sleep(busy)
			c.lock.Unlock()
			time.Sleep(2 * publicDirPause) // That try has ended, with something still open
			closes()
			began := time.Now()
			if answer := <-answers; answer.err != nil || answer.code != 200 || time.Since(began) > soon {
				t.Errorf("%+v, %v after nothing was open; expected 200 before %v", answer, time.Since(began), soon)
			}
		})
	}
}

// B32: the time of a request (RT) is for it to arrive, and that of its answer (WT) counts from when there is one: neither
// ends a deletion that waits, nor is taken for a client that left.
func TestR255_B32_TheWaitHasATimeOfItsOwn(t *testing.T) {
	r255OnWindows(t)
	for _, protocol := range []string{"HTTP/1", "HTTP/2"} {
		t.Run(protocol, func(t *testing.T) {
			d := r255LeavingSites(t)
			const read, write, open = time.Second, 400 * time.Millisecond, 1600 * time.Millisecond
			r255Limits(read, write)
			servers := r255Servers(t)
			tried, closes := d.open("localhost")
			answers := d.deleting(context.Background(), servers[protocol], "localhost", "")
			<-tried
			time.Sleep(open)
			closes()
			if answer := <-answers; answer.err != nil || answer.code != 200 {
				t.Errorf("%+v; expected 200 after %v, with %v to arrive and %v to be answered", answer, open, read, write)
			}
		})
	}
}

// B32, with nothing simulated: a visitor takes a large file of the site, slowly. If the download ends while its deletion
// waits, the site is deleted; if it goes on, it isn't, on Windows, and it is as it was. The download is whole in both cases.
func TestR255_B32_WhileAFileIsDownloaded(t *testing.T) {
	const size = 64 << 20 // More than what goes out to a client that doesn't read
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("ends %v", ends), func(t *testing.T) {
			d := r255LeavingSites(t)
			if !ends {
				d.waits(300 * time.Millisecond)
			}
			if err := os.WriteFile(d.dir+"localhost/@/large.bin", nil, 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(d.dir+"localhost/@/large.bin", size); err != nil {
				t.Fatal(err)
			}
			connection := r255AskUnread(t, d.base, "/large.bin")
			response, err := http.ReadResponse(bufio.NewReader(connection), nil) // It is on its way
			if err != nil {
				t.Fatal(err)
			}
			rest := func() {
				t.Helper()
				_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
				if n, err := io.Copy(io.Discard, response.Body); n != size || err != nil {
					t.Errorf("the download: %d bytes, %v; expected it whole", n, err)
				}
			}
			tried, once := make(chan struct{}), sync.Once{}
			d.moves("localhost", func(do func() error) error {
				defer once.Do(func() { close(tried) })
				return do()
			})
			answers := d.deleting(context.Background(), r255Server{d.base, &http.Client{Timeout: time.Minute}}, "localhost", "")
			<-tried
			if ends {
				rest()
			}
			answer := <-answers
			if !ends && runtime.GOOS == "windows" {
				if answer.code != 400 || !strings.HasPrefix(answer.body, "Error deleting: the folder of localhost can't be moved") {
					t.Errorf("%+v; expected 400, with why", answer)
				}
				d.isDeleted("while it is downloaded", "localhost", "", false)
				d.expect("while it is downloaded", map[string]int{"localhost": 200, "www.localhost": 200})
			} else {
				if answer.code != 200 || answer.body != "Site deleted" {
					t.Errorf("%+v; expected 200", answer)
				}
				d.isDeleted("afterwards", "localhost", "", true)
			}
			if !ends {
				rest()
			}
		})
	}
}

// B32, with nothing simulated: sites whose visitors read without stopping, or those of their subdomain, are deleted at the
// first time that it is asked for. On Windows, most weren't.
func TestR255_B32_WithVisitorsAllTheTime(t *testing.T) {
	d := r255LeavingSites(t)
	const sites = 6
	page := strings.Repeat("a page that takes a moment to be read. ", 5000)
	for n := range sites {
		for _, folder := range []string{"/@", "/www/@"} {
			if err := os.MkdirAll(fmt.Sprintf("%ss%d.test%s", d.dir, n, folder), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fmt.Sprintf("%ss%d.test%s/index.html", d.dir, n, folder), []byte(page), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	updateSettings(true)
	serverRequestLimits.CII.Store(1 << 40) // The visitors come from one address, and don't stop
	for n := range sites {
		site := fmt.Sprintf("s%d.test", n)
		host := []string{"", "www."}[n%2] + site
		ending, read := make(chan struct{}), atomic.Int64{}
		var visitors sync.WaitGroup
		for range 6 {
			visitors.Add(1)
			go func() {
				defer visitors.Done()
				client := &http.Client{Timeout: clientTimeout(), Transport: &http.Transport{}}
				defer client.CloseIdleConnections()
				for {
					select {
					case <-ending:
						return
					default:
					}
					request, _ := http.NewRequest("GET", d.base+"/", nil)
					request.Host = host
					response, err := client.Do(request)
					if err != nil {
						continue
					}
					if text, err := io.ReadAll(response.Body); response.StatusCode == 200 && (err != nil || string(text) != page) {
						t.Errorf("%s: a page of %d bytes, %v; expected it whole", host, len(text), err)
					} else if response.StatusCode == 200 {
						read.Add(1)
					}
					response.Body.Close()
				}
			}()
		}
		var answer r255Uploaded
		visited := eventually(20*time.Second, func() bool { return read.Load() > 20 })
		if visited {
			answer = <-d.deleting(context.Background(), r255Server{d.base, &http.Client{Timeout: time.Minute}}, site, "")
		}
		close(ending)
		visitors.Wait()
		if !visited {
			t.Fatalf("%s isn't read", host)
		}
		if answer.err != nil || answer.code != 200 || answer.body != "Site deleted" {
			t.Errorf("%s, read %d times: %+v; expected 200", host, read.Load(), answer)
		}
		d.isDeleted("after its deletion", site, "", true)
	}
}

// I24: the folder of a deleted site is put aside with a name that no other one has, however many are deleted at the same
// instant. The name was taken from the time, and the clock of Windows moves in steps: the second deletion of a step couldn't
// put its folder aside while that of the first was there. Here the clock stands still, on any system, and only moves if a
// deletion has to try again.
func TestR255_I24_DeletedAtTheSameInstant(t *testing.T) {
	dir := initForTest(t)
	for _, folder := range []string{"one.test/a/@", "one.test/b/@", "one.test/@", "two.test/@"} {
		if err := os.MkdirAll(dir+folder, 0755); err != nil {
			t.Fatal(err)
		}
	}
	updateSettings(true)
	synctest.Test(t, func(t *testing.T) {
		action, began := ownAction(), time.Now()
		for _, site := range []diskSite{{"one.test", "a"}, {"one.test", "b"}, {"one.test", ""}, {"two.test", ""}} {
			deleted, message, aside := action.deleteSiteFromPanel(site.site, site.subdomain)
			if waited := time.Since(began); !deleted || waited != 0 || !dirExists(aside) {
				t.Errorf("%v: %v, %q, its folder in %q, after %v; expected it deleted at the first try, and its folder aside", site, deleted, message, aside, waited)
			}
		}
	})
}
