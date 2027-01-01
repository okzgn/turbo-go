//go:build windows

package server

// What a script does to what others do with the files of its site, by having one open: unlessHeldUp.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// holdOpen opens something and asks the system (an oplock) to have whoever wants to move it, delete it, change its
// permissions or, if share doesn't let them, open it, wait until it is let go.
func holdOpen(t *testing.T, path string, share uint32) (letGo func()) {
	t.Helper()
	name, _ := syscall.UTF16PtrFromString(filepath.FromSlash(path))
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ, share, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OVERLAPPED|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	const request, readAndHandle, writeToo = 0x00090240 /* FSCTL_REQUEST_OPLOCK */, 3, 7
	level := uint32(writeToo)
	if opened, err := lookAtHandle(handle); err != nil || opened.folder { // A folder can't have more
		level = readAndHandle
	}
	event, _, _ := lazySystemProc("kernel32.dll", "CreateEventW").Call(0, 1, 0, 0)
	own := &struct { // It has to be there until the handle is closed
		waiting syscall.Overlapped
		output  [24]byte
	}{waiting: syscall.Overlapped{HEvent: syscall.Handle(event)}}
	input := struct {
		version, size uint16
		level, flags  uint32
	}{1, 12, level, 1}
	var got uint32
	ok, _, err := lazySystemProc("kernel32.dll", "DeviceIoControl").Call(uintptr(handle), request, uintptr(unsafe.Pointer(&input)), unsafe.Sizeof(input),
		uintptr(unsafe.Pointer(&own.output[0])), uintptr(len(own.output)), uintptr(unsafe.Pointer(&got)), uintptr(unsafe.Pointer(&own.waiting)))
	if ok != 0 || !errors.Is(err, syscall.ERROR_IO_PENDING) {
		syscall.CloseHandle(handle)
		t.Skipf("the disk doesn't let a file be held: %v", err)
	}
	letGo = sync.OnceFunc(func() {
		syscall.CloseHandle(handle)
		syscall.WaitForSingleObject(own.waiting.HEvent, 5000)
		syscall.CloseHandle(own.waiting.HEvent)
		runtime.KeepAlive(own)
	})
	t.Cleanup(letGo)
	return letGo
}

// waitsForHeld changes for how long what is held up is waited for, while the test lasts.
func waitsForHeld(t *testing.T, wait time.Duration) {
	moving, limit := heldUpMoving, heldUpLimit
	t.Cleanup(func() { heldUpMoving, heldUpLimit = moving, limit })
	heldUpMoving, heldUpLimit = wait, wait
}

// withSiteUsers has the sites have users, which nothing is really given to, while the test lasts.
func withSiteUsers(t *testing.T) {
	pretendRootProcess(t, func(rootRequest) rootMessage { return rootMessage{} })
}

// ends says how what ends, which has to be soon.
func ends(t *testing.T, what string, do func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- do() }()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatalf("%s waits for ever", what)
		return nil
	}
}

// What is held up is given up, and what only takes long isn't.
func TestUnlessHeldUp(t *testing.T) {
	withSiteUsers(t)
	waitsForHeld(t, 200*time.Millisecond)
	base := filepath.ToSlash(t.TempDir())
	site := base + "/site"
	for _, held := range []string{"@/file", "@"} {
		os.MkdirAll(site+"/@", 0700)
		os.WriteFile(site+"/@/file", nil, 0600)
		letGo := holdOpen(t, site+"/"+held, 7)
		for what, do := range map[string]func() error{
			"moving the folder of the site": func() error { return renameFile(site, site+"-moved") },
			"moving its @":                  func() error { return renameFile(site+"/@", site+"/previous") },
			"deleting it":                   func() error { return removeTree(site) },
		} {
			if err := ends(t, what, do); !heldOpen(err) || held == "@/file" && !fileExists(site+"/@/file") {
				t.Errorf("%s while %s is held: %v", what, held, err)
			}
		}
		letGo()
		if err := renameFile(site+"/@", site+"/previous"); err != nil {
			t.Errorf("%s was let go: %v", held, err)
		}
	}
	os.MkdirAll(site+"/@", 0700)
	letGo := holdOpen(t, site+"/@", 0)
	if err := ends(t, "listing it", func() error {
		if publicFolderReadable(site) {
			return errors.New("it is listed")
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if letGo(); !publicFolderReadable(site) {
		t.Error("it can't be listed once it is let go")
	}
	if err := unlessHeldUp(200*time.Millisecond, func() error {
		for start := time.Now(); time.Since(start) < 700*time.Millisecond; {
			if err := errors.Join(os.WriteFile(site+"/new", nil, 0600), os.Rename(site+"/new", site+"/newer"), os.Remove(site+"/newer")); err != nil {
				return err
			}
		}
		time.Sleep(400 * time.Millisecond) // Nor what waits for something that isn't a file
		return os.WriteFile(site+"/new", nil, 0600)
	}); err != nil {
		t.Errorf("a work that goes on: %v", err)
	}
}

// The privileged process doesn't wait for a script that holds a file: whose permissions are right, or not.
func TestPermissionsOfAFileHeldUp(t *testing.T) {
	waitsForHeld(t, 200*time.Millisecond)
	server, dir := testRootServer(t, map[string]uint32{"a.test": 4001})
	held := dir + "a.test/@/uploads/held"
	os.MkdirAll(filepath.Dir(held), 0700)
	os.WriteFile(held, nil, 0600)
	if problem := server.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	give := func(when string, left int, writable ...string) {
		t.Helper()
		if err := ends(t, when, func() error {
			answer, err := server.give(rootRequest{Site: "a.test", Folder: dir + "a.test/@", Writable: writable})
			if answer.Left != left {
				t.Errorf("%s, it leaves %d, as %s; expected %d", when, answer.Left, answer.Example, left)
			}
			return err
		}); err != nil {
			t.Errorf("%s: %v", when, err)
		}
	}
	user := testAccount(4001)
	give("free", 0, "uploads")
	letGo := holdOpen(t, held, 7)
	give("held, with the right ones", 0, "uploads")
	give("held, with others", 1)
	if now := accessOf(t, filepath.FromSlash(filepath.Dir(held))); now.can(user, 0x2) {
		t.Errorf("the rest isn't set\n%s", show(now.entries))
	}
	letGo()
	give("let go", 0)
	if now := accessOf(t, filepath.FromSlash(held)); now.can(user, 0x2) {
		t.Errorf("the file that was held has\n%s", show(now.entries))
	}
	letGo = holdOpen(t, dir+"a.test/@", 7)
	defer letGo()
	if err := ends(t, "its @", func() error {
		_, err := server.give(rootRequest{Site: "a.test", Folder: dir + "a.test/@", Writable: []string{wholePublicFolder}})
		return err
	}); err == nil || !strings.Contains(err.Error(), "doesn't let go of it") {
		t.Errorf("its @ is held: %v", err)
	}
	letGo()
	give("its @, let go", 0, wholePublicFolder)
}

// An upload to a site whose script holds its @ is refused, and meanwhile the other sites are served.
func TestUploadToASiteHeldUp(t *testing.T) {
	u := r255UploadsSite(t)
	withSiteUsers(t)
	wait := publicDirWait
	t.Cleanup(func() { publicDirWait = wait })
	publicDirWait = 2 * time.Second
	letGo := holdOpen(t, u.folder+"@", 7)
	server := r255Server{base: u.base, client: http.DefaultClient}
	answers := u.uploading(t.Context(), server, "index.html")
	start, slowest := time.Now(), time.Duration(0)
	for {
		if time.Since(start) > 30*time.Second {
			t.Fatal("the upload isn't answered")
		}
		asked := time.Now()
		request, _ := http.NewRequest("GET", u.base+"/index.html", nil)
		request.Host = "localhost"
		response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
		if err != nil {
			t.Fatalf("while it is held, a page: %v", err)
		}
		response.Body.Close()
		slowest = max(slowest, time.Since(asked))
		select {
		case got := <-answers:
			t.Logf("answered after %v; the slowest page took %v", time.Since(start), slowest)
			if got.err != nil || got.code != 400 || got.body != r255Refused {
				t.Errorf("%+v", got)
			}
			if slowest > 5*time.Second {
				t.Errorf("a page waits %v", slowest)
			}
			u.same("after it is refused", "@", u.has("@"), u.before)
			letGo()
			if got := <-u.uploading(t.Context(), server, "index.html"); got.err != nil || got.code != 200 || got.body != "Data uploaded" {
				t.Errorf("let go: %+v", got)
			}
			return
		case <-time.After(100 * time.Millisecond): // Not to be answered 429
		}
	}
}

// Visitors don't wait for ever for a file, or for an @, that a script holds: each would keep a thread of Turbo.
func TestVisitToASiteHeldUp(t *testing.T) {
	d := r255LeavingSites(t)
	withSiteUsers(t)
	waitsForHeld(t, 200*time.Millisecond)
	os.WriteFile(d.dir+"other.test/@/page.html", []byte("hello"), 0600)
	visit := func(when string, page string, wanted int) {
		t.Helper()
		start := time.Now()
		if code, retryAfter := d.served("other.test", page); code != wanted || (wanted == 503) != (retryAfter != "") || time.Since(start) > 2*time.Second {
			t.Errorf("%s, %s: %d, Retry-After %q, after %v; expected %d", when, page, code, retryAfter, time.Since(start), wanted)
		}
	}
	letGo := holdOpen(t, d.dir+"other.test/@/page.html", 7)
	visit("held", "/page.html", 503)
	visit("another one is held", "/", 200)
	letGo()
	visit("let go", "/page.html", 200)
	letGo = holdOpen(t, d.dir+"other.test/@", 0)
	visit("its @ is held", "/", 503)
	letGo()
	visit("its @ is let go", "/", 200)
}

// The deletion of a site whose script holds it ends the script.
func TestDeletionOfASiteHeldUp(t *testing.T) {
	d := r255LeavingSites(t)
	letGo := holdOpen(t, d.dir+"localhost/www/@/index.html", 7)
	var asked []string
	var mutex sync.Mutex
	pretendRootProcess(t, func(request rootRequest) rootMessage {
		mutex.Lock()
		defer mutex.Unlock()
		if request.Do == "stop" || request.Do == "end" {
			asked = append(asked, request.Do+" "+request.Site)
			letGo()
		}
		return rootMessage{}
	})
	start := time.Now()
	answer := <-d.deleting(context.Background(), r255Server{base: d.base, client: http.DefaultClient}, "localhost", "www")
	if answer.err != nil || answer.code != 200 || !strings.Contains(answer.body, "Subdomain deleted") || time.Since(start) > publicDirWait {
		t.Errorf("after %v: %+v", time.Since(start), answer)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if all := strings.Join(asked, ", "); all != "stop localhost/www, end localhost/www" {
		t.Errorf("asked: %s", all)
	}
	if fileExists(d.dir + "localhost/www/@/index.html") {
		t.Error("its files are there")
	}
}

// A reload doesn't wait for a script that holds the @ of its site, which goes on being served.
func TestReloadWithASiteHeldUp(t *testing.T) {
	d := r255LeavingSites(t)
	withSiteUsers(t)
	waitsForHeld(t, 200*time.Millisecond)
	letGo := holdOpen(t, d.dir+"other.test/@", 0)
	os.MkdirAll(d.dir+"new.test/@", 0700)
	os.WriteFile(d.dir+"new.test/@/index.html", []byte("hello"), 0600)
	ends(t, "a reload", func() error { return updateSettings(true) })
	d.expect("with other.test held", map[string]int{"new.test": 200, "localhost": 200})
	letGo()
	ends(t, "another one", func() error { return updateSettings(true) })
	d.expect("let go", map[string]int{"new.test": 200, "localhost": 200, "other.test": 200})
}
