//go:build unix

package server

// What the tests of what can't be read (B17 of the review of v2.5.5) need of Unix, and those of what only Unix has.

import (
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// r255Ways are the ways that there are here to keep a file or a folder from being opened.
var r255Ways = []r255Way{{"without permission", r255Denied}}

func r255Denied(t *testing.T, path string) (release func()) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	return func() { os.Chmod(path, info.Mode().Perm()) }
}

// B17: a server with no descriptors left, with many visitors at once, said that its pages didn't exist. They get 503, and
// the page as soon as there is one, whether it lacks that of the folder of the site or that of the file.
func TestR255_B17_NoDescriptorsLeft(t *testing.T) {
	c := r255ContentsSite(t)
	clock := r255Clock(t)
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Skip(err)
	}
	with := func(descriptors int, path string) *responseRecorder {
		t.Helper()
		few := limit
		r255Descriptors(&few.Cur, descriptors)
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &few); err != nil {
			t.Skip(err)
		}
		answer := c.ask("GET", path)
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	for _, path := range []string{"/page.html", "/", "/docs/", "/run.cgi"} {
		*clock += int64(time.Minute)
		before := len(c.reported())
		if answer := with(0, path); answer.code != 503 || answer.header.Get("Retry-After") != "2" {
			t.Errorf("%s with none: %d, Retry-After %q; expected 503", path, answer.code, answer.header.Get("Retry-After"))
		}
		*clock += int64(time.Minute)
		answer := &responseRecorder{code: 200}
		for try := 0; answer.code == 200 && try < 100; try++ { // The file is opened if something of another test was closed meanwhile
			file, err := os.Open(os.DevNull)
			if err != nil {
				t.Fatal(err)
			}
			free := int(file.Fd())
			file.Close()
			answer = with(free+1, path)
		}
		if answer.code != 503 || answer.header.Get("Retry-After") != "2" {
			t.Errorf("%s with one: %d, Retry-After %q; expected 503", path, answer.code, answer.header.Get("Retry-After"))
		}
		if lines := c.reported()[before:]; len(lines) != 2 || !strings.Contains(lines[0], syscall.EMFILE.Error()) || !strings.Contains(lines[1], syscall.EMFILE.Error()) {
			t.Errorf("%s: the log: %q; expected two lines, with %q", path, lines, syscall.EMFILE)
		}
	}
	c.gives(t, "with some again", "/page.html", "PAGE")
	c.gives(t, "with some again", "/run.cgi", "SCRIPT_FILENAME")
}

// r255Descriptors sets a limit of descriptors, whose type isn't the same on every Unix.
func r255Descriptors[number int64 | uint64](limit *number, descriptors int) {
	*limit = number(descriptors)
}

// B17: what is neither a file nor a folder is still what a site doesn't have: 404 at once, and nothing in the log.
func TestR255_B17_NeitherAFileNorAFolder(t *testing.T) {
	c := r255ContentsSite(t)
	t.Chdir(c.root) // macOS takes only short names for a socket
	names := []string{}
	if err := syscall.Mkfifo("fifo.html", 0600); err == nil {
		names = append(names, "/fifo.html")
	}
	if socket, err := net.Listen("unix", "socket.html"); err == nil {
		t.Cleanup(func() { socket.Close() })
		names = append(names, "/socket.html")
	}
	for _, path := range names {
		if answer := c.ask("GET", path); answer.code != 404 || answer.header.Get("Retry-After") != "" {
			t.Errorf("%s: %d, Retry-After %q; expected 404", path, answer.code, answer.header.Get("Retry-After"))
		}
	}
	if lines := c.reported(); len(lines) != 0 {
		t.Errorf("the log: %q; expected nothing of what isn't a file", lines)
	}
}

// B17: Turbo opens each folder on the way to a file, for which it needs permission to read it too. In one that it can only
// enter (0711), which is enough for other servers, its pages "didn't exist", and nothing said why.
func TestR255_B17_AFolderThatCanOnlyBeEntered(t *testing.T) {
	c := r255ContentsSite(t)
	if err := os.Chmod(c.root+"docs", 0111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(c.root+"docs", 0755) })
	answer := c.ask("GET", "/docs/guide.html")
	if answer.code == 200 && answer.body.String() == "GUIDE" {
		t.Skip("it is enough here")
	}
	if lines := c.reported(); answer.code != 503 || len(lines) != 1 || !strings.Contains(lines[0], syscall.EACCES.Error()) {
		t.Errorf("%d, and the log: %q; expected 503 and a line with %q", answer.code, lines, syscall.EACCES)
	}
}
