//go:build unix

package server

// The tests of I30 of the review of v2.5.5 with a file of the system that opens and can't be read: the speed of a network
// interface that has none (Linux).

import (
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const r255NoSpeed = "/sys/class/net/lo/"

// r255Speed skips the test where there is no such file.
func r255Speed(t *testing.T) {
	t.Helper()
	if info, err := os.Stat(r255NoSpeed + "speed"); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Skip("there is no file here that opens and can't be read")
	}
	if _, err := os.ReadFile(r255NoSpeed + "speed"); err == nil {
		t.Skip("it can be read here")
	}
}

// I30: it gets 503, as one that doesn't open, whatever the system says of why, with any protocol.
func TestR255_I30_AFileOfTheSystemThatCantBeRead(t *testing.T) {
	r255Speed(t)
	c := r255ContentsSite(t)
	clock := r255Clock(t)
	if err := os.RemoveAll(c.root); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(r255NoSpeed, strings.TrimSuffix(c.root, "/")); err != nil {
		t.Fatal(err)
	}
	servers, ends := r255FileServers(t, serverHandlerFn)
	for protocol, server := range servers {
		for _, method := range []string{"GET", "HEAD"} {
			atomic.AddInt64(clock, int64(time.Minute))
			c.logs.Reset()
			answer := r255AskFile(t, server, method, "/speed", nil)
			if ended := <-ends; ended || answer.cut || answer.status != 503 || answer.header.Get("Retry-After") != "2" || answer.header.Get("Cache-Control") != "" {
				t.Errorf("%s %s: %d, cut %v, %v", method, protocol, answer.status, answer.cut, answer.header)
			}
			if lines := r255Lines(c.logs, "can't be read: 503", "path=/speed ", syscall.EINVAL.Error()); len(lines) != 1 || strings.Count(c.logs.String(), "\n") != 1 {
				t.Errorf("%s %s: the log: %q; expected a line", method, protocol, c.logs)
			}
		}
	}
}

// I30: the same for the challenge of the certificate of the panel, also when what the system says is, of opening a file, that
// there is none.
func TestR255_I30_AChallengeThatCantBeRead(t *testing.T) {
	r255Speed(t)
	c := r255ContentsSite(t)
	r255PanelHost(t, "panel.r255.test")
	folder := c.dir + "turbo.panel/webroot/.well-known/"
	if err := os.MkdirAll(folder, 0755); err != nil {
		t.Fatal(err)
	}
	r255Challenge(t, c, "speed", func() func() {
		if err := os.Symlink(r255NoSpeed, folder+"acme-challenge"); err != nil {
			t.Fatal(err)
		}
		return func() { os.Remove(folder + "acme-challenge") }
	}, syscall.EINVAL, "")
}
