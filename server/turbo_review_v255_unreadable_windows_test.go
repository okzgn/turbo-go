//go:build windows

package server

// What the tests of what can't be read (B17 of the review of v2.5.5) need of Windows.

import (
	"errors"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// r255Ways are the ways that there are here to keep a file or a folder from being opened.
var r255Ways = []r255Way{{"open in another program", r255OpenElsewhere}, {"without permission", r255Denied}}

// r255OpenElsewhere opens it as a program that wants it only for itself.
func r255OpenElsewhere(t *testing.T, path string) (release func()) {
	t.Helper()
	const sharingViolation = syscall.Errno(32)
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		handle, err := syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err == nil {
			return func() { syscall.CloseHandle(handle) }
		}
		if !errors.Is(err, sharingViolation) || time.Now().After(deadline) { // An antivirus may be looking at what was just written
			t.Fatal(err)
		}
	}
}

// r255Denied denies everyone its content: with more than that, not even its owner could delete it.
func r255Denied(t *testing.T, path string) (release func()) {
	t.Helper()
	icacls := func(arguments ...string) {
		t.Helper()
		if output, err := exec.Command("icacls", append([]string{filepath.FromSlash(path)}, arguments...)...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %q: %v %s", arguments, err, output)
		}
	}
	const everyone = "*S-1-1-0"
	icacls("/deny", everyone+":(RD)")
	return func() { icacls("/remove:d", everyone) }
}
