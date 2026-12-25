//go:build windows

package server

// What the tests of turbo.config of the review of v2.5.5 need of Windows.

import (
	"errors"
	"syscall"
	"testing"
	"time"
)

// r255HoldConfig keeps the file at path from being read, as a program that has it open only for itself, until the
// function that it returns is called. Neither its date nor its size change.
func r255HoldConfig(t *testing.T, path string) (release func()) {
	t.Helper()
	const sharingViolation = syscall.Errno(32)
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	var handle syscall.Handle
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		handle, err = syscall.CreateFile(name, syscall.GENERIC_READ, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			break
		}
		if !errors.Is(err, sharingViolation) || time.Now().After(deadline) { // An antivirus may be looking at what was just written
			t.Fatal(err)
		}
	}
	held := true
	release = func() {
		if held {
			held = false
			syscall.CloseHandle(handle)
		}
	}
	t.Cleanup(release)
	return release
}
