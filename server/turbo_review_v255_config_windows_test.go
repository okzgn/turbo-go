//go:build windows

package server

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

var (
	r255LockFile   = syscall.NewLazyDLL("kernel32.dll").NewProc("LockFileEx")
	r255UnlockFile = syscall.NewLazyDLL("kernel32.dll").NewProc("UnlockFileEx")
)

// r255HoldConfig keeps the file at path from being read until release, as a program that has it open only for itself.
// Its date and size don't change. Its content is locked too: Windows lets others read a file open like that if its
// opener may not write to it.
func r255HoldConfig(t *testing.T, path string) (release func()) {
	t.Helper()
	const sharingViolation, exclusiveAtOnce, all = syscall.Errno(32), 2 | 1, 0xffffffff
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
			r255UnlockFile.Call(uintptr(handle), 0, all, all, uintptr(unsafe.Pointer(new(syscall.Overlapped)))) // At once: closing it may take a while
			syscall.CloseHandle(handle)
		}
	}
	t.Cleanup(release)
	if locked, _, err := r255LockFile.Call(uintptr(handle), exclusiveAtOnce, 0, all, all, uintptr(unsafe.Pointer(new(syscall.Overlapped)))); locked == 0 {
		t.Fatalf("%s can't be locked: %v", path, err)
	}
	if data, err := os.ReadFile(path); err == nil {
		t.Fatalf("%s is read (%q) while it is held: the test proves nothing", path, data)
	}
	return release
}
