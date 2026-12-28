//go:build unix

package server

import (
	"os"
	"testing"
)

// r255HoldConfig keeps the file at path from being read, by its permissions, until release. Its date and size don't
// change.
func r255HoldConfig(t *testing.T, path string) (release func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a file that its owner can't read: without root")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	release = func() { os.Chmod(path, 0600) }
	t.Cleanup(release)
	return release
}
