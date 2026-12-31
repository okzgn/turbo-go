//go:build !windows

package server

import "os/exec"

// turboCommand runs a program as a user that isn't an administrator: turboBinary skips the tests of root.
func turboCommand(program string) *exec.Cmd { return exec.Command(program) }
