//go:build linux

/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package customNetHttp

import (
	"os/exec"
	"syscall"
	"unsafe"
)

// turboCGIKeepsLeader: the leader of a CGI's group stays a zombie until the group is released.
const turboCGIKeepsLeader = true

// Arguments of waitid, which syscall doesn't name
const (
	turboPidType = 1          // P_PID
	turboWExited = 0x4        // WEXITED
	turboWNoWait = 0x01000000 // WNOWAIT
	turboSiginfo = 128        // sizeof(siginfo_t)
)

// turboCGIWaitExit waits for the leader of a CGI's group to end without reaping it (WNOWAIT). Its PID is the group's
// ID: once reaped, the system may give it to another process, and a later kill of the group would reach that one's. As
// a zombie it keeps the PID until release, after which nothing kills the group.
func turboCGIWaitExit(cmd *exec.Cmd) {
	var info [turboSiginfo]byte
	for {
		// #nosec G103 -- waitid writes a siginfo_t into info, which outlives the call
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, turboPidType, uintptr(cmd.Process.Pid), uintptr(unsafe.Pointer(&info[0])), turboWExited|turboWNoWait, 0, 0)
		switch errno {
		case 0:
			return // A zombie
		case syscall.EINTR:
		default:
			// waitid isn't available (a seccomp filter, SIGCHLD ignored): wait and reap, as outside Linux. Returning
			// here would take a CGI that still runs for one that ended.
			cmd.Wait()
			return
		}
	}
}
