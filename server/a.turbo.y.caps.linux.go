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

package server

import (
	"errors"
	"log/slog"
	"syscall"
	"unsafe"
)

// PR_CAP_AMBIENT and PR_CAP_AMBIENT_CLEAR_ALL of prctl(2)
const (
	prCapAmbient         = 47
	prCapAmbientClearAll = 4
)

// The structures of capget(2) and capset(2), version 3: two of data, for capabilities 0-31 and 32-63
type capabilityHeader struct {
	version uint32
	pid     int32
}

type capabilityData struct {
	effective, permitted, inheritable uint32
}

const linuxCapabilityVersion3 = 0x20080522

// clearInheritedCapabilities empties the ambient and inheritable capabilities of every thread, so that CGIs and Certbot
// don't inherit CAP_NET_BIND_SERVICE from a systemd unit with AmbientCapabilities. Turbo keeps it in its effective set,
// enough to open :443 later. Capabilities are per thread, hence AllThreadsSyscall, which a binary built with cgo can't
// use: then it is only logged.
func clearInheritedCapabilities() {
	// Each set on its own: the ambient one can't be cleared before Linux 4.3, nor under some seccomp filters
	_, _, ambientErrno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0)
	inheritableErrno := clearInheritableCapabilities()
	for _, step := range []struct {
		set   string
		errno syscall.Errno
	}{{"ambient", ambientErrno}, {"inheritable", inheritableErrno}} {
		switch {
		case step.errno == 0:
		case errors.Is(step.errno, syscall.ENOTSUP):
			slog.Warn("Can't clear the capabilities the CGIs inherit (binary built with cgo): the CGIs inherit Turbo's", "set", step.set)
		default:
			slog.Warn("Can't clear the capabilities the CGIs inherit: the CGIs inherit Turbo's", "set", step.set, "error", step.errno)
		}
	}
}

// clearInheritableCapabilities empties the inheritable set of every thread, and keeps the others.
func clearInheritableCapabilities() syscall.Errno {
	header := capabilityHeader{version: linuxCapabilityVersion3}
	var data [2]capabilityData
	// #nosec G103 -- capget and capset take these structures by address (capabilities(7))
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return errno
	}
	if data[0].inheritable == 0 && data[1].inheritable == 0 {
		return 0
	}
	data[0].inheritable, data[1].inheritable = 0, 0
	header.pid = 0 // Each thread, itself
	// #nosec G103 -- as above
	_, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0)
	return errno
}
