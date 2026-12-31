//go:build !linux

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

// Turbo as root is two processes only on Linux (a.turbo.main.root.linux.go).

import (
	"net"
	"os"
	"os/signal"
	"syscall"
)

func splitProcesses() {}

func openPort(_ string, address string) (net.Listener, error) { return net.Listen("tcp", address) } // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR narrow it

func notifyStop(stop chan os.Signal) { signal.Notify(stop, os.Interrupt, syscall.SIGTERM) }

// isolationProblem is why the sites can't have users of their own, and which user would run their scripts ("", none).
func isolationProblem() (reason string, account string) {
	reason = "Turbo can't give each site a user on this system"
	if os.Geteuid() == 0 { // macOS lets any user open the port 80: there is no need of root
		return reason + ", where it doesn't need root", ""
	}
	return reason, "the user that started Turbo"
}
