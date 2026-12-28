//go:build unix && !linux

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

import "os/exec"

// turboCGIKeepsLeader: the leader is reaped as soon as it ends, as Go reaches no waitid with WNOWAIT outside Linux. The
// ID of a group with no processes left may, rarely, be given to another.
const turboCGIKeepsLeader = false

// turboCGIWaitExit waits for the leader of a CGI's group to end, and reaps it.
func turboCGIWaitExit(cmd *exec.Cmd) {
	cmd.Wait()
}
