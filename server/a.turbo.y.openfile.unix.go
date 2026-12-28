//go:build unix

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
	"os"
	"syscall"
)

// siteOpenFlags is how a name of a site is opened to be served: without waiting for a writer if it is a FIFO
// (openSiteFile).
const siteOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK

// missingContentErrors are the errors of opening a name of a site that say that there is no content by that name
// (contentMissing): nothing there, a name that the file system doesn't take, a link to itself, or a socket or a device.
var missingContentErrors = []syscall.Errno{syscall.ENOENT, syscall.ENOTDIR, syscall.ENAMETOOLONG, syscall.EINVAL, syscall.EILSEQ, syscall.ELOOP, syscall.ENXIO, syscall.ENODEV, syscall.EOPNOTSUPP}

// logOpenFlags: a FIFO without a reader answers at once (ENXIO)
const logOpenFlags = syscall.O_NONBLOCK
