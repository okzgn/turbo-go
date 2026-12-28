//go:build !unix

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

// siteOpenFlags is how a name of a site is opened to be served. Windows has no FIFO in its folders.
const siteOpenFlags = os.O_RDONLY

// missingContentErrors are the errors of opening a name of a site that say that there is no content by that name
// (contentMissing). ERROR_BAD_NETPATH isn't one, though Go calls it "not found": the server of a network share doesn't
// answer.
var missingContentErrors = []syscall.Errno{
	2,              // ERROR_FILE_NOT_FOUND
	3,              // ERROR_PATH_NOT_FOUND
	123,            // ERROR_INVALID_NAME
	161,            // ERROR_BAD_PATHNAME
	206,            // ERROR_FILENAME_EXCED_RANGE
	267,            // ERROR_DIRECTORY
	syscall.EINVAL, // Go's, for a name with a NUL
	syscall.ELOOP,  // Go's, for a link to itself
}

const logOpenFlags = 0
