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
	"sync/atomic"
	"time"
)

// Turbo state that the HTTP server reads (PATCHES.md).

// TurboServerName is the value of the Server header and of the default error template.
const TurboServerName = "OKZGN Turbo"

// Timeouts holds the server time limits (RT, RHT, WT, IT). Each connection loads the current value, so that a change
// from the panel applies without restarting: writers store a new copy.
type Timeouts struct{ RT, RHT, WT, IT time.Duration }

var TurboTimeLimits atomic.Pointer[Timeouts]

// TurboErrorTemplates holds the error templates by HTTP status code (0 is the default one). The map is immutable, so
// that the server reads it without locks: writers store a modified copy.
var TurboErrorTemplates atomic.Pointer[map[int]string]

// Size limits. They are atomic because the panel changes them while requests read them.
var (
	TurboMaxBodySize    atomic.Int64 // Body (MBB)
	TurboMaxHeaderBytes atomic.Int64 // Request headers (MHB)
	TurboMaxURILength   atomic.Int64 // URI length (MUB)
)

// Limits of multipart forms, those of Go. They are atomic because the tests change them.
var (
	TurboMaxFormParts   atomic.Int64 // Parts of a form (TurboWithFormLimits raises it for one request)
	TurboMaxFormHeaders atomic.Int64 // Headers of all the parts of a form
)

func init() {
	TurboTimeLimits.Store(&Timeouts{})
	TurboErrorTemplates.Store(&map[int]string{})
	TurboMaxBodySize.Store(1048576)
	TurboMaxHeaderBytes.Store(5000)
	TurboMaxURILength.Store(1000)
	TurboMaxFormParts.Store(1000)
	TurboMaxFormHeaders.Store(10000)
}
