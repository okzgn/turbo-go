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

// Substitute for internal/godebug, which can't be imported outside Go's tree: customNetHttp/regenerate turns its uses,
// godebug.X, into godebug_X. The settings aren't read from GODEBUG: each is "", Go's default behaviour for the language
// version of go.mod.

type godebug_Setting struct{}

func godebug_New(string) *godebug_Setting { return &godebug_Setting{} }

func (s *godebug_Setting) Value() string { return "" }

func (s *godebug_Setting) IncNonDefault() {}
