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

// Whether the scripts of the sites run. Each site is to have a system user of its own for its CGIs and its dx workers,
// so that a script reaches nothing of the other sites nor of Turbo. Where Turbo can't do that, the log and the panel
// say so and no script runs, unless Turbo is started with TURBO_SCRIPTS_WITHOUT_ISOLATION=1.

import (
	"log/slog"
	"os"
	"sync/atomic"
)

const withoutIsolationVariable = "TURBO_SCRIPTS_WITHOUT_ISOLATION"

// msgNoIsolation is what the panel says to who changes the user of a site while they don't have one.
const msgNoIsolation = "Per-user isolation is disabled"

// isolationState is what Turbo does with the scripts, decided at the start and when the sites directory changes.
type isolationState struct {
	notice  string // Why the scripts of each site don't have a user of their own, and what is done; "" if they have it
	scripts bool   // Whether they run
}

var isolationInUse atomic.Pointer[isolationState]

// isolation is the state in use. Before the start decides it, nothing runs.
func isolation() isolationState {
	if state := isolationInUse.Load(); state != nil {
		return *state
	}
	return isolationState{notice: "Turbo is starting. Scripts aren't run."}
}

// withoutIsolation is the state for a reason why the sites can't have users. Scripts run only if they are allowed to,
// with the user that account describes; "" is a Turbo that is root, and nothing makes a script run as root.
func withoutIsolation(reason string, account string, allowed bool) isolationState {
	state := isolationState{notice: reason + ": per-user isolation of sites and subdomains is disabled. ", scripts: allowed && account != ""}
	if state.scripts {
		state.notice += "Scripts run as " + account + "."
	} else {
		state.notice += "Scripts aren't run."
	}
	return state
}

// isolationJSON is "ISO", for the "." of what the panel gets: "1", or the notice. turbo.config doesn't have it.
func isolationJSON(forPanel bool) string {
	if !forPanel {
		return ""
	}
	notice := isolation().notice
	if notice == "" {
		notice = "1"
	}
	return `,"ISO":` + jsonString(notice)
}

// decideIsolation sets what is done with the scripts, and logs it.
func decideIsolation() {
	reason, account := isolationProblem()
	if reason == "" {
		isolationInUse.Store(&isolationState{scripts: true})
		slog.Info("Per-user isolation of sites and subdomains: the scripts of each site run with a system user of its own", "directory", sitesDir.Get())
		keepSitesClosed(sitesDir.Get())
		return
	}
	value := os.Getenv(withoutIsolationVariable)
	if value != "" && value != "0" && value != "1" {
		slog.Warn(withoutIsolationVariable+" is only read as 1: ignored", "value", value)
	}
	state := withoutIsolation(reason, account, value == "1")
	isolationInUse.Store(&state)
	slog.Warn(state.notice)
}
