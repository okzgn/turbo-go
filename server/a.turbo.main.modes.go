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

// The modes of a site's preprocessors, each a way to run the script of a request, written "<mode>><program>" ("cgi"
// without a mode). dynamic does everything they share, and the mode only runs the script. A mode is a file that
// registers itself: a binary without it refuses the mode.

import (
	"time"

	"turbo/customNetHttp"
)

// dynamicJob is a request ready for a mode to run its script. Its body is read whole, within MBB, and a slot taken; its
// context ends when WT runs out or the client goes away; its output is bounded and filtered as a CGI's; the session
// cookie of the panel and the headers with "_" are taken out.
type dynamicJob struct {
	request     *customNetHttp.Request // Its body is in memory or in a temporary file
	output      customNetHttp.ResponseWriter
	executable  string        // The program of the preprocessor, {TURBO_CURRENT_DIR} replaced
	basePath    string        // The content folder of the site
	requestPath string        // SCRIPT_NAME, after the rewrite
	queryString string        // The client's query without the parameters the rewrite's sets, then the rewrite's
	requestURI  string        // What the client asked for, without the parameters that a rewrite's query sets
	timeout     time.Duration // WT; 0, without a limit
	user        string        // The number of the system user that runs the script; "", Turbo's own
	start       scriptStarter // Starts a program with that user; nil, TurboStartProgram
}

// uri is the REQUEST_URI of the job.
func (job *dynamicJob) uri() string {
	if job.requestURI != "" {
		return job.requestURI
	}
	return job.request.URL.RequestURI()
}

type preprocessorMode interface {
	// serve runs the script of job, and returns once its response is complete, or cut.
	serve(job *dynamicJob)
	// idle runs once a minute: a mode that keeps processes ends those it no longer uses, and those of a program that
	// isn't inUse.
	idle(inUse func(executable string) bool)
	// stop ends what the mode keeps running, within wait.
	stop(wait time.Duration)
}

// preprocessorModes are the modes this binary has, by name.
var preprocessorModes = map[string]preprocessorMode{}

func registerPreprocessorMode(name string, mode preprocessorMode) {
	preprocessorModes[name] = mode
}

// idlePreprocessorModes runs the idle of each mode, with the programs of the preprocessors of every site.
func idlePreprocessorModes() {
	inUse := map[string]bool{}
	withReadLock(func() {
		for _, extensions := range preprocessors {
			for _, value := range extensions {
				if _, executable, problem := preprocessorParts(value); problem == "" {
					inUse[executable] = true
				}
			}
		}
	})
	for _, mode := range preprocessorModes {
		mode.idle(func(executable string) bool { return inUse[executable] })
	}
}

func stopPreprocessorModes(wait time.Duration) {
	for _, mode := range preprocessorModes {
		mode.stop(wait)
	}
}
