/*
Turbo - A cross-platform, high-performance HTTP web server with a real-time, visual management interface. Manage unlimited domains and multi-level wildcard subdomains, SSL certificates, URI rewrites, request preprocessing, fine-grained request rate and size limiting, as well as custom aliases, headers, MIMEs, and indexes.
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

// CGI: how the preprocessor of a site is run for a request, and what bounds it: its output while a slow client reads
// it (in memory, then in temporary files), the request bodies that wait for the script, and how many run at once.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"turbo/customNetHttp"
)

// clientParameters is query, the client's, as a script gets it through a rewrite whose target has the query set, which
// goes after it: without the parameters that a script could take for one of set's, and with no more of them than leave
// set's among the first maxQueryParameters, those that a preprocessor reads. After 1000 of the client's, the rewrite's
// weren't there for the script (review of v2.5.5, B3). What the client sends after its first maxQueryParameters doesn't
// take the place of those dropped before it: a parameter that comes only there isn't there for QUERY(), and the script
// would get one that the guard of its expression had taken for not sent.
func clientParameters(query string, set string) string {
	if set == "" {
		return query
	}
	query = withoutParametersOf(firstParameters(query, maxQueryParameters), set)
	return firstParameters(query, maxQueryParameters-1-strings.Count(set, "&"))
}

// firstParameters is query with no more than its first most parameters, which "&" separates for the preprocessors. One
// with no more than that stays as it came, with its empty ones, which are counted here (Node's qs does) and read by none.
func firstParameters(query string, most int) string {
	if strings.Count(query, "&") < most {
		return query
	}
	var kept []string
	for parameter := range strings.SplitSeq(query, "&") {
		if parameter != "" && len(kept) < most {
			kept = append(kept, parameter)
		}
	}
	return strings.Join(kept, "&")
}

// withoutParametersOf is query without the parameters that a script could take for one that other sets, by their
// decoded names: the same one, or one that PHP keeps in the same place (phpSamePlace), as "user.role" for "user_role" and
// "role[]" for "role". "&" separates them, and for some CGI libraries ";" too. For the others, and for QUERY(), what
// comes after a ";" is part of the parameter before it, and stays so: when what is left of a parameter has another name
// for them, or one that other sets ("role[;]"), it goes after a ";", which makes it a name that no script reads. It was
// joined to the parameter before it, or became one that the client hadn't sent, and no guard of an expression had seen
// it: of "id=1&role;x", QUERY('id') was "1", and the script got "1;x". The rest keeps its bytes and its order.
func withoutParametersOf(query string, other string) string {
	if query == "" || other == "" {
		return query
	}
	names, variables := make(map[string]bool), make(map[string][][]string)
	for parameter := range strings.SplitSeq(other, "&") {
		for _, part := range append(strings.Split(parameter, ";"), parameter) { // For who separates by ";" and who doesn't
			if part == "" {
				continue
			}
			name := queryParameterName(part)
			names[name] = true
			if variable, _ := phpParameterName(name); variable != "" { // PHP ignores the others
				variables[variable] = append(variables[variable], phpArrayKeys(name))
			}
		}
	}
	isSet := func(parameter string) bool {
		if parameter == "" {
			return false
		}
		name := queryParameterName(parameter)
		variable, _ := phpParameterName(name)
		return names[name] || slices.ContainsFunc(variables[variable], func(keys []string) bool {
			return phpSamePlace(keys, phpArrayKeys(name))
		})
	}
	var kept []string
	changed := false
	for parameter := range strings.SplitSeq(query, "&") {
		left := strings.Join(slices.DeleteFunc(strings.Split(parameter, ";"), isSet), ";")
		if left != "" && (isSet(left) || queryParameterName(left) != queryParameterName(parameter)) {
			left = ";" + left
		}
		if left != "" {
			kept = append(kept, left)
		}
		changed = changed || left != parameter
	}
	if !changed {
		return query
	}
	return strings.Join(kept, "&")
}

// queryParameterName is the name of a parameter of a query ("name=value", or the name alone), decoded as a script reads
// it (scriptQueryUnescape).
func queryParameterName(parameter string) string {
	name, _, _ := strings.Cut(parameter, "=")
	return scriptQueryUnescape(name)
}

// maxQueryParameters is how many parameters of a query every preprocessor reads: dx-core's MAX_PAIRS, and PHP's
// max_input_vars unless it is changed. One that comes only after them isn't there for QUERY() of an expression.
const maxQueryParameters = 1000

// scriptQueryUnescape decodes a name or a value of a query as the preprocessors read them (dx-core's url_decode, PHP's
// urldecode): "+" is a space and "%XX" the byte it names, and a "%" not followed by two hexadecimal digits stays as it
// is. url.QueryUnescape refused such a text whole, and an expression read nothing where the script read the text.
func scriptQueryUnescape(text string) string {
	return percentUnescape(text, true)
}

// phpCookieUnescape decodes the value of a cookie as PHP reads it (rawurldecode): as scriptQueryUnescape, but a "+"
// stays a "+".
func phpCookieUnescape(text string) string {
	return percentUnescape(text, false)
}

// percentUnescape decodes "%XX" into the byte it names, and "+" into a space when plusIsSpace; a "%" not followed by
// two hexadecimal digits stays as it is.
func percentUnescape(text string, plusIsSpace bool) string {
	if strings.IndexByte(text, '%') == -1 && (!plusIsSpace || strings.IndexByte(text, '+') == -1) {
		return text
	}
	unhex := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	decoded := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '+' && plusIsSpace {
			decoded = append(decoded, ' ')
			continue
		}
		if c == '%' && i+2 < len(text) {
			high, okHigh := unhex(text[i+1])
			low, okLow := unhex(text[i+2])
			if okHigh && okLow {
				decoded = append(decoded, high<<4|low)
				i += 2
				continue
			}
		}
		decoded = append(decoded, c)
	}
	return string(decoded)
}

// dynamic runs the preprocessor of a site for a request, with its mode: the program executable runs the script
// requestPath of the folder basePath. vary are the headers the response depends on besides the script's (those the
// expressions of the site's headers read), added to its Vary. What every mode shares is done here (dynamicJob); the
// mode only runs the script.
func dynamic(mode preprocessorMode, basePath string, requestPath string, queryString string, executable string, vary []string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	limits := serverTimeLimits.Load()
	timeout := limits.WT // Zero (no write timeout) leaves the script without limit
	if request.ContentLength > maxBodySize.Load() {
		siteErrorMsg(responseWriter, 413)
		return
	}
	// The body is read whole, up to MBB, before the CGI takes a slot and starts: a client that sends it slowly, or
	// not at all, holds no slot (with the network body, the CGI waited for it until RT), and a CGI always gets
	// CONTENT_LENGTH (chunked, or HTTP/2 without Content-Length). It reaches the CGI through a pipe.
	if request.ContentLength != 0 {
		writeAfterBody(responseWriter, limits)
	}
	request.Body = customNetHttp.MaxBytesReader(responseWriter, request.Body, maxBodySize.Load())
	body, size, cleanup, err := bufferedRequestBodyOf(cgiSlotKeys(ipAddr(request.RemoteAddr)), request.Body, request.ContentLength)
	if timeout > 0 { // For the errors that come before the script runs, that of not having found a slot in time included
		writeWithin(responseWriter, cgiSlotWait+timeout)
	}
	if err != nil {
		var tooLarge *customNetHttp.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			siteErrorMsg(responseWriter, 413)
		case errors.Is(err, errCGIBodyFilesFull): // Too many bodies on disk at once: as without a free slot
			responseWriter.Header().Set("Retry-After", "2")
			siteErrorMsg(responseWriter, 503)
		case errors.As(err, &cgiBodyFileError{}): // The server's temporary folder (full, or not there)
			cgiErrorLog.Printf("Can't keep the body of a request for a CGI: %v", err)
			siteErrorMsg(responseWriter, 500)
		default: // The client's body (cut, or malformed)
			siteErrorMsg(responseWriter, 400)
		}
		return
	}
	// The body is given back as soon as the CGI is done with it (below), not when its response has reached the client:
	// kept until then, a client that didn't read its responses held the budgets of the bodies, which are for every
	// site, with CGIs that had ended. Here for the ways out before that, and for a panic.
	releaseBody := sync.OnceFunc(cleanup)
	defer releaseBody()
	request.Body, request.ContentLength, request.TransferEncoding = body, size, nil
	slotKeys, gotSlot := acquireCGISlot(request.Context(), ipAddr(request.RemoteAddr), cgiSlotWait)
	if !gotSlot {
		if request.Context().Err() != nil { // The client went away while it waited: no one to answer
			panic(customNetHttp.ErrAbortHandler)
		}
		responseWriter.Header().Set("Retry-After", "2") // Too many CGIs running: the server stays responsive
		siteErrorMsg(responseWriter, 503)
		return
	}
	// The CGI's output waits in output for the client (newCGIOutput), so that the CGI, done, frees its slot at once,
	// however slowly the client reads: holding it until the client had read everything let a few clients that don't
	// read keep every slot, and every site's CGIs answered 503. The CGI runs with a context of its own, which the output
	// cancels when it cuts the response (its client already has its share of CGIs waiting for it, or a request needs the
	// slot of one of them).
	// That context ends also when the CGI's time runs out, as the one the CGI host derives from it (P12): the output
	// watches it, so that a CGI ended while it waited in Write for its client frees its slot then.
	var cgiContext context.Context
	var cancelCGI context.CancelFunc
	if timeout > 0 {
		cgiContext, cancelCGI = context.WithTimeout(request.Context(), timeout)
	} else {
		cgiContext, cancelCGI = context.WithCancel(request.Context())
	}
	defer cancelCGI()
	request = request.WithContext(cgiContext)
	_, throughHost := mode.(cgiMode)
	output := newCGIOutput(cgiResponseWriter{ResponseWriter: responseWriter, vary: vary, hostPages: throughHost}, ipAddr(request.RemoteAddr), cancelCGI)
	// The answer to a HEAD is its headers alone (bodyAwaited); and over HTTP/1.0 nothing says that an answer was cut: with
	// its headers there, one whose script is ended before its body would look whole.
	output.ahead = request.Method != "HEAD" && request.ProtoAtLeast(1, 1)
	output.watch(cgiContext)
	slotHeld, completed := true, false
	defer func() {
		// First the slot: on the way out without completing, the CGI host has already waited for the CGI's process
		// (and, when the context ended, killed its group: P12), and the sender may wait for a client that doesn't read
		// until WT + 2 s.
		if slotHeld {
			releaseCGISlot(slotKeys)
		}
		releaseBody() // No one reads it any more: the mode has returned, and its process has ended
		if !completed {
			output.abort() // Cut (the client went away, or WT ran out): nothing more is written
			return
		}
		if output.finish() != nil { // What is left reaches the client, the slot already free
			panic(customNetHttp.ErrAbortHandler) // Not all of it did: cut, so that it doesn't look complete
		}
		if !output.lengthReached(request.Method, basePath+requestPath) {
			// Its client gets what there is of it, and sees it cut. Over HTTP/2 it ended as if it were whole, with fewer
			// bytes than it declared, which closes the connection of a client that counts them (nghttp2: curl).
			_ = customNetHttp.NewResponseController(responseWriter).Flush()
			panic(customNetHttp.ErrAbortHandler)
		}
	}()
	withoutPanelCredentials(request)
	// A header with "_" in its name becomes the same variable as the one with "-" (X_Forwarded_For and
	// X-Forwarded-For are both HTTP_X_FORWARDED_FOR), and the client's could win over what a proxy in front set: as
	// Apache does, they don't reach the CGI.
	for name := range request.Header {
		if strings.IndexByte(name, '_') != -1 {
			delete(request.Header, name)
		}
	}
	// The client's query goes first, without the parameters that the rewrite's query sets, and the rewrite's after it:
	// an application gets the rewrite's value whether it reads the first of a repeated parameter (Python's parse_qs,
	// Perl's CGI.pm) or the last (PHP). Only the last was the rewrite's.
	clientQuery := clientParameters(request.URL.RawQuery, queryString)
	switch {
	case clientQuery != "" && queryString != "":
		queryString = clientQuery + "&" + queryString
	case clientQuery != "":
		queryString = clientQuery
	}
	// REQUEST_URI is what the client asked for, as Apache and nginx pass it (what the routers of the applications read,
	// and compare with their canonical URL), without the parameters that the rewrite's query sets: an application that
	// takes its parameters from REQUEST_URI and not from QUERY_STRING (a CGI of Go: net/http/cgi makes the URL of the
	// request from it) gets no value of the client's for them, and the rewrite's only in QUERY_STRING. With the client's
	// own query there, it got the client's value of a parameter that the rewrite sets; with the rewrite's query there
	// (v2.5.1), an application that compares it with its canonical URL redirected without end.
	requestURI := request.URL.RequestURI()
	if clientQuery != request.URL.RawQuery { // The rewrite sets a parameter that the client sent
		requestURI, _, _ = strings.Cut(requestURI, "?")
		if clientQuery != "" {
			requestURI += "?" + clientQuery
		}
	}
	if timeout > 0 {
		// 2 s after the CGI's own time, which starts now (not before the body was read nor a slot was free): the 504 of
		// a CGI that runs out of time reaches the client.
		writeWithin(responseWriter, timeout+2*time.Second)
	}
	mode.serve(&dynamicJob{request: request, output: output, executable: executable, basePath: basePath, requestPath: requestPath, queryString: queryString, requestURI: requestURI, timeout: timeout})
	completed = true
	releaseCGISlot(slotKeys) // The CGI has ended: its slot is free while its output reaches the client
	slotHeld = false
}

// How much of a CGI's output may wait for its client: in memory, memory per response and budget for all of them;
// beyond, in temporary files, fileMax per response (their size on disk) and fileBudget for all of them. A client
// (limiterKey) may take a quarter of each budget and, in IPv6, its /48 half. Within them a CGI never waits for its
// client, so it ends, and frees its slot, as soon as it is done; beyond them it waits for its client, as it did
// writing straight to it (as nginx's FastCGI buffers do), and only a quarter of the CGI slots may wait like that for
// the responses of one client (a half for a /48): a response beyond is cut, or, if it waits because Turbo has no
// temporary file for it, once a request needs its slot (cutOutputForSlot). A variable, so that tests can lower them
// (under cgiOutputSharesMutex).
type cgiOutputLimitSet struct {
	memory, budget, fileMax, fileBudget int64
}

var cgiOutputLimits = cgiOutputLimitSet{memory: 1 << 20, budget: 64 << 20, fileMax: 256 << 20, fileBudget: 1 << 30}

// segmentMax is the size of each temporary file of a response, an eighth of fileMax (32 MiB): the sender removes a
// file as soon as its client has taken all of it, and gives back what it took, so what was sent never takes more than
// one file. With a single file, emptied only once its client had taken all of it, a client almost as fast as its CGI
// kept on disk, and in the budgets, everything already sent, up to fileMax, where the CGI then waited.
func (limits cgiOutputLimitSet) segmentMax() int64 {
	return limits.fileMax / 8
}

// cgiOutputSegment is one of the temporary files of a response.
type cgiOutputSegment struct {
	file    *os.File
	read    int64 // What of file was sent
	written int64 // What of file was written: its size on disk, counted in the budgets until it is removed or emptied
}

// cgiOutputInUse and cgiOutputFilesInUse are what the outputs of the CGIs take, in memory and in temporary files (their
// size on disk), while they wait for their clients. They change only under cgiOutputSharesMutex.
var cgiOutputInUse, cgiOutputFilesInUse atomic.Int64

// cgiOutputShares are, by client (limiterKey) and, in IPv6, by /48, what the outputs of their CGIs take and how many of
// them have had to wait for their clients. Without them, the clients of one address that didn't read filled the
// budgets, and the CGIs of everyone else waited for those clients again: every site's CGIs answered 503. Guarded by
// cgiOutputSharesMutex, which also makes checking a part of a budget and taking it one step; it is taken after the
// mutex of an output.
var (
	cgiOutputSharesMutex sync.Mutex
	cgiOutputShares      = map[string]*cgiOutputShare{}
)

type cgiOutputShare struct {
	memory, files int64 // What the outputs of its responses take, in memory and in temporary files
	waiting       int64 // Its responses whose CGI has had to wait for the client
	responses     int   // Its responses in progress: the entry goes with the last one
}

// cgiOutputsWithoutFile are the responses whose CGI has had to wait for their client because Turbo has no temporary file
// for them (noFile: its temporary folder is full, or isn't there). Guarded by cgiOutputSharesMutex.
var cgiOutputsWithoutFile = map[*cgiOutput]bool{}

// cgiOutputNetworkKey is the /48 of an IPv6 client, whose /64s are each a client; "" for IPv4.
func cgiOutputNetworkKey(ip string) string {
	address, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	if address = address.Unmap().WithZone(""); address.Is4() {
		return ""
	}
	prefix, _ := address.Prefix(48)
	return prefix.String()
}

// cgiOutputKeys are the entries of cgiOutputShares that a response counts in.
func (output *cgiOutput) cgiOutputKeys() []string {
	keys := make([]string, 0, 2)
	for _, key := range []string{output.client, output.network} {
		if key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

// joinShares and leaveShares count a response in its client and its network while it is in progress. joinShares
// also takes the limits in force (cgiOutputLimits changes only under cgiOutputSharesMutex).
func (output *cgiOutput) joinShares() {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	output.limits = cgiOutputLimits
	for _, key := range output.cgiOutputKeys() {
		share := cgiOutputShares[key]
		if share == nil {
			share = &cgiOutputShare{}
			cgiOutputShares[key] = share
		}
		share.responses++
	}
}

func (output *cgiOutput) leaveShares() {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	for _, key := range output.cgiOutputKeys() {
		if share := cgiOutputShares[key]; share != nil {
			if share.responses--; share.responses <= 0 {
				delete(cgiOutputShares, key)
			}
		}
	}
}

// cgiOutputReservation is the answer of reserveLocked.
type cgiOutputReservation int

const (
	outputReserved   cgiOutputReservation = iota
	outputOverShare                       // Its client (or its /48) has taken its share: the wait is that client's
	outputOverBudget                      // The budget of all of them is full: the wait is no client's in particular
)

// reserveLocked takes size bytes of memory (or, with file, of temporary files) if the quarter of its client, the half
// of its network and the budget allow it, and says which of them doesn't (the client's share before the budget: a
// client over its share waits on its own account, also when the budget is full too); with force, whatever they say (a
// response with nothing waiting always gets a chunk in, so that every CGI makes progress). Callers hold output.mutex.
func (output *cgiOutput) reserveLocked(size int64, file bool, force bool) cgiOutputReservation {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	total, budget := &cgiOutputInUse, output.limits.budget
	if file {
		total, budget = &cgiOutputFilesInUse, output.limits.fileBudget
	}
	part := func(share *cgiOutputShare) *int64 {
		if file {
			return &share.files
		}
		return &share.memory
	}
	if !force {
		for _, key := range output.cgiOutputKeys() {
			limit := budget / 4 // The client's quarter
			if key == output.network {
				limit = budget / 2 // The network's half
			}
			if share := cgiOutputShares[key]; share != nil && *part(share)+size > limit {
				return outputOverShare
			}
		}
		if total.Load()+size > budget {
			return outputOverBudget
		}
	}
	total.Add(size)
	for _, key := range output.cgiOutputKeys() {
		if share := cgiOutputShares[key]; share != nil {
			*part(share) += size
		}
	}
	return outputReserved
}

// releaseLocked gives back what reserveLocked took. Callers hold output.mutex.
func (output *cgiOutput) releaseLocked(size int64, file bool) {
	if size == 0 {
		return
	}
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	if file {
		cgiOutputFilesInUse.Add(-size)
	} else {
		cgiOutputInUse.Add(-size)
	}
	for _, key := range output.cgiOutputKeys() {
		if share := cgiOutputShares[key]; share != nil {
			if file {
				share.files -= size
			} else {
				share.memory -= size
			}
		}
	}
}

// beyondWaitingShareLocked reports whether the CGIs that wait for the client of the response, and more of them, are
// beyond its share: a quarter of the CGI slots (for its network, half). Callers hold cgiOutputSharesMutex.
func (output *cgiOutput) beyondWaitingShareLocked(more int64) bool {
	slots := cgiProcessLimit()
	for _, key := range output.cgiOutputKeys() {
		limit := max(1, slots/4)
		if key == output.network {
			limit = max(1, slots/2)
		}
		if share := cgiOutputShares[key]; share != nil && share.waiting+more > limit {
			return true
		}
	}
	return false
}

// startWaitingLocked counts the response among those whose CGI waits for their client, unless its client already has its
// share of the CGI slots like that. One that waits because Turbo has no temporary file for it is counted all the same,
// and goes on: its client does nothing to make it wait, nor is it over any limit, and only a request that needs its slot
// cuts it (cutOutputForSlot). Callers hold output.mutex.
func (output *cgiOutput) startWaitingLocked() bool {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	if output.noFile {
		cgiOutputsWithoutFile[output] = true
	} else if output.beyondWaitingShareLocked(1) {
		return false
	}
	for _, key := range output.cgiOutputKeys() {
		if share := cgiOutputShares[key]; share != nil {
			share.waiting++
		}
	}
	return true
}

func (output *cgiOutput) stopWaitingLocked() {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	delete(cgiOutputsWithoutFile, output)
	for _, key := range output.cgiOutputKeys() {
		if share := cgiOutputShares[key]; share != nil {
			share.waiting--
		}
	}
}

// cgiOutputCutMutex lets one request at a time look for a response in cutOutputForSlot: each finds another one.
var cgiOutputCutMutex sync.Mutex

// cutOutputForSlot cuts, for a request that waits for a CGI slot, one of the responses that keep theirs because Turbo has
// no temporary file for them: of those whose client has more CGIs waiting for it than its share, the one whose client has
// taken nothing for the longest. It returns the response, whose slot comes free when its CGI has ended (slotFreed), or
// nil. So a client that doesn't read can't keep every slot, and one that does isn't cut while there are slots for all.
// They were cut as soon as they were beyond that share, as those that are over their limits: with the temporary folder
// full, a client that downloaded several files at once lost some of them, however fast it read, with most of the slots
// free; and behind a proxy, every visitor is that client.
func cutOutputForSlot() *cgiOutput {
	cgiOutputCutMutex.Lock()
	defer cgiOutputCutMutex.Unlock()
	for range 3 { // The client of the one chosen may take something right then: another one, if there is
		var chosen *cgiOutput
		var since int64
		cgiOutputSharesMutex.Lock()
		for output := range cgiOutputsWithoutFile {
			waits := output.waitsSince.Load()
			if waits != 0 && (chosen == nil || waits < since) && output.beyondWaitingShareLocked(0) {
				chosen, since = output, waits
			}
		}
		cgiOutputSharesMutex.Unlock()
		if chosen == nil || chosen.cutForSlot() {
			return chosen
		}
	}
	return nil
}

// cutForSlot cuts the response if its CGI waits for its client, and reports whether its slot comes free: also that of
// one whose CGI is being ended already.
func (output *cgiOutput) cutForSlot() bool {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	ending := output.err != nil || output.contextEnded
	if !ending && output.waitsSince.Load() == 0 {
		return false
	}
	output.notWaitingLocked() // Not when it ends: the next request finds the share of its client as this one leaves it
	if !ending {
		output.cutLocked(errCGIOutputSlotNeeded)
	}
	return true
}

// slotFreed reports whether the CGI of the response has ended, and given its slot back.
func (output *cgiOutput) slotFreed() bool {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	return output.closed
}

// cutLocked cuts the response because of err, which its CGI's write gives, and ends that CGI and what it started (P12).
// Callers hold output.mutex.
func (output *cgiOutput) cutLocked(err error) {
	output.err = err
	output.dropLocked()
	if output.cancel != nil {
		output.cancel() // Before the write sees err: nothing takes the answer for one that ended
	}
	output.more.Broadcast()
}

// cgiOutput is the ResponseWriter a CGI writes to: the headers go to the client's writer at once, and the body is
// kept (in memory, then in temporary files) and sent by a goroutine of its own, so that a client that reads slowly,
// or not at all, doesn't hold the CGI (with its slot). Writing to the client fails when it goes away or when WT runs
// out; then the CGI's next write fails too, and the CGI handler ends it.
type cgiOutput struct {
	customNetHttp.ResponseWriter // cgiResponseWriter: the headers the CGI may set, and the client's writer

	declared     int64              // The Content-Length of its headers, once written: no more goes out (-1, none)
	bodyless     bool               // Its status has no body (bodylessStatus): none of it goes out
	written      int64              // The bytes of body that its script has written, also those that don't go out
	limits       cgiOutputLimitSet  // cgiOutputLimits when the response started
	client       string             // limiterKey of its client
	network      string             // The /48 of its client in IPv6 (cgiOutputNetworkKey)
	cancel       context.CancelFunc // Ends the CGI (its context) when the response is cut
	stopWatch    func() bool        // Stops watching the CGI's context (watch)
	contextEnded bool               // The CGI's context ended (watch): a Write that would wait gives up instead
	mutex        sync.Mutex
	more         *sync.Cond          // Signals a new chunk, the end, or that something was sent
	chunks       [][]byte            // In memory, waiting to be sent, in order; all of them before what is in the files
	pending      int                 // Bytes in chunks
	inFlight     int                 // Bytes the sender took from chunks and hasn't written yet: still this response's memory
	segments     []*cgiOutputSegment // The temporary files, once the memory is full: written at the last, sent from the first
	oneFile      bool                // A new temporary file couldn't be created: the output goes on in the last one
	buffer       []byte              // For reading the files, allocated the first time one is read
	noFile       bool                // No temporary file could be used: beyond the memory, the CGI waits
	waiting      bool                // Its CGI has had to wait for the client: counted in startWaitingLocked until the end
	waitsSince   atomic.Int64        // Since when its CGI waits in Write and its client takes nothing (monotonicNow), or 0
	flushing     bool                // A Flush was asked: done after what was written before it
	ahead        bool                // Its headers may go ahead of its body, if its client waits for one (bodyAwaited)
	unflushed    bool                // Something was written to the client since the last flush, its headers included
	streaming    bool                // Its CGI went quiet while it went on (quiet): what is sent is flushed at once
	quietTimer   *time.Timer         // The flush that waits for the CGI to stay quiet (cgiQuietFlushDelay)
	closed       bool                // The CGI is done (or cut): nothing more comes
	ended        bool                // end ran: its shares are given back
	err          error               // Writing to the client failed, or the response was cut
	sending      bool                // The sender is running
	cut          atomic.Bool         // The response was cut: the sender stops between two writes
	done         chan struct{}
}

// errCGIOutputCut is the error of a CGI's write once its response was cut.
var errCGIOutputCut = errors.New("the response was cut")

// errCGIOutputWaitLimit is the error of a CGI's write when its response is cut because the responses of its client
// (or of its /48) already hold their share of the CGI slots waiting for their clients.
var errCGIOutputWaitLimit = errors.New("the response was cut: its client already has its share of CGIs waiting for it")

// errCGIOutputSlotNeeded is the error of a CGI's write when its response is cut for another request (cutOutputForSlot).
// Its first words aren't those of the others: the log groups the errors by them.
var errCGIOutputSlotNeeded = errors.New("cut for a request that needed its slot (CGP): Turbo had no temporary file to keep the response in, and its CGI waited for its client")

// newCGIOutput is the output of a CGI for the client at ip (an address, as ipAddr gives it); cancel ends the CGI.
func newCGIOutput(w customNetHttp.ResponseWriter, ip string, cancel context.CancelFunc) *cgiOutput {
	output := &cgiOutput{ResponseWriter: w, declared: -1, client: limiterKey(ip), network: cgiOutputNetworkKey(ip), cancel: cancel, done: make(chan struct{})}
	output.more = sync.NewCond(&output.mutex)
	output.joinShares()
	cgiSlots.mutex.Lock()
	cgiSlots.outputs++
	cgiSlots.mutex.Unlock()
	return output
}

// watch wakes a Write that waits for room when ctx, the CGI's, ends (its time ran out, or its client went away), and
// cuts the response then: a CGI that waited in Write for its client, already ended by P12, held its slot until the
// sender's write deadline, WT + 2 s later. What is written after that without waiting (the template of a 504 that
// the CGI host sends when the CGI wrote nothing) is kept.
func (output *cgiOutput) watch(ctx context.Context) {
	stop := context.AfterFunc(ctx, output.contextDone)
	output.mutex.Lock()
	output.stopWatch = stop
	output.mutex.Unlock()
}

func (output *cgiOutput) contextDone() {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.contextEnded = true
	output.more.Broadcast() // A Write that waits for room gives up; what is written afterwards (the template of a 504) is kept
}

// notWaitingLocked stops counting the response among those whose CGI waits for their client: its CGI has ended.
// Callers hold output.mutex.
func (output *cgiOutput) notWaitingLocked() {
	if output.waiting {
		output.stopWaitingLocked()
		output.waiting = false
	}
}

// inFilesLocked is what waits in the temporary files to be sent. Callers hold output.mutex.
func (output *cgiOutput) inFilesLocked() int64 {
	var waiting int64
	for _, segment := range output.segments {
		waiting += segment.written - segment.read
	}
	return waiting
}

// onDiskLocked is the size on disk of the temporary files, which is what they take of the budgets: what waits in them
// and what the sender has sent of the first one. Callers hold output.mutex.
func (output *cgiOutput) onDiskLocked() int64 {
	var size int64
	for _, segment := range output.segments {
		size += segment.written
	}
	return size
}

// bodylessStatus reports whether an answer with a status has no body: neither what its script writes of one nor its
// length go out. (Both modes refuse a 1xx, which has none either: it isn't an answer.)
func bodylessStatus(code int) bool {
	return code == 204 || code == 304
}

// declaredLength is the length that the headers of an answer declare for its body, or -1: without a Content-Length, with
// more than one, or with one that isn't a length. Go takes "+4" or "-0" as a number, but sends it as written; and one
// that no body has (beyond an int64), it refuses, and sends over HTTP/1 all the same.
func declaredLength(header customNetHttp.Header) int64 {
	lengths := header.Values("Content-Length")
	if len(lengths) != 1 || !onlyDigits(lengths[0]) {
		return -1
	}
	length, err := strconv.ParseInt(lengths[0], 10, 64)
	if err != nil {
		return -1
	}
	return length
}

// WriteHeader writes the headers of the answer, and takes from them what goes out of its body, for every mode: as many
// bytes as they declare, and none with a status that has no body. The rest of what the script writes is dropped, and the
// script goes on to its end (outgoingLocked). The server refuses a write that goes beyond: over HTTP/1, whole, with what
// did fit of it, so that a short answer came empty; over HTTP/2 the first bytes went out, beyond what was declared, which
// closes the connection of a client that counts them (nghttp2: curl) with its other requests. And a CGI was killed at
// its next write: one that answered 204 at once, and went on, halfway through its work.
func (output *cgiOutput) WriteHeader(code int) {
	output.ResponseWriter.WriteHeader(code) // cgiResponseWriter, which drops what isn't a length
	header := output.Header()
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.declared, output.bodyless = declaredLength(header), bodylessStatus(code)
	if output.ahead && bodyAwaited(code, header) { // Flushed once the script is quiet, as what it writes of its body (send)
		output.unflushed = true
		output.startLocked()
	}
}

// bodyAwaited reports whether the client of an answer, once it has its headers, waits for its body: they may go ahead of
// it. The headers of a script that went on waited for the first byte of its body, and with them the open event of an
// EventSource, or the answer of a fetch(). Not those of a status without a body, of a length of 0 or of a redirect: the
// client would leave with them, and a script ends when its client goes away, so that one that answers at once and goes on
// with its work would be ended halfway. Nor those that don't say the type of the body: the server does, by its first bytes.
func bodyAwaited(code int, header customNetHttp.Header) bool {
	_, typed := header["Content-Type"]
	return typed && !bodylessStatus(code) && code/100 != 3 && declaredLength(header) != 0
}

// outgoingLocked counts p among what the script has written, and returns the part of it that goes out. Callers hold
// output.mutex.
func (output *cgiOutput) outgoingLocked(p []byte) []byte {
	before := output.written
	output.written += int64(len(p))
	if output.bodyless {
		return nil
	}
	if output.declared >= 0 {
		return p[:min(int64(len(p)), max(output.declared-before, 0))]
	}
	return p
}

// lengthReached reports whether the script wrote all that the headers of its answer declare, and warns, once a minute for
// each script, when it wrote another length: neither its client nor the log said why its answer came cut, or broke its
// connection. The headers of an answer to HEAD declare the length of the one to GET.
func (output *cgiOutput) lengthReached(method string, script string) bool {
	output.mutex.Lock()
	declared, written := output.declared, output.written
	output.mutex.Unlock()
	if declared < 0 || written == declared || method == "HEAD" {
		return true
	}
	problem := "The answer of a script is longer than the Content-Length it declares, and the rest of it isn't sent"
	if written < declared {
		problem = "The answer of a script is shorter than the Content-Length it declares, and its client sees it cut"
	}
	if logDueOnceAMinute("length|" + strings.ToLower(script)) { // Where names have no case, a request can write it in any
		slog.Warn(problem+" (reported once a minute)", "script", script, "declared", declared, "written", written)
	}
	return written > declared
}

// Write keeps a copy of what goes out of p (outgoingLocked), to be sent: in memory while this response, its client and
// all of them are within their limits (a response with nothing waiting always gets a chunk in), else at the end of its
// temporary files, while within its limits; else it waits until the client takes some. A response that would wait while
// its client already has its share of CGIs waiting is cut, and its CGI ended (startWaitingLocked).
func (output *cgiOutput) Write(p []byte) (int, error) {
	taken := len(p) // Also what doesn't go out
	output.mutex.Lock()
	if p = output.outgoingLocked(p); len(p) == 0 {
		output.mutex.Unlock()
		return taken, nil
	}
	size := int64(len(p))
	keep := func() {
		output.chunks = append(output.chunks, append([]byte(nil), p...)) // io.Copy reuses its buffer
		output.pending += len(p)
	}
admit:
	for {
		if output.err != nil {
			err := output.err
			output.mutex.Unlock()
			return 0, err
		}
		// Whether what keeps p out is this response or its client (its limits, or its share) rather than the budget of
		// all of them: only then does its CGI count among those that wait for that client. A CGI that waits because
		// other clients filled the budget goes on as its own client reads, a chunk at a time, and is never cut for it.
		ownWait := true
		if output.inFilesLocked() == 0 {
			memory := output.pending + output.inFlight
			if memory == 0 { // A response with nothing waiting always gets a chunk in: every CGI makes progress
				output.reserveLocked(size, false, true)
				keep()
				break admit
			}
			if memory+len(p) <= int(output.limits.memory) {
				switch output.reserveLocked(size, false, false) {
				case outputReserved:
					keep()
					break admit
				case outputOverBudget:
					ownWait = false
				}
			}
		}
		if !output.noFile && output.onDiskLocked()+size <= output.limits.fileMax {
			switch output.reserveLocked(size, true, false) {
			case outputReserved:
				if output.spill(p) { // Counted from now on as part of the size of its file
					break admit
				}
				output.releaseLocked(size, true)
				continue // noFile: the memory, or waiting
			case outputOverBudget:
				ownWait = false
			}
		}
		if output.contextEnded { // Its CGI is being ended (its time ran out, or its client went away): no more waiting
			output.cutLocked(errCGIOutputCut)
			output.mutex.Unlock()
			return 0, errCGIOutputCut
		}
		if ownWait && !output.waiting {
			if !output.startWaitingLocked() {
				output.cutLocked(errCGIOutputWaitLimit)
				output.mutex.Unlock()
				return 0, errCGIOutputWaitLimit
			}
			output.waiting = true
		}
		if output.waitsSince.Load() == 0 {
			output.waitsSince.Store(monotonicNow())
		}
		output.more.Wait()
	}
	output.waitsSince.Store(0)
	output.startLocked()
	output.more.Broadcast()
	output.mutex.Unlock()
	return taken, nil
}

// cgiTempFile creates the temporary files of the CGIs (a variable so that tests can give one that fails).
var cgiTempFile = openCGITempFile

// spill writes p at the end of the last temporary file, or of a new one when p doesn't fit in the last (segmentMax),
// and reports whether it could. A chunk is never split: an empty file takes any. A new file that can't be created
// leaves the output in the last one, as a single file (oneFile), without making the CGI wait for that. Callers hold
// output.mutex (the sender reads another part of the files meanwhile).
func (output *cgiOutput) spill(p []byte) bool {
	size := int64(len(p))
	var last *cgiOutputSegment
	if count := len(output.segments); count > 0 {
		last = output.segments[count-1]
	}
	if last == nil || (!output.oneFile && last.written > 0 && last.written+size > output.limits.segmentMax()) {
		file, err := cgiTempFile("turbo-cgi-output-*") // 0600, in Turbo's temporary folder, gone when closed
		switch {
		case err == nil:
			last = &cgiOutputSegment{file: file}
			output.segments = append(output.segments, last)
		case last == nil:
			cgiErrorLog.Printf("Can't create a temporary file for the output of a CGI, which waits for its client without one: %v", err)
			output.noFile = true
			return false
		default:
			cgiErrorLog.Printf("Can't create a temporary file for the output of a CGI, which goes on in the one it has: %v", err)
			output.oneFile = true
		}
	}
	if _, err := last.file.WriteAt(p, last.written); err != nil {
		cgiErrorLog.Printf("Can't write the temporary file of the output of a CGI, which waits for its client without it: %v", err)
		output.noFile = true
		return false
	}
	last.written += size
	return true
}

// clientTookLocked notes that the client has taken a part of the response: if its CGI waits for more, it does since now.
// Callers hold output.mutex.
func (output *cgiOutput) clientTookLocked() {
	if output.waitsSince.Load() != 0 {
		output.waitsSince.Store(monotonicNow())
	}
}

// Flush asks for what was written so far to be flushed to the client once it is sent.
func (output *cgiOutput) Flush() {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.flushing = true
	output.startLocked()
	output.more.Broadcast()
}

// Unwrap lets NewResponseController reach the server's ResponseWriter.
func (output *cgiOutput) Unwrap() customNetHttp.ResponseWriter {
	return output.ResponseWriter
}

// startLocked starts the sender, if it isn't running. Callers hold output.mutex.
func (output *cgiOutput) startLocked() {
	if !output.sending {
		output.sending = true
		go output.send()
	}
}

// cgiQuietFlushDelay is how long a CGI that goes on may be quiet before what it wrote is flushed to its client.
const cgiQuietFlushDelay = 100 * time.Millisecond

// quiet flushes what was sent (the headers alone, if there is nothing else: bodyAwaited) once its CGI has been quiet for
// cgiQuietFlushDelay while it went on, and from then on what is sent is flushed at once: an output that streams
// (server-sent events, progress, the heartbeats of long polling) reaches its client as it is written. Before, nothing was
// flushed until the CGI ended or the server's buffers filled. A CGI that ends within that time is sent whole, with its
// length.
func (output *cgiOutput) quiet() {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.quietTimer = nil
	if output.closed || output.err != nil {
		return
	}
	output.streaming, output.flushing = true, true
	output.more.Broadcast()
}

// send writes the output to the client in order, the memory first and then the files, until the CGI is done and
// all of it is sent, or writing fails.
func (output *cgiOutput) send() {
	defer close(output.done)
	const fileRead = 32 << 10
	for {
		output.mutex.Lock()
		for len(output.chunks) == 0 && output.inFilesLocked() == 0 && !output.flushing && !output.closed && output.err == nil {
			if output.unflushed { // All of it sent and its CGI goes on: flushed at once while it streams, else once it is quiet
				if output.streaming {
					output.flushing = true
					break
				}
				if output.quietTimer == nil {
					output.quietTimer = time.AfterFunc(cgiQuietFlushDelay, output.quiet)
				}
			}
			output.more.Wait()
		}
		if output.err != nil || (len(output.chunks) == 0 && output.inFilesLocked() == 0 && !output.flushing && output.closed) {
			output.mutex.Unlock()
			return
		}
		chunks, flush := output.chunks, output.flushing
		output.inFlight += output.pending // Taken: still this response's memory until written
		output.chunks, output.pending, output.flushing = nil, 0, false
		var segment *cgiOutputSegment // With the memory sent, the next part of the first file
		var file *os.File
		var fromFile, readAt int64
		if len(chunks) == 0 && len(output.segments) > 0 {
			segment = output.segments[0]
			file, readAt = segment.file, segment.read
			if fromFile = min(segment.written-segment.read, fileRead); fromFile > 0 && output.buffer == nil {
				output.buffer = make([]byte, fileRead)
			}
		}
		buffer := output.buffer
		output.mutex.Unlock()

		var err error
		for _, chunk := range chunks {
			if err == nil && output.cut.Load() {
				err = errCGIOutputCut
			}
			if err == nil {
				_, err = output.ResponseWriter.Write(chunk)
			}
			output.mutex.Lock()
			output.inFlight -= len(chunk)
			output.unflushed = true
			output.releaseLocked(int64(len(chunk)), false)
			output.clientTookLocked()
			output.more.Broadcast()
			output.mutex.Unlock()
		}
		if err == nil && fromFile > 0 && !output.cut.Load() {
			read, readErr := file.ReadAt(buffer[:fromFile], readAt)
			if read > 0 {
				_, err = output.ResponseWriter.Write(buffer[:read])
			}
			if err == nil && int64(read) < fromFile { // The response is cut there (finish)
				if err = readErr; errors.Is(err, io.EOF) { // The file is shorter than what was written to it
					err = io.ErrUnexpectedEOF
				}
				cgiErrorLog.Printf("Can't read the temporary file of the output of a CGI: %v", err)
			}
			output.mutex.Lock()
			output.unflushed = output.unflushed || read > 0
			if output.err == nil && len(output.segments) > 0 && output.segments[0] == segment { // Not dropped meanwhile
				if segment.read += int64(read); segment.read == segment.written {
					output.segmentSentLocked()
				}
				output.clientTookLocked()
			}
			output.mutex.Unlock()
		}
		if err == nil && flush {
			err = customNetHttp.NewResponseController(output.ResponseWriter).Flush()
			if errors.Is(err, customNetHttp.ErrNotSupported) {
				err = nil
			}
		}
		output.mutex.Lock()
		if err != nil && output.err == nil {
			output.err = err
			output.dropLocked()
		} else if err == nil && flush {
			output.unflushed = false
		}
		output.more.Broadcast()
		output.mutex.Unlock()
	}
}

// segmentSentLocked deals with the first temporary file once its client has taken all of it: one that isn't the last
// is closed, which deletes it (it has no name), and the last is emptied, to go on with (or closed, if it can't be
// emptied). What it took is given back once it no longer is on disk: until then its size stays counted, however much
// of it was sent. Callers hold output.mutex.
func (output *cgiOutput) segmentSentLocked() {
	segment := output.segments[0]
	count := len(output.segments)
	emptied := false
	if count == 1 {
		err := segment.file.Truncate(0)
		if emptied = err == nil; !emptied {
			cgiErrorLog.Printf("Can't empty the temporary file of the output of a CGI: %v", err)
		}
	}
	if !emptied {
		_ = segment.file.Close() // It has no name (openCGITempFile): closed, it is gone
		copy(output.segments, output.segments[1:])
		output.segments[count-1] = nil
		output.segments = output.segments[:count-1]
	}
	output.releaseLocked(segment.written, true)
	segment.read, segment.written = 0, 0
}

// dropLocked forgets what wasn't sent: the chunks in memory, given back, and what waits in the temporary files, which
// stay counted, at their size on disk, until end removes them. Callers hold output.mutex.
func (output *cgiOutput) dropLocked() {
	var memory int64
	for _, chunk := range output.chunks {
		memory += int64(len(chunk))
	}
	output.releaseLocked(memory, false)
	output.chunks, output.pending = nil, 0
	for _, segment := range output.segments {
		segment.read = segment.written
	}
}

// end waits until the sender stops, closes the temporary files (which deletes them) and gives back what the response
// took.
func (output *cgiOutput) end() {
	output.mutex.Lock()
	sending := output.sending
	output.more.Broadcast()
	output.mutex.Unlock()
	if sending {
		<-output.done
	}
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.dropLocked() // Nothing is left after a sender that finished; after one that failed, what it didn't send
	onDisk := output.onDiskLocked()
	for _, segment := range output.segments {
		_ = segment.file.Close() // It has no name (openCGITempFile): closed, it is gone
	}
	output.segments = nil
	output.releaseLocked(onDisk, true)
	if output.ended {
		return
	}
	output.ended = true
	if output.quietTimer != nil {
		output.quietTimer.Stop()
		output.quietTimer = nil
	}
	cgiSlots.mutex.Lock() // One output less for the shutdown to wait for (waitCGIsEnded)
	cgiSlots.outputs--
	cgiSlotsFreedLocked()
	cgiSlots.mutex.Unlock()
	if output.stopWatch != nil {
		output.stopWatch()
	}
	output.notWaitingLocked()
	output.leaveShares()
}

// finish waits until all the output is sent, or can't be: the CGI is done, and no longer counts among those that wait for
// their client while the rest reaches it. It returns why a part of it wasn't sent: its client went away, or let the time
// to write it run out, or its temporary file couldn't be read. A response that ended without the rest looked complete.
func (output *cgiOutput) finish() error {
	output.mutex.Lock()
	output.closed = true
	output.notWaitingLocked()
	output.mutex.Unlock()
	output.end()
	output.mutex.Lock()
	defer output.mutex.Unlock()
	return output.err
}

// abort drops what wasn't sent and waits until the sender stops writing: the response was cut, and the handler,
// which owns the client's writer, is about to end.
func (output *cgiOutput) abort() {
	output.cut.Store(true)
	output.mutex.Lock()
	output.closed = true
	output.notWaitingLocked()
	if output.err == nil {
		output.err = errCGIOutputCut
	}
	output.dropLocked()
	output.mutex.Unlock()
	output.end()
}

// cgiMode runs the script of a request as a CGI: a process of the program for each request, which gets the
// request in its environment and its body by its input, and answers by its output (the host of the fork, which
// ends its process group with it: P12).
type cgiMode struct{}

func init() { registerPreprocessorMode("cgi", cgiMode{}) }

func (cgiMode) serve(job *dynamicJob) {
	handler := new(customNetHttp.CgiHandler)
	handler.Path = job.executable
	handler.Logger = cgiErrorLog // Counted as the connections' errors: one per request a client could make
	// Its standard error, grouped (scriptLines), through a pipe made here, as a worker's (startDXWorker), and read by a
	// goroutine of its own until the CGI, and what it left running, have closed it. Given a writer that isn't a file,
	// exec makes the pipe and, once the CGI ends, waits for it to close (a second: WaitDelay) and closes it: a CGI that
	// left a process with its standard error held its answer and its slot that second, and that process then wrote to a
	// closed pipe, which ends most programs.
	if stderrRead, stderrWrite, err := os.Pipe(); err == nil {
		handler.Stderr = stderrWrite
		defer stderrWrite.Close() // #nosec G307 -- Turbo's end of the pipe, once the CGI has its own: nothing was written through it
		go func() {
			stderr := newScriptStderr(job.executable)
			_, _ = io.Copy(stderr, stderrRead) // Until its writers end
			stderr.flush()
			_ = stderrRead.Close()
		}()
	} else { // No descriptors left: exec's own pipe, if it can make one
		stderr := newScriptStderr(job.executable)
		defer stderr.flush()
		handler.Stderr = stderr
	}
	handler.Timeout = job.timeout                            // Zero (no write timeout) leaves the CGI without limit
	handler.Env = append(handler.Env, "REDIRECT_STATUS=CGI") // PHP refuses to run as a CGI without it while cgi.force_redirect is on (the default)
	handler.InheritEnv = cgiTempVariables
	handler.Env = append(handler.Env, "QUERY_STRING="+job.queryString) // If not set, not includes rewrite query string
	handler.Env = append(handler.Env, "DOCUMENT_ROOT="+job.basePath)
	handler.Env = append(handler.Env, "SCRIPT_FILENAME="+job.basePath+job.requestPath)
	// The script's URL path, after the rewrite, and no extra path: what the handler derives from Root is a path on
	// disk, which an application would show (PHP_SELF) or put in its links. REQUEST_URI stays the original path, with
	// the query of QUERY_STRING (dynamic).
	handler.Env = append(handler.Env, "SCRIPT_NAME="+job.requestPath, "PATH_INFO=", "REQUEST_URI="+job.uri())
	handler.ServeHTTP(job.output, job.request)
}

// A CGI keeps nothing running between requests.
func (cgiMode) idle(func(string) bool) {}

func (cgiMode) stop(time.Duration) {}

// cgiTempVariables are the variables of the temporary folder that a CGI inherits from Turbo, when they are set:
// PHP keeps uploads and sessions there (without them, on Windows, it fell back to the Windows folder).
var cgiTempVariables = []string{"TMPDIR", "TEMP", "TMP"}

// cgiResponseWriter is what a CGI's answer is written to. How the response is framed is the server's: the
// hop-by-hop headers a CGI may write (Transfer-Encoding, Connection and the like) are dropped, and so is a
// Content-Length given more than once, or that isn't a length (declaredLength), which would leave the client, or a
// proxy, unable to tell where the response ends, and a header value with control characters, which would make it
// unreadable. The headers of vary are added to the CGI's Vary: set before the CGI, they would take its place, as the
// site's headers do. hostPages says that the answer comes through the CGI host, whose own error pages (its 500 and its
// 504) are Turbo's.
type cgiResponseWriter struct {
	customNetHttp.ResponseWriter
	vary      []string
	hostPages bool
}

// cgiHopByHopHeaders are the headers about the connection, not the content, that a CGI can't set.
var cgiHopByHopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (w cgiResponseWriter) WriteHeader(code int) {
	header := w.Header()
	for _, name := range cgiHopByHopHeaders {
		header.Del(name)
	}
	// An error page that the CGI host writes (its 500, its 504) is Turbo's (siteErrorMsg), known by the policy that only
	// Turbo's template sets. The template that answers the error status of a worker of another mode isn't one: the
	// status is the script's, and so are its headers about keeping the answer.
	if w.hostPages && header.Get("Content-Security-Policy") == customNetHttp.TurboErrorCSP {
		withoutBodyHeaders(header)
	}
	// The length of a status that has no body goes too. Over HTTP/1 Go drops it; over HTTP/2 it went out, and its client
	// took the answer for a cut one, or closed the connection (curl, with a 204).
	if declaredLength(header) < 0 || bodylessStatus(code) {
		header.Del("Content-Length")
	}
	for name, values := range header {
		kept := values[:0]
		for _, value := range values {
			if headerValueAllowed(value) {
				kept = append(kept, value)
			}
		}
		if len(kept) == 0 {
			delete(header, name)
		} else {
			header[name] = kept
		}
	}
	addVary(header, w.vary)
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets NewResponseController reach the server's ResponseWriter.
func (w cgiResponseWriter) Unwrap() customNetHttp.ResponseWriter {
	return w.ResponseWriter
}

// cgiBodyMemory is how much of a request body is kept in memory for a CGI, at most (and within cgiBodyBudget); a
// longer one goes to a temporary file.
const cgiBodyMemory = 1 << 20

// cgiFileBody is a body kept in a temporary file, as the CGI gets it: not an *os.File, so that exec hands it over
// through a pipe. The CGI, and what it starts, never inherit the file, which on Windows couldn't be removed while
// one of them kept it open. Closing it is cleanup's.
type cgiFileBody struct{ io.Reader }

func (cgiFileBody) Close() error { return nil }

// cgiBodyFileError is a temporary file for a request body that couldn't be created or written: the server's
// problem (500), not the client's.
type cgiBodyFileError struct{ err error }

func (e cgiBodyFileError) Error() string {
	return "the temporary file of a request body: " + e.err.Error()
}

// cgiBodyBudget is how much of the request bodies of the CGIs may be in memory at once, all of them: the rest go to
// temporary files. Each body was read whole into memory, up to cgiBodyMemory, before its CGI got a slot, and kept
// there while it waited for one and while it ran, with nothing that bounded how many there were. A variable, so that
// tests can lower it. It is kept until its CGI has ended, not until the response has reached the client.
var cgiBodyBudget int64 = 32 << 20

// cgiBodyInUse is what the request bodies of the CGIs take in memory.
var cgiBodyInUse atomic.Int64

// cgiBodyFilesInUse is what the request bodies of the CGIs take in temporary files, all of them, and
// cgiBodyFileBudgetMin the least they may take: the budget is that or, if more, sixteen bodies of MBB
// (cgiBodyFileBudget). Each body is bounded by MBB, but nothing bounded how many were on disk at once (in memory,
// where /tmp is a tmpfs): beyond the budget a request gets 503, as when no CGI slot is free. A variable, so that
// tests can lower it.
var (
	cgiBodyFilesInUse    atomic.Int64
	cgiBodyFileBudgetMin int64 = 1 << 30
)

// cgiBodyFileBudget is how much the request bodies of the CGIs may take in temporary files at once.
func cgiBodyFileBudget() int64 {
	return max(cgiBodyFileBudgetMin, 16*maxBodySize.Load())
}

// errCGIBodyFilesFull is the error of a request body that doesn't fit in the budget of the temporary files.
var errCGIBodyFilesFull = errors.New("the temporary files of the request bodies are full")

// reserveBodyMemory takes size bytes of cgiBodyBudget, if they fit.
func reserveBodyMemory(size int64) bool {
	for {
		used := cgiBodyInUse.Load()
		if used+size > cgiBodyBudget {
			return false
		}
		if cgiBodyInUse.CompareAndSwap(used, used+size) {
			return true
		}
	}
}

// cgiBodyShares is what the request bodies of each client take of the two budgets (cgiBodyBudget and
// cgiBodyFileBudget), by the keys of its CGI slots (cgiSlotKeys: the client and, in IPv6, its /48). A client may take
// a quarter of each budget, and a /48 half, as of the slots and of the output: without a share, the bodies of one
// client took all of both, and every other client's request with a body for a CGI got 503.
var cgiBodyShares struct {
	mutex  sync.Mutex
	memory map[string]int64
	files  map[string]int64
}

// reserveBodyShare takes size bytes of the share of each of keys in the budget of the memory, or in that of the
// files, if they fit in all of them. Without keys there is no share to take (the tests of the budgets alone).
func reserveBodyShare(keys []string, size int64, files bool) bool {
	if len(keys) == 0 {
		return true
	}
	budget := cgiBodyBudget
	if files {
		budget = cgiBodyFileBudget()
	}
	cgiBodyShares.mutex.Lock()
	defer cgiBodyShares.mutex.Unlock()
	if cgiBodyShares.memory == nil {
		cgiBodyShares.memory, cgiBodyShares.files = make(map[string]int64), make(map[string]int64)
	}
	used := cgiBodyShares.memory
	if files {
		used = cgiBodyShares.files
	}
	for index, key := range keys {
		share := budget / 4 // The client
		if index > 0 {      // Its /48
			share = budget / 2
		}
		if used[key]+size > share {
			return false
		}
	}
	for _, key := range keys {
		used[key] += size
	}
	return true
}

// releaseBodyShare gives back what reserveBodyShare took.
func releaseBodyShare(keys []string, size int64, files bool) {
	if len(keys) == 0 || size == 0 {
		return
	}
	cgiBodyShares.mutex.Lock()
	defer cgiBodyShares.mutex.Unlock()
	used := cgiBodyShares.memory
	if files {
		used = cgiBodyShares.files
	}
	for _, key := range keys {
		if used[key] -= size; used[key] <= 0 {
			delete(used, key)
		}
	}
}

// bufferedRequestBody is bufferedRequestBodyOf without a client: the budgets alone, without the share of each one.
func bufferedRequestBody(body io.Reader, expected int64) (io.ReadCloser, int64, func(), error) {
	return bufferedRequestBodyOf(nil, body, expected)
}

// bufferedRequestBodyOf reads a request body, already bounded by MBB, before the CGI starts, so that the CGI gets
// CONTENT_LENGTH and doesn't wait for the client: in memory up to cgiBodyMemory, while cgiBodyBudget and the share of
// its client (keys, cgiBodyShares) allow it, and in a temporary file beyond; a body that doesn't fit in the budget of
// the files, or in its client's share of it, gives errCGIBodyFilesFull. expected is the length the request gives
// (Content-Length), or -1. cleanup gives back the memory, or closes that file, which deletes it (it has no name).
func bufferedRequestBodyOf(keys []string, body io.Reader, expected int64) (io.ReadCloser, int64, func(), error) {
	if expected == 0 { // No body: nothing to keep. It took a byte of the budget, or a temporary file when that didn't fit
		return io.NopCloser(bytes.NewReader(nil)), 0, func() {}, nil
	}
	var memory []byte
	var reserved int64
	release := func() {
		cgiBodyInUse.Add(-reserved)
		releaseBodyShare(keys, reserved, false)
		reserved = 0
	}
	reserveBodyMemory := func(size int64) bool {
		if !reserveBodyShare(keys, size, false) {
			return false
		}
		if !reserveBodyMemory(size) {
			releaseBodyShare(keys, size, false)
			return false
		}
		return true
	}
	// In blocks taken from the budget as the body arrives: the first of 32 KiB, or as long as the request says (and one
	// byte more, to see its end) if that is less, and then twice as long each time, never beyond what the request
	// says. Taken whole for what the request said, a request that sent only its headers held a megabyte of the budget
	// of every site until RT. A body longer than cgiBodyMemory goes straight to the file.
	block := int64(32 << 10)
	for expected <= cgiBodyMemory && int64(len(memory)) <= cgiBodyMemory {
		grow := min(block, cgiBodyMemory+1-int64(len(memory)))
		if expected >= 0 {
			grow = min(grow, expected+1-int64(len(memory)))
		}
		if grow <= 0 { // More than the request said: never with a body that its length bounds; the file takes it
			break
		}
		if !reserveBodyMemory(grow) { // The bodies of the other requests, or of this client, take the budget: the file
			break
		}
		reserved += grow
		grown := make([]byte, len(memory), int64(len(memory))+grow)
		copy(grown, memory)
		// Read until the block is full, with the error of the body as it is: only io.EOF is its end. A body cut before
		// the length it said (io.ErrUnexpectedEOF, the connection ended) is an error, as on the way of the file; with
		// io.ReadFull, which gives that error also for a body that ends before the block is full, it was taken whole.
		n := len(memory)
		var err error
		for n < cap(grown) && err == nil {
			var read int
			read, err = body.Read(grown[n:cap(grown)])
			n += read
		}
		memory = grown[:n]
		if err == io.EOF { // All of it
			return io.NopCloser(bytes.NewReader(memory)), int64(len(memory)), release, nil
		}
		if err != nil {
			release()
			return nil, 0, nil, err
		}
		block *= 2
	}
	file, err := cgiTempFile("turbo-cgi-*")
	if err != nil {
		release()
		return nil, 0, nil, cgiBodyFileError{err}
	}
	writer := &cgiBodyWriter{file: file, keys: keys}
	cleanup := func() {
		_ = file.Close()
		cgiBodyFilesInUse.Add(-writer.reserved) // What it took of the budget of the files, once it is gone
		releaseBodyShare(keys, writer.reserved, true)
		writer.reserved = 0
	}
	size, err := io.Copy(writer, io.MultiReader(bytes.NewReader(memory), body))
	release() // In the file now
	if err == nil {
		if _, err = file.Seek(0, io.SeekStart); err != nil {
			err = cgiBodyFileError{err}
		}
	}
	if err != nil {
		cleanup()
		return nil, 0, nil, err
	}
	return cgiFileBody{file}, size, cleanup, nil
}

// cgiBodyWriter writes a request body to its temporary file, telling the file's errors (cgiBodyFileError) from those
// of reading the body, and takes what it writes from the budget of the files (cgiBodyFileBudget): reserved is what
// it took, given back when the file is closed.
type cgiBodyWriter struct {
	file     *os.File
	keys     []string // Its client's, for its share of the budget (cgiBodyShares)
	reserved int64
}

func (w *cgiBodyWriter) Write(p []byte) (int, error) {
	size := int64(len(p))
	if !reserveBodyShare(w.keys, size, true) {
		return 0, errCGIBodyFilesFull
	}
	if cgiBodyFilesInUse.Add(size) > cgiBodyFileBudget() {
		cgiBodyFilesInUse.Add(-size)
		releaseBodyShare(w.keys, size, true)
		return 0, errCGIBodyFilesFull
	}
	w.reserved += size
	n, err := w.file.Write(p)
	if err != nil {
		err = cgiBodyFileError{err}
	}
	return n, err
}

// cgiSlotWait is how long a CGI request waits for a free slot before getting 503, and cgiSlotPatience how long it waits
// for one to come free by itself before a response that has no temporary file is cut for it (cutOutputForSlot).
const (
	cgiSlotWait     = 2 * time.Second
	cgiSlotPatience = 250 * time.Millisecond
)

// cgiSlots counts the CGI processes running, by client too, and the outputs of CGIs not delivered yet; waiting are the
// requests that wait for a slot, in their order of arrival, each handed one as another ends (dispatchCGISlotsLocked);
// freed is closed (and replaced) each time a CGI or an output ends, for the shutdown (waitCGIsEnded).
var cgiSlots struct {
	mutex   sync.Mutex
	running int64
	outputs int64 // From newCGIOutput to its end: the shutdown waits for them too, with their temporary files
	freed   chan struct{}
	waiting []*cgiSlotWaiter
	held    map[string]int64 // The slots in use by each client (limiterKey) and, in IPv6, by each /48
}

// cgiSlotWaiter is a request that waits for a CGI slot.
type cgiSlotWaiter struct {
	keys    []string      // Its client and, in IPv6, its /48 (cgiSlotKeys)
	granted chan struct{} // Closed once a slot is handed to it
}

// hasSlot reports whether the request has been handed a slot.
func (waiter *cgiSlotWaiter) hasSlot() bool {
	select {
	case <-waiter.granted:
		return true
	default:
		return false
	}
}

// cgiSlotKeys are what the slots of a request count in: its client (limiterKey of ip) and, in IPv6, its /48, whose
// /64s are each a client.
func cgiSlotKeys(ip string) []string {
	keys := []string{limiterKey(ip)}
	if network := cgiOutputNetworkKey(ip); network != "" {
		keys = append(keys, network)
	}
	return keys
}

// cgiSlotShares are the slots that a client, and a /48 in IPv6, may hold while others wait: a quarter and a half of
// the limit, at least one. Beyond, a request of theirs waits behind those of others; while no one else waits, it gets a
// free slot as any other, so that no slot stays unused (decision D1 of the review of v2.5).
func cgiSlotShares(limit int64) (client int64, network int64) {
	return max(1, limit/4), max(1, limit/2)
}

// withinCGISlotShareLocked reports whether the client and the /48 of keys hold less than their share of the slots.
// Callers hold cgiSlots.mutex.
func withinCGISlotShareLocked(keys []string, limit int64) bool {
	clientShare, networkShare := cgiSlotShares(limit)
	for i, key := range keys {
		share := clientShare
		if i > 0 {
			share = networkShare
		}
		if cgiSlots.held[key] >= share {
			return false
		}
	}
	return true
}

// takeCGISlotLocked counts a slot in use by the client of keys. Callers hold cgiSlots.mutex.
func takeCGISlotLocked(keys []string) {
	cgiSlots.running++
	if cgiSlots.held == nil {
		cgiSlots.held = make(map[string]int64)
	}
	for _, key := range keys {
		cgiSlots.held[key]++
	}
}

// dispatchCGISlotsLocked hands the free slots to the requests that wait: first the oldest whose client (and /48)
// holds less than its share, or else the oldest. One that comes when a slot is free and no one waits takes it at once
// (acquireCGISlot). Callers hold cgiSlots.mutex.
func dispatchCGISlotsLocked() {
	limit := cgiProcessLimit()
	for cgiSlots.running < limit && len(cgiSlots.waiting) > 0 {
		chosen := 0
		for i, waiter := range cgiSlots.waiting {
			if withinCGISlotShareLocked(waiter.keys, limit) {
				chosen = i
				break
			}
		}
		waiter := cgiSlots.waiting[chosen]
		cgiSlots.waiting = append(cgiSlots.waiting[:chosen], cgiSlots.waiting[chosen+1:]...)
		takeCGISlotLocked(waiter.keys)
		close(waiter.granted)
	}
}

// cgiSlotsFreedLocked wakes the shutdown, which waits for the CGIs and their outputs to end. Callers hold
// cgiSlots.mutex.
func cgiSlotsFreedLocked() {
	if cgiSlots.freed != nil {
		close(cgiSlots.freed)
		cgiSlots.freed = nil
	}
}

// cgiProcessLimit is how many CGI processes may run at a time: CGP, or max(16, 4 × CPUs) with CGP at 0.
func cgiProcessLimit() int64 {
	if limit := cgiProcesses.Load(); limit > 0 {
		return limit
	}
	return max(16, 4*int64(runtime.NumCPU()))
}

// cgiSlotsLimitChanged hands the slots that a higher limit (CGP, from the panel or turbo.config) frees to the requests
// that wait: they got them only when another request came or a CGI ended, and with neither, 503 with slots free.
func cgiSlotsLimitChanged() {
	cgiSlots.mutex.Lock()
	defer cgiSlots.mutex.Unlock()
	dispatchCGISlotsLocked()
}

// acquireCGISlot takes a CGI slot for a request of the client at ip, waiting up to wait for one, in order (see
// dispatchCGISlotsLocked), or until ctx ends: the client that went away while it waited takes no slot. It returns what
// the slot counts in, for releaseCGISlot, and whether it got one.
func acquireCGISlot(ctx context.Context, ip string, wait time.Duration) ([]string, bool) {
	keys := cgiSlotKeys(ip)
	cgiSlots.mutex.Lock()
	if cgiSlots.running < cgiProcessLimit() && len(cgiSlots.waiting) == 0 {
		takeCGISlotLocked(keys)
		cgiSlots.mutex.Unlock()
		return keys, true
	}
	waiter := &cgiSlotWaiter{keys: keys, granted: make(chan struct{})}
	cgiSlots.waiting = append(cgiSlots.waiting, waiter)
	dispatchCGISlotsLocked() // A slot that a lower limit kept, free again
	cgiSlots.mutex.Unlock()
	timer, patience := time.NewTimer(wait), time.NewTicker(cgiSlotPatience)
	defer timer.Stop()
	defer patience.Stop()
	var cut *cgiOutput // The one cut for this request: another, only if its slot came free and went to someone else
	for waiting := true; waiting; {
		select {
		case <-waiter.granted:
			return keys, true
		case <-patience.C:
			if !waiter.hasSlot() && (cut == nil || cut.slotFreed()) {
				cut = cutOutputForSlot()
			}
		case <-timer.C:
			waiting = false
		case <-ctx.Done():
			waiting = false
		}
	}
	cgiSlots.mutex.Lock()
	defer cgiSlots.mutex.Unlock()
	for i, other := range cgiSlots.waiting {
		if other == waiter {
			cgiSlots.waiting = append(cgiSlots.waiting[:i], cgiSlots.waiting[i+1:]...)
			return keys, false
		}
	}
	// Handed a slot right then: kept, unless the client went away
	if ctx.Err() != nil {
		releaseCGISlotLocked(keys)
		return keys, false
	}
	return keys, true
}

// releaseCGISlot gives back the slot of a CGI that ended, which counted in keys (acquireCGISlot).
func releaseCGISlot(keys []string) {
	cgiSlots.mutex.Lock()
	defer cgiSlots.mutex.Unlock()
	releaseCGISlotLocked(keys)
}

// releaseCGISlotLocked is releaseCGISlot. Callers hold cgiSlots.mutex.
func releaseCGISlotLocked(keys []string) {
	cgiSlots.running--
	for _, key := range keys {
		if cgiSlots.held[key]--; cgiSlots.held[key] <= 0 {
			delete(cgiSlots.held, key)
		}
	}
	dispatchCGISlotsLocked()
	cgiSlotsFreedLocked()
}

// withoutPanelCredentials removes from the request what carries a session of the panel, so that a CGI or a worker
// never receives it: the "ok" header, which API clients send with the token, and the session cookie. Only that pair
// is cut from the raw header: the other cookies reach the CGI exactly as the browser sent them.
func withoutPanelCredentials(request *customNetHttp.Request) {
	request.Header.Del(sessionHeaderName)
	var kept []string
	removed := false
	for _, value := range request.Header["Cookie"] {
		var pairs []string
		for _, pair := range strings.Split(value, ";") {
			if panelSessionPair(pair) {
				removed = true
				continue
			}
			pairs = append(pairs, pair)
		}
		if len(pairs) > 0 {
			kept = append(kept, strings.TrimLeft(strings.Join(pairs, ";"), " "))
		}
	}
	if !removed {
		return
	}
	if len(kept) == 0 {
		request.Header.Del("Cookie")
	} else {
		request.Header["Cookie"] = kept
	}
}

// panelSessionPair reports whether a pair of a header Cookie ("name=value", between two ";") is the panel's session,
// which withoutPanelCredentials cuts from what a CGI or a worker receives.
func panelSessionPair(pair string) bool {
	name, _, _ := strings.Cut(pair, "=")
	name = strings.TrimSpace(name)
	return name == sessionCookieName || name == sessionCookieNameTLS
}
