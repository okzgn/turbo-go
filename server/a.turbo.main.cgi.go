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

// CGI: how the preprocessor of a site is run for a request, and what bounds it: the output that waits for a slow
// client, the bodies that wait for the script, and how many run at once.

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

// clientParameters is the client's query as a script gets it before set, the rewrite's: without what a script could
// take for a parameter of set, and short enough to leave set's among the first maxQueryParameters. What the client
// sends beyond its own first ones never gets in, as no guard of an expression has seen it (QUERY()).
func clientParameters(query string, set string) string {
	if set == "" {
		return query
	}
	query = withoutParametersOf(firstParameters(query, maxQueryParameters), set)
	return firstParameters(query, maxQueryParameters-1-strings.Count(set, "&"))
}

// firstParameters is query with only its first most parameters. One with no more than that, empty ones counted, stays
// as it came.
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

// withoutParametersOf is query without what a script could take for a parameter of other, by decoded name: the same, or
// one that PHP keeps in the same place (phpSamePlace). Some CGI libraries also separate by ";", and the others and
// QUERY() don't: both readings are checked. When what is left of a parameter has a new name, or one of other
// ("role[;]"), it goes after a ";", a name that no script reads: no guard of an expression has seen it. The rest keeps
// its bytes and its order.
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

// queryParameterName is the decoded name of a parameter of a query.
func queryParameterName(parameter string) string {
	name, _, _ := strings.Cut(parameter, "=")
	return scriptQueryUnescape(name)
}

// maxQueryParameters is how many parameters every preprocessor reads: dx-core's MAX_PAIRS, and PHP's default
// max_input_vars.
const maxQueryParameters = 1000

// scriptQueryUnescape decodes a name or a value of a query as the preprocessors do: "+" is a space, and a "%" without
// two hexadecimal digits stays, where url.QueryUnescape refuses the whole text.
func scriptQueryUnescape(text string) string {
	return percentUnescape(text, true)
}

// phpCookieUnescape decodes the value of a cookie as PHP does (rawurldecode): a "+" stays a "+".
func phpCookieUnescape(text string) string {
	return percentUnescape(text, false)
}

// percentUnescape decodes "%XX", and "+" into a space when plusIsSpace; any other "%" stays.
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

// dynamic runs the script requestPath of the site of plan with the program executable, in its mode. vary are the headers
// that the expressions of the site's headers read, for the response's Vary. What every mode shares is done here.
func dynamic(mode preprocessorMode, plan *servePlan, requestPath string, executable string, vary []string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	basePath, queryString := plan.root, plan.queryString
	if state := isolation(); !state.scripts {
		cgiErrorLog.Print("A script wasn't run. " + state.notice)
		siteErrorMsg(responseWriter, 500)
		return
	}
	start, account, ready := siteScripts(plan.folder, plan.writable)
	if !ready { // Its user and its permissions are being set
		responseWriter.Header().Set("Retry-After", "2")
		siteErrorMsg(responseWriter, 503)
		return
	}
	limits := serverTimeLimits.Load()
	timeout := limits.WT // Zero (no write timeout) leaves the script without limit
	if request.ContentLength > maxBodySize.Load() {
		siteErrorMsg(responseWriter, 413)
		return
	}
	// The body is read whole, up to MBB, before a slot is taken: a client that sends it slowly holds no slot, and the
	// script always gets CONTENT_LENGTH, also for a chunked body.
	if request.ContentLength != 0 {
		writeAfterBody(responseWriter, limits)
	}
	request.Body = customNetHttp.MaxBytesReader(responseWriter, request.Body, maxBodySize.Load())
	body, size, cleanup, err := bufferedRequestBodyOf(cgiSlotKeys(ipAddr(request.RemoteAddr)), request.Body, request.ContentLength)
	if timeout > 0 { // For the errors before the script runs, the 503 of no free slot included
		writeWithin(responseWriter, cgiSlotWait+timeout)
	}
	if err != nil {
		var tooLarge *customNetHttp.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			siteErrorMsg(responseWriter, 413)
		case errors.Is(err, errCGIBodyFilesFull):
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
	// Given back once the script is done with it, not once the response is sent: a client that doesn't read would hold
	// budgets that every site shares. Deferred too, for the early returns and a panic.
	releaseBody := sync.OnceFunc(cleanup)
	defer releaseBody()
	request.Body, request.ContentLength, request.TransferEncoding = body, size, nil
	slotKeys, gotSlot := acquireCGISlot(request.Context(), ipAddr(request.RemoteAddr), cgiSlotWait)
	if !gotSlot {
		if request.Context().Err() != nil { // The client went away while it waited
			panic(customNetHttp.ErrAbortHandler)
		}
		responseWriter.Header().Set("Retry-After", "2")
		siteErrorMsg(responseWriter, 503)
		return
	}
	// The output waits in output, so that the CGI ends and frees its slot however slowly its client reads: a few
	// clients that don't read would keep every slot otherwise. The output cancels cgiContext when it cuts the response,
	// and its end, also by timeout, wakes a Write that waits for the client.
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
	// A HEAD gets only headers, and HTTP/1.0 can't tell a cut answer from a whole one: headers sent ahead of a body
	// that never comes would look complete.
	output.ahead = request.Method != "HEAD" && request.ProtoAtLeast(1, 1)
	output.watch(cgiContext)
	slotHeld, completed := true, false
	defer func() {
		// The slot first: the script has ended already, and the sender may wait for its client until WT + 2 s.
		if slotHeld {
			releaseCGISlot(slotKeys)
		}
		releaseBody() // The mode has returned: no one reads it
		if !completed {
			output.abort() // The client went away, or WT ran out: nothing more is written
			return
		}
		if output.finish() != nil { // What is left reaches the client, the slot already free
			panic(customNetHttp.ErrAbortHandler) // Cut, so that it doesn't look complete
		}
		if !output.lengthReached(request.Method, basePath+requestPath) {
			// The client gets what there is, and sees it cut: over HTTP/2, an answer shorter than declared makes curl
			// (nghttp2) close the whole connection.
			_ = customNetHttp.NewResponseController(responseWriter).Flush()
			panic(customNetHttp.ErrAbortHandler)
		}
	}()
	withoutPanelCredentials(request)
	// X_Forwarded_For and X-Forwarded-For become the same variable. As in Apache, names with "_" don't reach the
	// script: a client could override what a proxy in front sets.
	for name := range request.Header {
		if strings.IndexByte(name, '_') != -1 {
			delete(request.Header, name)
		}
	}
	// The client's query, without the parameters that the rewrite sets, goes first: the rewrite's value is read by who
	// takes the first of a repeated parameter (Python) and by who takes the last (PHP).
	clientQuery := clientParameters(request.URL.RawQuery, queryString)
	switch {
	case clientQuery != "" && queryString != "":
		queryString = clientQuery + "&" + queryString
	case clientQuery != "":
		queryString = clientQuery
	}
	// REQUEST_URI is what the client asked for, as in Apache and nginx: with the rewrite's query there, an application
	// that compares it with its canonical URL redirects without end. Without the parameters that the rewrite sets: one
	// that reads them from it (net/http/cgi) would get the client's.
	requestURI := request.URL.RequestURI()
	if clientQuery != request.URL.RawQuery { // The rewrite sets a parameter that the client sent
		requestURI, _, _ = strings.Cut(requestURI, "?")
		if clientQuery != "" {
			requestURI += "?" + clientQuery
		}
	}
	if timeout > 0 {
		// 2 s more than the script's own time, so that its 504 reaches the client.
		writeWithin(responseWriter, timeout+2*time.Second)
	}
	mode.serve(&dynamicJob{request: request, output: output, executable: executable, basePath: basePath, requestPath: requestPath, queryString: queryString, requestURI: requestURI, timeout: timeout, user: account, start: start})
	completed = true
	releaseCGISlot(slotKeys) // The slot is free while the output reaches the client
	slotHeld = false
}

// cgiOutputLimitSet is how much output may wait for the clients: in memory, memory per response and budget for all;
// beyond, in temporary files (size on disk), fileMax and fileBudget. A client (limiterKey) may take a quarter of each
// budget, and an IPv6 /48 half. Beyond that its CGIs wait for it, holding their slots: a quarter of the slots (a /48,
// half), and one more is cut (startWaitingLocked). The tests lower cgiOutputLimits, under cgiOutputSharesMutex.
type cgiOutputLimitSet struct {
	memory, budget, fileMax, fileBudget int64
}

var cgiOutputLimits = cgiOutputLimitSet{memory: 1 << 20, budget: 64 << 20, fileMax: 256 << 20, fileBudget: 1 << 30}

// segmentMax is the size of each temporary file of a response. The sender removes a file once it is all sent, so what
// was sent never holds more than one file of the budgets.
func (limits cgiOutputLimitSet) segmentMax() int64 {
	return limits.fileMax / 8
}

type cgiOutputSegment struct {
	file    *os.File
	read    int64 // What of file was sent
	written int64 // How much was written: its size on disk, counted in the budgets
}

// cgiOutputInUse and cgiOutputFilesInUse are what the outputs take, in memory and in temporary files. They change only
// under cgiOutputSharesMutex.
var cgiOutputInUse, cgiOutputFilesInUse atomic.Int64

// cgiOutputShares are what the outputs of each client (limiterKey), and of each IPv6 /48, take, so that one that
// doesn't read can't fill the budgets. cgiOutputSharesMutex, taken after an output's mutex, guards them, and makes
// checking a budget and taking from it one step.
var (
	cgiOutputSharesMutex sync.Mutex
	cgiOutputShares      = map[string]*cgiOutputShare{}
)

type cgiOutputShare struct {
	memory, files int64 // What its responses take, in memory and in temporary files
	waiting       int64 // Its responses whose CGI has had to wait for the client
	responses     int   // Its responses in progress: the entry goes with the last one
}

// cgiOutputsWithoutFile are the responses whose CGI waits for lack of a temporary file (noFile). Guarded by
// cgiOutputSharesMutex.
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

// joinShares and leaveShares count a response while it is in progress. joinShares also takes the limits in force.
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

type cgiOutputReservation int

const (
	outputReserved   cgiOutputReservation = iota
	outputOverShare                       // Its client, or its /48, has taken its share
	outputOverBudget                      // The budget of all of them is full
)

// reserveLocked takes size bytes of memory (or, with file, of temporary files) if the share of its client, that of its
// network and the budget allow it, and says which doesn't: the share first, as a client over it waits on its own
// account even when the budget is full. force skips the checks: a response with nothing waiting always gets a chunk in,
// so that every CGI makes progress. Callers hold output.mutex.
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
			limit := budget / 4
			if key == output.network {
				limit = budget / 2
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

// beyondWaitingShareLocked reports whether the CGIs that wait for the client, plus more, are beyond a quarter of the
// slots (for its network, half). Callers hold cgiOutputSharesMutex.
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

// startWaitingLocked counts the response among those whose CGI waits for their client; false if the client has its
// share of the slots like that already. One without a temporary file always goes on, as its client isn't over any
// limit: only cutOutputForSlot cuts it. Callers hold output.mutex.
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

// cgiOutputCutMutex makes each cutOutputForSlot find another response.
var cgiOutputCutMutex sync.Mutex

// cutOutputForSlot cuts, for a request that waits for a CGI slot, one of the responses that hold theirs for lack of a
// temporary file: of the clients with more CGIs waiting than their share, the one that has taken nothing for the
// longest. It returns that response, or nil; the slot comes free when its CGI has ended (slotFreed). None is cut before
// a request needs a slot: behind a proxy, every visitor is the same client.
func cutOutputForSlot() *cgiOutput {
	cgiOutputCutMutex.Lock()
	defer cgiOutputCutMutex.Unlock()
	for range 3 { // The client of the chosen one may take something right then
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

// cutForSlot cuts the response if its CGI waits for its client, and reports whether its slot comes free, also when that
// CGI is being ended already.
func (output *cgiOutput) cutForSlot() bool {
	output.mutex.Lock()
	defer output.mutex.Unlock()
	ending := output.err != nil || output.contextEnded
	if !ending && output.waitsSince.Load() == 0 {
		return false
	}
	output.notWaitingLocked() // Here, so that the next request finds the share of its client up to date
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

// cutLocked cuts the response: its CGI's write gives err, and the CGI and what it started are ended. Callers hold
// output.mutex.
func (output *cgiOutput) cutLocked(err error) {
	output.err = err
	output.dropLocked()
	if output.cancel != nil {
		output.cancel() // Before the write gives err: nothing takes the answer for one that ended
	}
	output.more.Broadcast()
}

// cgiOutput is the ResponseWriter of a CGI: the headers go to the client's writer at once, and the body is kept and
// sent by a goroutine of its own, so that a slow client doesn't hold the CGI and its slot. When writing to the client
// fails, the CGI's next write fails too, which ends it.
type cgiOutput struct {
	customNetHttp.ResponseWriter // A cgiResponseWriter

	declared     int64 // The Content-Length of its headers, once written, or -1: no more goes out
	bodyless     bool
	written      int64             // The bytes of body that its script has written, sent or not
	limits       cgiOutputLimitSet // cgiOutputLimits when the response started
	client       string            // limiterKey of its client
	network      string            // The /48 of its client in IPv6
	cancel       context.CancelFunc
	stopWatch    func() bool
	contextEnded bool // The CGI's context ended: a Write that would wait gives up
	mutex        sync.Mutex
	more         *sync.Cond // Signals a new chunk, the end, or that something was sent
	chunks       [][]byte   // In memory, in order; sent before what is in the files
	pending      int
	inFlight     int                 // Bytes the sender took from chunks and hasn't written yet: still this response's memory
	segments     []*cgiOutputSegment // The temporary files, once the memory is full: written at the last, sent from the first
	oneFile      bool                // A new temporary file couldn't be created: the output goes on in the last one
	buffer       []byte
	noFile       bool         // No temporary file can be used: beyond the memory, the CGI waits
	waiting      bool         // Its CGI has had to wait for the client: counted (startWaitingLocked) until it ends
	waitsSince   atomic.Int64 // Since when its CGI waits in Write and its client takes nothing (monotonicNow), or 0
	flushing     bool         // A Flush was asked for: done after what was written before it
	ahead        bool         // Its headers may go ahead of its body (bodyAwaited)
	unflushed    bool         // Something, its headers included, was written to the client since the last flush
	streaming    bool         // Its CGI went quiet and goes on: what is sent is flushed at once
	quietTimer   *time.Timer
	closed       bool  // The CGI is done (or cut): nothing more comes
	ended        bool  // end ran: its shares are given back
	err          error // Writing to the client failed, or the response was cut
	sending      bool
	cut          atomic.Bool // The response was cut: the sender stops between two writes
	done         chan struct{}
}

// errCGIOutputCut is the error of a CGI's write once its response was cut.
var errCGIOutputCut = errors.New("the response was cut")

// errCGIOutputWaitLimit is the error of a CGI's write when its response is cut by startWaitingLocked.
var errCGIOutputWaitLimit = errors.New("the response was cut: its client already has its share of CGIs waiting for it")

// errCGIOutputSlotNeeded is the error of a CGI's write when its response is cut by cutOutputForSlot. Its first words
// aren't those of the others: the log groups the errors by them.
var errCGIOutputSlotNeeded = errors.New("cut for a request that needed its slot (CGP): Turbo had no temporary file to keep the response in, and its CGI waited for its client")

// newCGIOutput is the output of a CGI for the client at ip; cancel ends the CGI.
func newCGIOutput(w customNetHttp.ResponseWriter, ip string, cancel context.CancelFunc) *cgiOutput {
	output := &cgiOutput{ResponseWriter: w, declared: -1, client: limiterKey(ip), network: cgiOutputNetworkKey(ip), cancel: cancel, done: make(chan struct{})}
	output.more = sync.NewCond(&output.mutex)
	output.joinShares()
	cgiSlots.mutex.Lock()
	cgiSlots.outputs++
	cgiSlots.mutex.Unlock()
	return output
}

// watch makes a Write that waits for room give up when ctx, the CGI's, ends, to free its slot before the sender's
// deadline (WT + 2 s). What is written later without waiting is kept: the 504 of a CGI that wrote nothing.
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
	output.more.Broadcast()
}

// notWaitingLocked stops counting the response among those whose CGI waits for their client. Callers hold output.mutex.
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

// onDiskLocked is the size on disk of the temporary files, what they take of the budgets, sent or not. Callers hold
// output.mutex.
func (output *cgiOutput) onDiskLocked() int64 {
	var size int64
	for _, segment := range output.segments {
		size += segment.written
	}
	return size
}

// bodylessStatus reports whether an answer with a status has no body. (A 1xx isn't an answer: the modes refuse it.)
func bodylessStatus(code int) bool {
	return code == 204 || code == 304
}

// declaredLength is the Content-Length of an answer, or -1: without one, with more than one, or with one that isn't a
// length, which Go may send as written ("+4", "-0").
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

// WriteHeader writes the headers, and takes from them how much of the body goes out: what they declare, and none with a
// status without a body. The rest is dropped and the script goes on: the server would fail a write beyond that, which
// ends the script halfway through its work, and over HTTP/2 the extra bytes make curl (nghttp2) close the whole
// connection.
func (output *cgiOutput) WriteHeader(code int) {
	output.ResponseWriter.WriteHeader(code) // A Content-Length that isn't one is gone after this
	header := output.Header()
	output.mutex.Lock()
	defer output.mutex.Unlock()
	output.declared, output.bodyless = declaredLength(header), bodylessStatus(code)
	if output.ahead && bodyAwaited(code, header) { // Flushed once the script is quiet (send)
		output.unflushed = true
		output.startLocked()
	}
}

// bodyAwaited reports whether the headers of an answer may go ahead of its body, as an EventSource or a fetch() needs.
// Not without a body to come, nor with a redirect: the client would leave with them, which ends a script that may still
// be working. Nor without a Content-Type, which the server finds out from the body.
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

// lengthReached reports whether the script wrote all that its headers declare, and warns, once a minute for each
// script, when it wrote another length. The headers of a HEAD declare the length of the GET.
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
	if logDueOnceAMinute("length|" + strings.ToLower(script)) { // Where file names have no case, a request can write it in any
		slog.Warn(problem+" (reported once a minute)", "script", script, "declared", declared, "written", written)
	}
	return written > declared
}

// Write keeps a copy of what goes out of p, in memory or else in the temporary files, within the limits
// (cgiOutputLimitSet); beyond them it waits until the client takes some, or the response is cut (startWaitingLocked).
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
		// Whether the limits of this response or its client keep p out, and not the budget of all: a CGI that waits
		// because others filled the budget isn't counted as waiting for its client, and is never cut for it.
		ownWait := true
		if output.inFilesLocked() == 0 {
			memory := output.pending + output.inFlight
			if memory == 0 { // Always one chunk in (reserveLocked)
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
				if output.spill(p) { // Counted from here on in the size of its file
					break admit
				}
				output.releaseLocked(size, true)
				continue // noFile: the memory, or waiting
			case outputOverBudget:
				ownWait = false
			}
		}
		if output.contextEnded { // Its CGI is being ended: no more waiting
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

// spill writes p at the end of the last temporary file, or of a new one when it doesn't fit (segmentMax), and reports
// whether it could. A chunk is never split: an empty file takes any. Without a new file, the output goes on in the last
// one (oneFile). Callers hold output.mutex; the sender reads other parts meanwhile.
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

// clientTookLocked notes that the client has taken a part of the response: the wait of its CGI starts again. Callers
// hold output.mutex.
func (output *cgiOutput) clientTookLocked() {
	if output.waitsSince.Load() != 0 {
		output.waitsSince.Store(monotonicNow())
	}
}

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

// quiet runs when a CGI that goes on has written nothing for cgiQuietFlushDelay: from then on all that is sent is
// flushed at once, so that a stream (server-sent events, progress) reaches its client as it is written. A CGI that ends
// before that is sent whole, with its length.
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

// send writes the output to the client, in order, until the CGI is done and all is sent, or writing fails.
func (output *cgiOutput) send() {
	defer close(output.done)
	const fileRead = 32 << 10
	for {
		output.mutex.Lock()
		for len(output.chunks) == 0 && output.inFilesLocked() == 0 && !output.flushing && !output.closed && output.err == nil {
			if output.unflushed { // Its CGI goes on: flushed at once while it streams, else once it is quiet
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
		output.inFlight += output.pending // Still this response's memory until written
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

// segmentSentLocked closes the first temporary file, all sent, which deletes it, or, if it is the last, empties it to
// go on with. Only then is its size given back to the budgets. Callers hold output.mutex.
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
		_ = segment.file.Close()
		copy(output.segments, output.segments[1:])
		output.segments[count-1] = nil
		output.segments = output.segments[:count-1]
	}
	output.releaseLocked(segment.written, true)
	segment.read, segment.written = 0, 0
}

// dropLocked forgets what wasn't sent. The files stay counted, at their size on disk, until end removes them. Callers
// hold output.mutex.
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

// end waits until the sender stops, closes the temporary files, which deletes them, and gives back what the response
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
	output.dropLocked() // What a sender that failed didn't send
	onDisk := output.onDiskLocked()
	for _, segment := range output.segments {
		_ = segment.file.Close()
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

// finish waits, once the CGI is done, until all the output is sent, and returns why a part of it wasn't: the client
// went away or let its time run out, or a temporary file couldn't be read.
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

// abort drops what wasn't sent and waits until the sender stops: the handler, which owns the client's writer, is about
// to end.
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

// cgiMode runs a process of the program for each request, which gets it in its environment and its input, and answers
// by its output. The host of the fork ends its process group with it.
type cgiMode struct{}

func init() { registerPreprocessorMode("cgi", cgiMode{}) }

func (cgiMode) serve(job *dynamicJob) {
	handler := new(customNetHttp.CgiHandler)
	handler.Path = job.executable
	handler.Logger = cgiErrorLog // Grouped (errorLines): a client could cause one with each request
	// Its standard error is read until the CGI, and what it left running, have closed it. With a writer that isn't a
	// file, the host waits up to 1 s for that and closes the pipe: a process left behind would hold the answer and the
	// slot meanwhile, and then write to a closed pipe, which ends most programs.
	if stderrRead, stderrWrite, err := os.Pipe(); err == nil {
		handler.Stderr = stderrWrite
		defer stderrWrite.Close() // #nosec G307 -- Turbo's end of the pipe, once the CGI has its own: nothing was written through it
		go func() {
			stderr := newScriptStderr(job.executable)
			_, _ = io.Copy(stderr, stderrRead) // Until its writers end
			stderr.flush()
			_ = stderrRead.Close()
		}()
	} else { // No descriptors left: the host's own pipe, if it can make one
		stderr := newScriptStderr(job.executable)
		defer stderr.flush()
		handler.Stderr = stderr
	}
	handler.Timeout = job.timeout
	handler.Start = job.start
	handler.Env = append(handler.Env, "REDIRECT_STATUS=CGI") // PHP refuses to run as a CGI without it (cgi.force_redirect)
	handler.InheritEnv = cgiTempVariables
	handler.Env = append(handler.Env, "QUERY_STRING="+job.queryString) // The host's own lacks the rewrite's query
	handler.Env = append(handler.Env, "DOCUMENT_ROOT="+job.basePath)
	handler.Env = append(handler.Env, "SCRIPT_FILENAME="+job.basePath+job.requestPath)
	// What the host derives from Root for SCRIPT_NAME is a path on disk, which an application would show (PHP_SELF) or
	// put in its links. There is no extra path.
	handler.Env = append(handler.Env, "SCRIPT_NAME="+job.requestPath, "PATH_INFO=", "REQUEST_URI="+job.uri())
	handler.ServeHTTP(job.output, job.request)
}

// A CGI keeps nothing running between requests.
func (cgiMode) idle(func(string) bool) {}

func (cgiMode) stop(time.Duration) {}

// cgiTempVariables are the variables that a CGI inherits for its temporary folder, where PHP keeps uploads and
// sessions: without them, on Windows, it uses the Windows folder.
var cgiTempVariables = []string{"TMPDIR", "TEMP", "TMP"}

// cgiResponseWriter filters the answer of a CGI. Its framing is the server's: it drops the hop-by-hop headers, and a
// Content-Length that isn't one or is given twice, which would leave a client or a proxy unable to tell where the
// response ends. It also drops the values with control characters. vary is added to the CGI's Vary: set before the CGI
// runs, it would win over it, as the site's headers do. hostPages says that the CGI host writes the answer, whose error
// pages (500 and 504) are Turbo's; last, that the connection ends with the answer.
type cgiResponseWriter struct {
	customNetHttp.ResponseWriter
	vary      []string
	hostPages bool
	last      bool
}

// cgiHopByHopHeaders are the headers about the connection, which a CGI can't set.
var cgiHopByHopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (w cgiResponseWriter) WriteHeader(code int) {
	header := w.Header()
	for _, name := range cgiHopByHopHeaders {
		header.Del(name)
	}
	// An error page of the CGI host, known by the policy that only Turbo's template sets. The template sent for the
	// error status of a worker isn't one: the status, and the headers about keeping the answer, are the script's.
	if w.hostPages && header.Get("Content-Security-Policy") == customNetHttp.TurboErrorCSP {
		withoutBodyHeaders(header)
	}
	// Nor has a status without a body a length: over HTTP/2 it would go out, and the client would take the answer for a
	// cut one.
	if declaredLength(header) < 0 || bodylessStatus(code) {
		header.Del("Content-Length")
	}
	for name, values := range header {
		if values == nil { // Left out on purpose, for the server not to guess it (Content-Type)
			continue
		}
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
	if w.last {
		header.Set("Connection", "close")
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w cgiResponseWriter) Unwrap() customNetHttp.ResponseWriter {
	return w.ResponseWriter
}

// cgiBodyMemory is how much of a request body is kept in memory, within cgiBodyBudget; a longer one goes to a temporary
// file.
const cgiBodyMemory = 1 << 20

// cgiFileBody is a body kept in a temporary file: not an *os.File, so that exec hands it over through a pipe and no CGI
// inherits the file, which Windows couldn't remove while one kept it open. Closing it is cleanup's.
type cgiFileBody struct{ io.Reader }

func (cgiFileBody) Close() error { return nil }

// cgiBodyFileError is a temporary file for a body that couldn't be created or written: the server's problem (500), not
// the client's.
type cgiBodyFileError struct{ err error }

func (e cgiBodyFileError) Error() string {
	return "the temporary file of a request body: " + e.err.Error()
}

// cgiBodyBudget is how much of the bodies of all the CGIs may be in memory, each until its CGI has ended; the rest go
// to temporary files. A variable, so that tests can lower it.
var cgiBodyBudget int64 = 32 << 20

var cgiBodyInUse atomic.Int64

// cgiBodyFilesInUse is what the bodies take in temporary files (memory, where /tmp is a tmpfs), and
// cgiBodyFileBudgetMin the least that cgiBodyFileBudget is. A variable, so that tests can lower it.
var (
	cgiBodyFilesInUse    atomic.Int64
	cgiBodyFileBudgetMin int64 = 1 << 30
)

// cgiBodyFileBudget is how much the bodies may take in temporary files at once: beyond it, a request gets 503.
func cgiBodyFileBudget() int64 {
	return max(cgiBodyFileBudgetMin, 16*maxBodySize.Load())
}

var errCGIBodyFilesFull = errors.New("the temporary files of the request bodies are full")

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

// cgiBodyShares is what the bodies of each client take of the two budgets, by its cgiSlotKeys. A client may take a
// quarter of each budget, and a /48 half: the bodies of one would leave the others with 503 otherwise.
var cgiBodyShares struct {
	mutex  sync.Mutex
	memory map[string]int64
	files  map[string]int64
}

// reserveBodyShare takes size bytes of the share of each of keys in the budget of the memory, or of the files, if they
// fit in all of them. No keys, no share (tests).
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

// bufferedRequestBodyOf reads a request body, already bounded by MBB, before its CGI starts: in memory up to
// cgiBodyMemory, while cgiBodyBudget and the share of its client (keys) allow it, else in a temporary file (or
// errCGIBodyFilesFull). expected is its Content-Length, or -1. cleanup gives back what it took.
func bufferedRequestBodyOf(keys []string, body io.Reader, expected int64) (io.ReadCloser, int64, func(), error) {
	if expected == 0 {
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
	// Taken from the budget in blocks as the body arrives, the first of 32 KiB and each twice the last, up to what the
	// request says and one byte more, to see its end: a request that sent only its headers would hold a megabyte of
	// everyone's budget until RT otherwise. A body longer than cgiBodyMemory goes straight to the file.
	block := int64(32 << 10)
	for expected <= cgiBodyMemory && int64(len(memory)) <= cgiBodyMemory {
		grow := min(block, cgiBodyMemory+1-int64(len(memory)))
		if expected >= 0 {
			grow = min(grow, expected+1-int64(len(memory)))
		}
		if grow <= 0 { // More than the request said: the file takes it
			break
		}
		if !reserveBodyMemory(grow) { // The budget, or the share of this client, is full: the file
			break
		}
		reserved += grow
		grown := make([]byte, len(memory), int64(len(memory))+grow)
		copy(grown, memory)
		// Not io.ReadFull, which gives io.ErrUnexpectedEOF also for a body that ends before the block is full: here it
		// is only that of a body cut before its declared length, which must not pass for whole.
		n := len(memory)
		var err error
		for n < cap(grown) && err == nil {
			var read int
			read, err = body.Read(grown[n:cap(grown)])
			n += read
		}
		memory = grown[:n]
		if err == io.EOF {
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
		cgiBodyFilesInUse.Add(-writer.reserved) // Once the file is gone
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

// cgiBodyWriter writes a request body to its temporary file, telling the file's errors (cgiBodyFileError) from those of
// reading the body. reserved is what it took of the budget, given back when the file is closed.
type cgiBodyWriter struct {
	file     *os.File
	keys     []string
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

// cgiSlotWait is how long a request waits for a CGI slot before getting 503, and cgiSlotPatience how long before a
// response that has no temporary file is cut for it (cutOutputForSlot).
const (
	cgiSlotWait     = 2 * time.Second
	cgiSlotPatience = 250 * time.Millisecond
)

// cgiSlots counts the CGIs running, by client too, and the outputs not delivered yet. waiting are the requests that
// wait for a slot, in order; freed is closed (and replaced) each time a CGI or an output ends, for the shutdown
// (waitCGIsEnded).
var cgiSlots struct {
	mutex   sync.Mutex
	running int64
	outputs int64 // From newCGIOutput to its end: the shutdown waits for them too
	freed   chan struct{}
	waiting []*cgiSlotWaiter
	held    map[string]int64 // The slots in use by each client (limiterKey) and, in IPv6, by each /48
}

type cgiSlotWaiter struct {
	keys    []string
	granted chan struct{} // Closed once a slot is handed to it
}

func (waiter *cgiSlotWaiter) hasSlot() bool {
	select {
	case <-waiter.granted:
		return true
	default:
		return false
	}
}

// cgiSlotKeys are what the slots of a request count in: its client (limiterKey of ip) and, in IPv6, its /48.
func cgiSlotKeys(ip string) []string {
	keys := []string{limiterKey(ip)}
	if network := cgiOutputNetworkKey(ip); network != "" {
		keys = append(keys, network)
	}
	return keys
}

// cgiSlotShares are the slots that a client, and an IPv6 /48, may hold while others wait: a quarter and a half of the
// limit. Beyond, their requests get a slot only when no one else waits.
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

// dispatchCGISlotsLocked hands the free slots to the requests that wait: the oldest within its share, or else the
// oldest. Callers hold cgiSlots.mutex.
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

// cgiSlotsLimitChanged hands the slots that a higher limit (CGP) frees to the requests that wait.
func cgiSlotsLimitChanged() {
	cgiSlots.mutex.Lock()
	defer cgiSlots.mutex.Unlock()
	dispatchCGISlotsLocked()
}

// acquireCGISlot takes a CGI slot for a request of the client at ip, waiting for one up to wait, or until ctx ends. It
// returns the keys for releaseCGISlot, and whether it got one.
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

// withoutPanelCredentials removes from the request what carries a session of the panel, so that no script receives it:
// the "ok" header (API clients) and the session cookie. The other cookies stay exactly as sent.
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

// panelSessionPair reports whether a pair of a header Cookie ("name=value") is the panel's session.
func panelSessionPair(pair string) bool {
	name, _, _ := strings.Cut(pair, "=")
	name = strings.TrimSpace(name)
	return name == sessionCookieName || name == sessionCookieNameTLS
}
