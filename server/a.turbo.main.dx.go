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

// The mode dx of the preprocessors ("dx><program>"): the script of a request runs in a worker, a process of the program
// that Turbo keeps running and gives one request at a time, in the protocol DX 3 (API_SPECIFICATION, §6.4). The worker
// reads the script (SCRIPT_FILENAME) and runs it as it wants, as a CGI does. What bounds a request is dynamic's.
//
// The protocol, little-endian unsigned integers (the id of a request of 64 bits, the rest of 32):
//
//	worker, once, when it starts:  "DX3\n"
//	Turbo, a request:               u64 id, u32 M, M bytes of pairs, then the body (CONTENT_LENGTH bytes)
//	worker, its answer:             u64 id, u32 H, H bytes (u32 status, pairs of headers), then chunks: u32 n, n bytes … u32 0
//	pairs:                          u32 count, then for each: u32 length, name, u32 length, value
//
// The worker reads the whole request before it answers. The id is random: a late answer to an earlier request never
// reaches a later one. A worker writes its messages to its standard error, and ends when its input closes.

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"turbo/customNetHttp"
)

const dxGreeting = "DX3\n"

// The limits of the head of an answer (its status and headers) and of each chunk of its body.
const (
	dxMaxHead  = 64 << 10
	dxMaxChunk = 1 << 20
)

// How long a worker may take to greet, how long one is kept without a request, and how long no worker of a program is
// started after one failed to (doubled each time). Variables, so that tests can shorten them.
var (
	dxGreetingWait     = 5 * time.Second
	dxIdleAfter        = 60 * time.Second
	dxStartBackoffMin  = time.Second
	dxStartBackoffMax  = 30 * time.Second
	errDXProtocol      = errors.New("the worker didn't answer in the protocol DX 3")
	errDXOtherAnswer   = errors.New("the worker answered with the id of another request")
	errDXStartDeferred = errors.New("a worker of this program failed to start a moment ago")
	errDXStartsFull    = errors.New("as many workers of this program as CGI slots (CGP) are in use or starting")
	errDXGone          = errors.New("the worker ended before it took the request")
	errDXNoAnswer      = errors.New("the worker ended without a byte of an answer")
)

// dxTimeoutMargin is the most that DX_TIMEOUT_MS is below what is left of WT (a tenth of it, if less), so that a worker
// stops its script and answers before Turbo kills it.
const dxTimeoutMargin = 250 * time.Millisecond

// dxMode keeps the workers, apart for each system user and program.
type dxMode struct {
	mutex sync.Mutex
	pools map[dxPoolKey]*dxPool
	// starting counts the starts of workers whose result nobody has taken yet: stop waits for them
	starting int
	waiting  int64 // The idle workers of every pool
	// unsettled are the workers of those starts, until each has a place (its request, the idle workers, or its end):
	// stop kills those left when its wait is over
	unsettled map[*dxWorker]bool
}

// dxPoolKey is what the workers of a pool have in common. A worker keeps what the scripts before left in it: it never
// serves those of two system users.
type dxPoolKey struct {
	user    string // dynamicJob.user
	program string // Its path
}

type dxPool struct {
	idle        []*dxWorker // Waiting for a request, the last used last
	busy        int         // Taken by requests, or starting
	failures    int
	failedUntil int64 // No worker is started before this (monotonicNow): the last start failed
}

// dxWorker is a process of a program in its own group, with Turbo's ends of its input and output.
type dxWorker struct {
	process customNetHttp.TurboProcess
	input   *os.File
	output  *os.File
	reader  *bufio.Reader
	writer  *bufio.Writer
	lastUse int64 // monotonicNow when its last request ended
}

var dxWorkers = &dxMode{pools: map[dxPoolKey]*dxPool{}, unsettled: map[*dxWorker]bool{}}

func init() { registerPreprocessorMode("dx", dxWorkers) }

// serve gives the request to a worker of the program, and writes its answer. Any end of the exchange but that of the
// protocol kills the worker. An error before the answer starts is a 500 (504 if WT ran out); after it, the connection
// is cut, so that the response never looks complete.
//
// A worker that waited may have ended unseen: the request goes to another, once, if nothing of it reached the worker,
// or if there was no byte of an answer and the request is idempotent and has no body.
func (mode *dxMode) serve(job *dynamicJob) {
	if mode.serveOnce(job, true) {
		mode.serveOnce(job, false)
	}
}

// serveOnce gives the request to a worker; again is whether serve may give it to another, if retry allows it.
func (mode *dxMode) serveOnce(job *dynamicJob, retry bool) (again bool) {
	ctx := job.request.Context()
	if ctx.Err() == context.Canceled {
		panic(customNetHttp.ErrAbortHandler)
	}
	key := dxPoolKey{user: job.user, program: job.executable}
	worker, waited, err := mode.take(key, job.start, ctx)
	if err != nil {
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			dxLogFailure(job, "dx preprocessor out of time (WT) while its worker started: 504", err)
			siteErrorMsg(job.output, 504)
		case ctx.Err() != nil:
			panic(customNetHttp.ErrAbortHandler)
		case errors.Is(err, errDXStartsFull): // As without a free slot
			dxLogFailure(job, "dx preprocessor whose workers are all in use or starting: 503", err)
			job.output.Header().Set("Retry-After", "2")
			siteErrorMsg(job.output, 503)
		default:
			dxLogFailure(job, "No worker of a dx preprocessor: 500", err)
			siteErrorMsg(job.output, 500)
		}
		return false
	}
	if ctx.Err() != nil { // Nothing has reached the worker: it waits for the next request
		mode.give(key, worker)
		if ctx.Err() == context.DeadlineExceeded {
			dxLogFailure(job, "dx preprocessor out of time (WT) while its worker started: 504", ctx.Err())
			siteErrorMsg(job.output, 504)
			return false
		}
		panic(customNetHttp.ErrAbortHandler)
	}
	stopWatching := context.AfterFunc(ctx, worker.cut) // WT ran out, or the client went away
	var id [8]byte
	_, _ = rand.Read(id[:]) // Never fails (crypto/rand): an id that nothing in the worker can guess
	answered, err := worker.exchange(job, binary.LittleEndian.Uint64(id[:]))
	if stopWatching() && err == nil && worker.reader.Buffered() == 0 {
		mode.give(key, worker)
		return false
	}
	worker.kill()
	go worker.release()
	mode.lose(key)
	if waited && retry && ctx.Err() == nil && (errors.Is(err, errDXGone) || errors.Is(err, errDXNoAnswer) && job.request.ContentLength == 0 && idempotentMethod(job.request.Method)) {
		return true
	}
	switch {
	case err == nil: // Complete, but the worker wrote more than its answer, or ctx ended right then
	case errors.Is(err, errCGIOutputWaitLimit) || errors.Is(err, errCGIOutputSlotNeeded): // Turbo cut it: not a client that went away
		cgiErrorLog.Printf("dx: copy error: %v", err)
		panic(customNetHttp.ErrAbortHandler)
	case ctx.Err() == context.DeadlineExceeded && !answered:
		dxLogFailure(job, "dx preprocessor out of time (WT): 504", err)
		siteErrorMsg(job.output, 504)
	case ctx.Err() == context.DeadlineExceeded: // Cut, so that it doesn't look complete
		dxLogFailure(job, "dx preprocessor out of time (WT) after its answer started: the connection was cut", err)
		panic(customNetHttp.ErrAbortHandler)
	case ctx.Err() != nil:
		panic(customNetHttp.ErrAbortHandler)
	case answered: // Cut, so that it doesn't look complete
		dxLogFailure(job, "dx preprocessor whose answer broke after it started: the connection was cut", err)
		panic(customNetHttp.ErrAbortHandler)
	default:
		dxLogFailure(job, "dx preprocessor that failed: 500", err)
		siteErrorMsg(job.output, 500)
	}
	return false
}

// take returns a worker of the pool for a request, and whether it was waiting for one: the last used of those that
// wait, or a new one, which begin starts. If ctx ends while a new one starts, take returns ctx's error and the worker,
// once it greets, waits for the next request: a program slower to start than WT would never have one otherwise.
func (mode *dxMode) take(key dxPoolKey, begin scriptStarter, ctx context.Context) (*dxWorker, bool, error) {
	mode.mutex.Lock()
	pool := mode.pools[key]
	if pool == nil {
		pool = &dxPool{}
		mode.pools[key] = pool
	}
	for n := len(pool.idle); n > 0; n = len(pool.idle) {
		worker := pool.idle[n-1]
		pool.idle[n-1] = nil
		pool.idle = pool.idle[:n-1]
		mode.waiting--
		select {
		case <-worker.process.Exited(): // Killed while it waited, or it ended by itself
			go worker.release()
			continue
		default:
		}
		pool.busy++
		mode.mutex.Unlock()
		return worker, true, nil
	}
	if monotonicNow() < pool.failedUntil {
		mode.mutex.Unlock()
		return nil, false, errDXStartDeferred
	}
	// A start that its request gave up on counts until it ends: the workers of a program slow to start would go beyond
	// the slots (CGP) otherwise. Those of every user count.
	busy := 0
	for other, pool := range mode.pools {
		if other.program == key.program {
			busy += pool.busy
		}
	}
	if int64(busy) >= cgiProcessLimit() {
		mode.mutex.Unlock()
		return nil, false, errDXStartsFull
	}
	pool.busy++
	mode.starting++
	mode.mutex.Unlock()
	settled := func(worker *dxWorker) { // The result of the start has a place
		mode.mutex.Lock()
		mode.starting--
		delete(mode.unsettled, worker)
		mode.mutex.Unlock()
	}
	type start struct {
		worker *dxWorker
		err    error
	}
	started := make(chan start, 1)
	go func() {
		var process *dxWorker
		worker, err := startDXWorker(key.program, begin, func(starting *dxWorker) {
			mode.mutex.Lock()
			mode.unsettled[starting] = true
			mode.mutex.Unlock()
			process = starting
		})
		mode.mutex.Lock()
		if err != nil {
			delete(mode.unsettled, process) // Killed already, if it started
			pool.busy--
			if now := monotonicNow(); now >= pool.failedUntil { // The starts that failed together count once: 1 s, then 2, 4...
				pool.failures++
				backoff := min(dxStartBackoffMin<<min(pool.failures-1, 16), dxStartBackoffMax)
				pool.failedUntil = now + int64(backoff)
			}
		} else {
			pool.failures, pool.failedUntil = 0, 0
		}
		mode.mutex.Unlock()
		started <- start{worker, err}
	}()
	select {
	case result := <-started:
		settled(result.worker)
		return result.worker, false, result.err
	case <-ctx.Done():
		go func() {
			// Ready for the next request or, if Turbo is stopping, ended here, where stop waits for it
			result := <-started
			if result.err == nil && !mode.keep(key, result.worker) {
				result.worker.end(dxGreetingWait)
			}
			settled(result.worker)
		}()
		return nil, false, ctx.Err()
	}
}

// give returns a worker whose request ended well; it ends if stop let go of its pool.
func (mode *dxMode) give(key dxPoolKey, worker *dxWorker) {
	if !mode.keep(key, worker) {
		go worker.end(dxGreetingWait)
	}
}

// keep has a worker wait for a request, unless stop let go of its pool. Of all those that wait, whatever their users and
// programs, there are no more than CGI slots (CGP): one more ends the one that has waited the longest.
func (mode *dxMode) keep(key dxPoolKey, worker *dxWorker) bool {
	worker.lastUse = monotonicNow()
	mode.mutex.Lock()
	defer mode.mutex.Unlock()
	pool := mode.pools[key]
	if pool == nil {
		return false
	}
	pool.busy--
	pool.idle = append(pool.idle, worker)
	mode.waiting++
	for mode.waiting > cgiProcessLimit() {
		var oldest *dxPool
		for _, other := range mode.pools {
			if len(other.idle) > 0 && (oldest == nil || other.idle[0].lastUse < oldest.idle[0].lastUse) {
				oldest = other
			}
		}
		if oldest == nil {
			break
		}
		go oldest.idle[0].end(dxGreetingWait)
		oldest.idle = slices.Delete(oldest.idle, 0, 1)
		mode.waiting--
	}
	return true
}

// lose counts a worker that ended with its request.
func (mode *dxMode) lose(key dxPoolKey) {
	mode.mutex.Lock()
	defer mode.mutex.Unlock()
	if pool := mode.pools[key]; pool != nil {
		pool.busy--
	}
}

// idle lets go of the workers unused for dxIdleAfter, and of every worker of a program that no preprocessor names.
func (mode *dxMode) idle(inUse func(executable string) bool) {
	now := monotonicNow()
	var ending []*dxWorker
	mode.mutex.Lock()
	for key, pool := range mode.pools {
		kept := pool.idle[:0]
		for _, worker := range pool.idle {
			if inUse(key.program) && now-worker.lastUse < int64(dxIdleAfter) {
				kept = append(kept, worker)
			} else {
				ending = append(ending, worker)
				mode.waiting--
			}
		}
		clear(pool.idle[len(kept):])
		pool.idle = kept
		if len(pool.idle) == 0 && pool.busy == 0 && (!inUse(key.program) || pool.failures == 0) {
			delete(mode.pools, key)
		}
	}
	mode.mutex.Unlock()
	for _, worker := range ending {
		go worker.end(dxGreetingWait)
	}
}

// stop ends every worker that waits, and the starts that a request gave up on: what goes on after wait is killed, so
// that no worker outlives Turbo. A worker with a request ends with it, as the shutdown closes the connections.
func (mode *dxMode) stop(wait time.Duration) {
	deadline := time.Now().Add(wait)
	mode.mutex.Lock()
	var ending []*dxWorker
	for key, pool := range mode.pools {
		ending = append(ending, pool.idle...)
		delete(mode.pools, key)
	}
	mode.waiting = 0
	mode.mutex.Unlock()
	var wg sync.WaitGroup
	for _, worker := range ending {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker.end(wait)
		}()
	}
	wg.Wait()
	for {
		mode.mutex.Lock()
		starting, over := mode.starting, !time.Now().Before(deadline)
		var left []*dxWorker
		if starting != 0 && over {
			for worker := range mode.unsettled {
				left = append(left, worker)
			}
		}
		mode.mutex.Unlock()
		if starting == 0 {
			return
		}
		if over {
			for _, worker := range left { // Its start, or its end, sees it gone, and settles it
				worker.cut()
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startDXWorker starts a worker with start, in the folder of the program, and waits for its greeting. began gets the
// worker as soon as its process has started: stop may cut it meanwhile, and the start fails then.
func startDXWorker(executable string, start scriptStarter, began func(*dxWorker)) (*dxWorker, error) {
	if start == nil {
		start = customNetHttp.TurboStartProgram
	}
	inputRead, inputWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outputRead, outputWrite, err := os.Pipe()
	if err != nil {
		closeAll(inputRead, inputWrite)
		return nil, err
	}
	// A relative path would be resolved again from Dir.
	program, err := filepath.Abs(executable)
	if err != nil {
		closeAll(inputRead, inputWrite, outputRead, outputWrite)
		return nil, err
	}
	stderrRead, stderrWrite, err := os.Pipe()
	if err != nil {
		closeAll(inputRead, inputWrite, outputRead, outputWrite)
		return nil, err
	}
	process, err := start(customNetHttp.TurboProgram{Path: program, Args: []string{program}, Dir: filepath.Dir(program),
		Env: dxEnvironment(), Stdin: inputRead, Stdout: outputWrite, Stderr: stderrWrite, Worker: true})
	closeAll(inputRead, outputWrite, stderrWrite) // The worker's ends: its output closes when the worker ends
	if err != nil {
		closeAll(inputWrite, outputRead, stderrRead)
		return nil, err
	}
	go func() {
		stderr := newScriptStderr(program)
		_, _ = io.Copy(stderr, stderrRead)
		stderr.flush()
		_ = stderrRead.Close()
	}()
	worker := &dxWorker{process: process, input: inputWrite, output: outputRead, reader: bufio.NewReaderSize(outputRead, 32<<10), writer: bufio.NewWriterSize(inputWrite, 32<<10)}
	began(worker)
	timer := time.AfterFunc(dxGreetingWait, worker.cut)
	greeting := make([]byte, len(dxGreeting))
	_, err = io.ReadFull(worker.reader, greeting)
	// What comes after the greeting would be taken for the answer of the first request.
	if !timer.Stop() || err != nil || string(greeting) != dxGreeting || worker.reader.Buffered() > 0 {
		worker.kill()
		go worker.release()
		if err == nil {
			err = errDXProtocol
		}
		return nil, err
	}
	return worker, nil
}

// idempotentMethod reports whether a request with method may be made twice (RFC 9110, 9.2.2).
func idempotentMethod(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE":
		return true
	}
	return false
}

// closeAll closes the ends of pipes that Turbo lets go: with nothing to flush, an error changes nothing.
func closeAll(files ...*os.File) {
	for _, file := range files {
		_ = file.Close()
	}
}

// dxEnvironment is the environment of a worker: what a CGI gets of Turbo's, and nothing of a request.
func dxEnvironment() []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = "/bin:/usr/bin:/usr/ucb:/usr/bsd:/usr/local/bin" // As the CGI host gives a CGI
	}
	environment := []string{"PATH=" + path}
	names := append(customNetHttp.TurboInheritedEnvironment(), cgiTempVariables...)
	for _, name := range names {
		if value := os.Getenv(name); value != "" {
			environment = append(environment, name+"="+value)
		}
	}
	return environment
}

// kill kills the worker and what it started in its group.
func (worker *dxWorker) kill() {
	worker.process.Kill()
}

// cut kills the worker and closes Turbo's ends of its pipes, so that whatever waits on them returns at once, also when
// something outside the worker's group (setsid) still holds them.
func (worker *dxWorker) cut() {
	worker.kill()
	closeAll(worker.input, worker.output)
}

// release waits for the end of a worker, lets its group go and closes Turbo's ends.
func (worker *dxWorker) release() {
	worker.process.Release()
	closeAll(worker.input, worker.output)
}

// end lets a worker go: its input closes, and if it hasn't ended within wait, it is killed.
func (worker *dxWorker) end(wait time.Duration) {
	closeAll(worker.input)
	select {
	case <-worker.process.Exited():
	case <-time.After(wait):
		worker.kill()
	}
	worker.release()
}

// exchange writes the request of job to the worker, with id, and its answer to job.output; an answer with another id is
// refused. answered is whether the answer had started to go out.
func (worker *dxWorker) exchange(job *dynamicJob, id uint64) (answered bool, err error) {
	block := dxRequestPairs(job)
	var idBytes [8]byte
	binary.LittleEndian.PutUint64(idBytes[:], id)
	// Flush gives the first error of the writes. If the pairs, sent alone, can't go, the worker had ended (errDXGone)
	// and nothing of the request reached it.
	_, _ = worker.writer.Write(idBytes[:])
	_, _ = worker.writer.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(block)))) // #nosec G115 -- the pairs of a request: its headers, within the limits of a request's head
	_, _ = worker.writer.Write(block)
	if err := worker.writer.Flush(); err != nil {
		return false, errors.Join(errDXGone, err)
	}
	if job.request.ContentLength > 0 {
		if _, err := io.CopyN(worker.writer, job.request.Body, job.request.ContentLength); err != nil {
			return false, err
		}
	}
	if err := worker.writer.Flush(); err != nil {
		return false, err
	}

	readU32 := func() (uint32, error) { // Unsigned: in 32 bits an int would take a large one as negative
		var b [4]byte
		if _, err := io.ReadFull(worker.reader, b[:]); err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint32(b[:]), nil
	}
	if _, err := io.ReadFull(worker.reader, idBytes[:]); err != nil {
		if err == io.EOF { // Not a byte: the worker ended, maybe before it read the request
			err = errors.Join(errDXNoAnswer, err)
		}
		return false, err
	}
	if binary.LittleEndian.Uint64(idBytes[:]) != id {
		return false, errDXOtherAnswer
	}
	size, err := readU32()
	if err != nil {
		return false, err
	}
	if size < 8 || size > dxMaxHead {
		return false, errDXProtocol
	}
	head := make([]byte, size)
	if _, err := io.ReadFull(worker.reader, head); err != nil {
		return false, err
	}
	status := binary.LittleEndian.Uint32(head)
	headers, ok := dxReadPairs(head[4:])
	if !ok || status < 200 || status > 599 {
		return false, errDXProtocol
	}
	chunk, err := readU32() // Before anything goes out: an error without a body gets the site's template
	if err != nil {
		return false, err
	}
	if chunk > dxMaxChunk { // Here too, for a 500 instead of a cut connection
		return false, errDXProtocol
	}
	header := job.output.Header()
	siteSet := make(map[string]bool, len(header)) // The site's headers win over the worker's, as over a CGI's
	for name := range header {
		siteSet[name] = true
	}
	for _, pair := range headers {
		name := customNetHttp.CanonicalHeaderKey(pair[0])
		if !customNetHttp.ValidHeaderFieldName(name) || siteSet[name] {
			continue
		}
		header.Add(name, pair[1]) // Filtered as a CGI's when written (cgiResponseWriter)
	}
	if chunk == 0 && status >= 400 {
		// The site's template goes instead, without the headers that describe a body. The others stay, as the status is
		// the script's: a cache could keep a 404 without its "no-store".
		for _, name := range dxBodyHeaders {
			if !siteSet[name] {
				header.Del(name)
			}
		}
		reqMsg(job.output, int(status))
		return true, nil
	}
	// What the status or the declared length leaves out of the body is read and dropped (cgiOutput), and the worker
	// kept
	job.output.WriteHeader(int(status))
	for chunk != 0 {
		if chunk > dxMaxChunk {
			return true, errDXProtocol
		}
		if _, err := io.CopyN(job.output, worker.reader, int64(chunk)); err != nil {
			return true, err
		}
		if chunk, err = readU32(); err != nil {
			return true, err
		}
	}
	return true, nil
}

// dxBodyHeaders are the headers of a worker's answer that describe its body: the site's template, marked as gzip,
// couldn't be read.
var dxBodyHeaders = []string{"Content-Encoding", "Content-Range", "Content-Disposition", "Etag", "Last-Modified"}

// dxReadPairs reads the pairs of a block: false if the block isn't exactly that.
func dxReadPairs(block []byte) ([][2]string, bool) {
	if len(block) < 4 {
		return nil, false
	}
	count := uint64(binary.LittleEndian.Uint32(block))
	block = block[4:]
	if count > uint64(len(block)/8) { // #nosec G115 -- a length: never negative
		return nil, false
	}
	pairs := make([][2]string, 0, count)
	for range count {
		var pair [2]string
		for j := range pair {
			if len(block) < 4 {
				return nil, false
			}
			n := uint64(binary.LittleEndian.Uint32(block))
			if n > uint64(len(block)-4) { // #nosec G115 -- len(block) >= 4: checked above
				return nil, false
			}
			pair[j] = string(block[4 : 4+n])
			block = block[4+n:]
		}
		pairs = append(pairs, pair)
	}
	return pairs, len(block) == 0
}

// dxRequestPairs is the block of pairs of a request: what a CGI gets of it in its environment, and DX_TIMEOUT_MS, the
// milliseconds that the worker has (dxTimeoutMargin; 0, no limit).
func dxRequestPairs(job *dynamicJob) []byte {
	request := job.request
	port := "80"
	if request.TLS != nil {
		port = "443"
	}
	if colon := strings.LastIndexByte(request.Host, ':'); colon != -1 && onlyDigits(request.Host[colon+1:]) {
		port = request.Host[colon+1:]
	}
	pairs := [][2]string{
		{"SERVER_SOFTWARE", "go"}, {"SERVER_PROTOCOL", "HTTP/1.1"}, {"HTTP_HOST", request.Host}, {"GATEWAY_INTERFACE", "CGI/1.1"},
		{"REQUEST_METHOD", request.Method}, {"QUERY_STRING", job.queryString}, {"REQUEST_URI", job.uri()},
		{"PATH_INFO", ""}, {"SCRIPT_NAME", job.requestPath}, {"SCRIPT_FILENAME", job.basePath + job.requestPath},
		{"SERVER_PORT", port}, {"DOCUMENT_ROOT", job.basePath}, {"REDIRECT_STATUS", "CGI"},
	}
	if remoteIP, remotePort, err := net.SplitHostPort(request.RemoteAddr); err == nil {
		pairs = append(pairs, [2]string{"REMOTE_ADDR", remoteIP}, [2]string{"REMOTE_HOST", remoteIP}, [2]string{"REMOTE_PORT", remotePort})
	} else {
		pairs = append(pairs, [2]string{"REMOTE_ADDR", request.RemoteAddr}, [2]string{"REMOTE_HOST", request.RemoteAddr})
	}
	if hostName, _, err := net.SplitHostPort(request.Host); err == nil {
		pairs = append(pairs, [2]string{"SERVER_NAME", hostName})
	} else {
		pairs = append(pairs, [2]string{"SERVER_NAME", request.Host})
	}
	if request.TLS != nil {
		pairs = append(pairs, [2]string{"HTTPS", "on"})
	}
	names := make([]string, 0, len(request.Header))
	for name := range request.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		key := strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return r - ('a' - 'A')
			case r == '-', r == '=':
				return '_'
			}
			return r
		}, name)
		if key == "PROXY" { // As for a CGI: HTTP_PROXY would be taken for the proxy of the program's own requests
			continue
		}
		separator := ", "
		if key == "COOKIE" {
			separator = "; "
		}
		pairs = append(pairs, [2]string{"HTTP_" + key, strings.Join(request.Header[name], separator)})
	}
	if request.ContentLength > 0 {
		pairs = append(pairs, [2]string{"CONTENT_LENGTH", strconv.FormatInt(request.ContentLength, 10)})
	}
	if contentType := request.Header.Get("Content-Type"); contentType != "" {
		pairs = append(pairs, [2]string{"CONTENT_TYPE", contentType})
	}
	left := "0"
	if deadline, hasDeadline := request.Context().Deadline(); hasDeadline {
		remaining := time.Until(deadline)
		remaining -= min(remaining/10, dxTimeoutMargin)
		left = strconv.FormatInt(max(remaining.Milliseconds(), 1), 10)
	}
	pairs = append(pairs, [2]string{"DX_TIMEOUT_MS", left})

	size := 4
	for _, pair := range pairs {
		size += 8 + len(pair[0]) + len(pair[1])
	}
	block := make([]byte, 0, size)
	block = binary.LittleEndian.AppendUint32(block, uint32(len(pairs))) // #nosec G115 -- a few dozen, and the headers of a request
	for _, pair := range pairs {
		for _, text := range pair {
			block = binary.LittleEndian.AppendUint32(block, uint32(len(text))) // #nosec G115 -- a header or a variable of a request: far below 4 GiB
			block = append(block, text...)
		}
	}
	return block
}

// dxLogFailure logs a failure of the workers once a minute at most per program, site and kind.
func dxLogFailure(job *dynamicJob, message string, err error) {
	if logDueOnceAMinute("dx|" + job.executable + "|" + job.basePath + "|" + message) {
		reason := ""
		if err != nil {
			reason = err.Error()
		}
		slog.Error(message+" (reported once a minute)", "program", job.executable, "site", job.basePath, "reason", reason)
	}
}
