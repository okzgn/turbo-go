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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	pathpkg "path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"turbo/customNetHttp"
)

// proxyMark starts the target of a rewrite that Turbo visits itself, instead of sending the visitor there: in
// turbo.config and in the API, whose rewrites and proxies are one list. The panel adds it and takes it away, as
// expressionMark, which goes after it.
const proxyMark = "proxy>"

// cutProxy returns target without its mark, in any case, and whether it had it.
func cutProxy(target string) (string, bool) {
	if len(target) >= len(proxyMark) && strings.EqualFold(target[:len(proxyMark)], proxyMark) {
		return target[len(proxyMark):], true
	}
	return target, false
}

var (
	errBackendSilent = errors.New("the backend sent nothing in time")
	errProxyLoop     = errors.New("the request came back to Turbo: the backend is Turbo itself")
	errTurboStopping = errors.New("the server is stopping")
	proxyLoopID      = func() string { var id [8]byte; _, _ = rand.Read(id[:]); return "turbo-" + hex.EncodeToString(id[:]) }()
)

// backends is the client of every relayed request: one pool of connections, made with the first.
var backends = sync.OnceValue(func() *customNetHttp.Transport { return newBackends(nil) })

// newBackends makes one. trusted says how the certificates of the backends are checked: nil, by the authorities that the
// system trusts.
func newBackends(trusted *tls.Config) *customNetHttp.Transport {
	protocols := new(customNetHttp.Protocols)
	protocols.SetHTTP1(true)
	dialer := &net.Dialer{Timeout: 10 * time.Second} // What TLS takes too
	return &customNetHttp.Transport{
		DialContext:            toBackend(dialer.DialContext),
		DialTLSContext:         toBackend((&tls.Dialer{NetDialer: dialer, Config: trusted}).DialContext),
		DisableCompression:     true,
		Protocols:              protocols,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    64,
		IdleConnTimeout:        4 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
}

type dialFunc = func(ctx context.Context, network string, address string) (net.Conn, error)

// waitedFor is, in the context of a connection being opened, one that ends if its request gives up (askBackend).
type waitedFor struct{}

func toBackend(dial dialFunc) dialFunc {
	return func(ctx context.Context, network string, address string) (net.Conn, error) {
		if waited, ok := ctx.Value(waitedFor{}).(context.Context); ok {
			limited, cancel := context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(waited, cancel)()
			ctx = limited
		}
		connection, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		closed := make(chan struct{})
		return &backendConnection{Conn: connection, closed: closed, close: sync.OnceFunc(func() { close(closed) })}, nil
	}
}

// backendConnection is a connection with a backend, which may answer and close before it has the whole body, as when it
// refuses it (401, 413). To the Transport, a write that fails is the end of the request, also with that answer still to
// be read: it is told once the Transport has closed the connection, as it has read the answer or there is none.
type backendConnection struct {
	net.Conn
	closed chan struct{}
	close  func()
}

// unwrittenWait bounds what a failed write waits, if the connection goes on all the same.
const unwrittenWait = 2 * time.Second

func (c *backendConnection) Write(p []byte) (int, error) {
	size, err := c.Conn.Write(p)
	if err != nil {
		select {
		case <-c.closed:
		case <-time.After(unwrittenWait):
		}
	}
	return size, err
}

func (c *backendConnection) Close() error {
	c.close()
	return c.Conn.Close()
}

func (c *backendConnection) CloseWrite() error { return closeWrite(c.Conn) }

// closeWrite ends one direction of a connection: the other side gets all that it was sent, and its end.
func closeWrite(connection any) error {
	if half, ok := connection.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

// askBackend is RoundTrip. The Transport goes on opening a connection for a request that gave up, for the next one: BR
// doesn't count it, and those of a machine that is off would pile up.
func askBackend(request *customNetHttp.Request) (response *customNetHttp.Response, err error) {
	waited, giveUp := context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			giveUp()
		}
	}()
	return backends().RoundTrip(request.WithContext(context.WithValue(request.Context(), waitedFor{}, waited)))
}

// openStreams ends the WebSockets and the event streams when Turbo stops: they have no end of their own.
var openStreams, endOpenStreams = context.WithCancelCause(context.Background())

// slots counts what is in progress by key, each with its most, and makes what doesn't fit wait in a line. The first key
// is what the others share out: the line is its own.
type slots struct {
	mutex   sync.Mutex
	held    map[string]int64
	queued  map[string]int64
	waiting map[string][]*slotWaiter
}

type slotKey struct {
	name string
	most int64 // In progress
	line int64 // Waiting
}

type slotWaiter struct {
	keys  []slotKey
	given chan struct{} // Closed once it is counted
}

func newSlots() *slots {
	return &slots{held: map[string]int64{}, queued: map[string]int64{}, waiting: map[string][]*slotWaiter{}}
}

func inProgress(key slotKey) int64 { return key.most }
func inLine(key slotKey) int64     { return key.line }

// countIn counts one more in each key, or none if one has as many as most gives.
func countIn(counts map[string]int64, keys []slotKey, most func(slotKey) int64) bool {
	for _, key := range keys {
		if counts[key.name] >= most(key) {
			return false
		}
	}
	for _, key := range keys {
		counts[key.name]++
	}
	return true
}

func countOut(counts map[string]int64, keys []slotKey) {
	for _, key := range keys {
		if counts[key.name]--; counts[key.name] <= 0 {
			delete(counts, key.name)
		}
	}
}

// take counts one more in each key, or none if one is full.
func (s *slots) take(keys []slotKey) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return countIn(s.held, keys, inProgress)
}

// wait is take for what may wait for its place: up to limit, until ctx ends, and only if the line isn't full.
func (s *slots) wait(ctx context.Context, limit time.Duration, keys []slotKey) bool {
	line := keys[0].name
	s.mutex.Lock()
	if countIn(s.held, keys, inProgress) {
		s.mutex.Unlock()
		return true
	}
	if !countIn(s.queued, keys, inLine) {
		s.mutex.Unlock()
		return false
	}
	waiter := &slotWaiter{keys: keys, given: make(chan struct{})}
	s.waiting[line] = append(s.waiting[line], waiter)
	s.mutex.Unlock()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-waiter.given:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return !s.leave(line, waiter) // Not in the line: it was given its place right then
}

// leave takes a waiter out of its line, and reports whether it was there. Callers hold the mutex.
func (s *slots) leave(line string, waiter *slotWaiter) bool {
	place := slices.Index(s.waiting[line], waiter)
	if place == -1 {
		return false
	}
	if s.waiting[line] = slices.Delete(s.waiting[line], place, place+1); len(s.waiting[line]) == 0 {
		delete(s.waiting, line)
	}
	countOut(s.queued, waiter.keys)
	return true
}

// free gives the place to the first in the line that fits.
func (s *slots) free(keys []slotKey) {
	line := keys[0].name
	s.mutex.Lock()
	defer s.mutex.Unlock()
	countOut(s.held, keys)
	for _, waiter := range s.waiting[line] {
		if countIn(s.held, waiter.keys, inProgress) {
			s.leave(line, waiter)
			close(waiter.given)
			return
		}
	}
}

var proxySlots = newSlots()

// backendLine is how many requests may wait for a backend that has all it can (BR). It doesn't go down with BR: a page
// asks for some 50 things at once over HTTP/2.
const backendLine = 1024

// isProxy reports whether a rewrite, as it is kept, is a proxy.
func isProxy(kept string) bool { return strings.HasPrefix(kept, "P") }

// proxyTakes reports whether source is of a proxy of the site, or inside its endpoint: a rewrite there covers a part of
// the backend, and deleting it opens that part to the visitors. Callers hold the global lock.
func proxyTakes(domain string, subdomain string, source string) bool {
	// Without capitals, as a rewrite takes a path on a disk that ignores them, and as coveredSpelledOtherwise: asking
	// for the password where it wasn't needed costs less than not asking.
	source = lookalikeKey(replaceURIChars(source))
	for endpoint, kept := range sitesMap[domain][subdomain] {
		if !isProxy(kept) {
			continue
		}
		if endpoint = lookalikeKey(endpoint); endpoint == source || strings.HasSuffix(endpoint, "/") && strings.HasPrefix(source+"/", endpoint) { // "/api/" takes "/api" too
			return true
		}
	}
	return false
}

// looseKey is what is left of a decoded path, or of the source of a rewrite, without what some backends ignore in it:
// what lookalikeKey leaves out, a final "/", the dots and spaces that end a name, what follows a ";" in it and, on NTFS,
// the name of its content ("x::$DATA"). above says whether a name is then "..".
func looseKey(path string) (key string, above bool) {
	names := strings.Split(path, "/")
	for i, name := range names {
		name, _, _ = strings.Cut(name, ";")
		if file, stream, _ := strings.Cut(name, ":"); strings.Contains(stream, ":$") {
			name = file
		}
		above = above || strings.TrimRight(name, " ") == ".."
		names[i] = strings.TrimRight(name, ". ")
	}
	return strings.TrimSuffix(lookalikeKey(pathpkg.Clean("/"+strings.Join(names, "/"))), "/"), above
}

// coveredSpelledOtherwise reports whether path, which the proxy of matched takes, would be of another rewrite, which
// covers a part of its endpoint, if what looseKey leaves out didn't count. Such a request is neither for that rewrite
// nor for the backend. It also reports a ".." followed by ";", which a server that drops what follows takes for "..".
// Callers hold the global lock.
func coveredSpelledOtherwise(path string, matched string, request *customNetHttp.Request, site siteMatch) bool {
	key, above := looseKey(path)
	if above {
		return true
	}
	endpoint, _ := looseKey(matched)
	alike := lookalikeRewritesOf(site.siteDomain, site.siteSubdomain)
	for whole := true; len(key) > len(endpoint); whole = false { // One that takes no more than the proxy covers no part of it
		if len(key) <= alike.longest {
			for _, source := range alike.covering[key] {
				if (whole || strings.HasSuffix(source, "/")) && !respells(source, key, request, site) {
					return true
				}
			}
		}
		key = key[:strings.LastIndexByte(key, '/')]
	}
	return false
}

// respells reports whether the rewrite of source, whose looseKey is key, only sends to another spelling of it in the
// same site, as from "/blog" to "/blog/": it covers nothing. Callers hold the global lock.
func respells(source string, key string, request *customNetHttp.Request, site siteMatch) bool {
	target := sitesMap[site.siteDomain][site.siteSubdomain][source]
	if !strings.HasPrefix(target, "H") && !strings.HasPrefix(target, "S") {
		return false
	}
	target, hostKept := shortcutWordsChecked(request, target, site, source, source)
	address, err := url.Parse("http://" + target[1:])
	if err != nil || !hostKept {
		return false
	}
	name, port := requestHostName(address.Host), address.Port()
	if name != requestHostName(request.Host) && name != joinedSite(site.siteSubdomain, site.siteDomain) || port != "" && !strings.HasSuffix(request.Host, ":"+port) {
		return false // It sends to another server
	}
	led, _ := looseKey(address.Path)
	return led == key
}

// serveProxy answers with what the backend of the plan gives.
func (plan *servePlan) serveProxy(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	computed, answer := plan.computeHeaders(responseWriter, request, plan.requestPath)
	if !answer {
		return
	}
	siteHeaders := func() {
		header := responseWriter.Header()
		for name, value := range plan.headers {
			setSiteHeader(header, name, value)
		}
		for _, one := range computed {
			setSiteHeader(header, one.name, one.value)
		}
	}
	status, err := forward(responseWriter, request, plan.backend, plan.vary, siteHeaders)
	if status == 0 {
		return
	}
	if err != nil && logDueOnceAMinute(plan.root+"|proxy|"+plan.rewriteMatch) {
		slog.Error("Proxy that couldn't answer (reported once a minute)", "site", joinedSite(plan.site.siteSubdomain, plan.site.siteDomain), "source", plan.rewriteMatch, "status", status, "reason", err.Error())
	}
	siteHeaders()
	addVary(responseWriter.Header(), plan.rewriteVary)
	if status == 503 {
		responseWriter.Header().Set("Retry-After", "2")
	}
	siteErrorMsg(responseWriter, status)
}

// withEscapedPath escapes the bytes of the path of target that net/url would escape itself: finding one, it writes the
// whole path again from its decoded form, and there a "%2F" is a "/".
func withEscapedPath(target string) string {
	const hex = "0123456789ABCDEF"
	end := strings.IndexByte(target, '?')
	if end == -1 {
		end = len(target)
	}
	var escaped []byte
	written := 0
	for i := 0; i < end; i++ {
		if c := target[i]; c >= utf8.RuneSelf || strings.IndexByte(" \"#<>\\^`{|}", c) != -1 {
			escaped = append(append(escaped, target[written:i]...), '%', hex[c>>4], hex[c&15])
			written = i + 1
		}
	}
	if written == 0 {
		return target
	}
	return string(append(escaped, target[written:]...))
}

var queryEscapes = strings.NewReplacer(" ", "%20", "#", "%23")

// forward sends the request to target, a whole URL, and its answer to responseWriter, both piece by piece. It knows
// nothing of sites nor rewrites: before is called once the headers of the answer are set, for those of the caller to
// win. It returns the status of the error page that the caller owes, or 0 if it has answered.
func forward(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, target string, vary []string, before func()) (int, error) {
	address, err := url.ParseRequestURI(withEscapedPath(target)) // A "#" is of the path, as it was when its rewrite was chosen
	if err != nil {
		return 500, err
	}
	// Over HTTP/2 a path may come with spaces: those of its query would end the target in the first line of the backend's
	// request, and a "#" of it would be taken for a fragment. Those of the path are encoded already.
	address.RawQuery = queryEscapes.Replace(address.RawQuery)
	bodyMax := maxBodySize.Load()
	if request.ContentLength > bodyMax {
		return 413, nil
	}
	client := clientOf(request.RemoteAddr)
	backend := backendName(address)
	most := backendRequests.Load()
	clientMost, networkMost := cgiSlotShares(most)
	clientLine, networkLine := cgiSlotShares(backendLine)
	keys := []slotKey{{backend, most, backendLine}, {backend + "|" + client.key, clientMost, clientLine}}
	if network := cgiOutputNetworkKey(client.ip); network != "" {
		keys = append(keys, slotKey{backend + "|" + network, networkMost, networkLine})
	}
	if !proxySlots.take(keys) {
		writeWithin(responseWriter, cgiSlotWait+2*time.Second) // For the 503
		if !proxySlots.wait(request.Context(), cgiSlotWait, keys) {
			return 503, nil
		}
	}
	defer proxySlots.free(keys)

	silence := time.Duration(backendSilence.Load())
	if silence == 0 {
		silence = noWriteLimit
	}
	ctx, cancel := context.WithCancelCause(request.Context())
	defer cancel(nil)
	watch := &activity{responseWriter: responseWriter, limit: silence, timer: time.AfterFunc(silence, func() { cancel(errBackendSilent) })}
	defer watch.timer.Stop()
	defer watch.release() // The Transport may still be reading the body when forward returns
	watch.touch()

	upgrade := webSocketAsked(request)
	outgoing := (&customNetHttp.Request{Method: request.Method, URL: address, Host: backendHost(address, request.Host), Header: request.Header, ContentLength: request.ContentLength}).WithContext(ctx)
	var body *watchedBody
	// Once a body is answered, Turbo doesn't wait for the rest: over HTTP/1.1 the connection ends with it, and a client
	// that isn't told so sends its next request there.
	lastAnswer := func() bool { return body != nil && !body.ended.Load() && request.ProtoMajor == 1 }
	if request.ContentLength != 0 && request.Body != nil && request.Body != customNetHttp.NoBody {
		_ = customNetHttp.NewResponseController(responseWriter).EnableFullDuplex() // The backend may answer before it has the whole body
		body = &watchedBody{Reader: customNetHttp.MaxBytesReader(unwrapped(responseWriter), request.Body, bodyMax), watch: watch}
		outgoing.Body = body
		defer func() {
			if lastAnswer() { // For the error page, if one is owed
				responseWriter.Header().Set("Connection", "close")
			}
			body.end()
			_ = request.Body.Close()
		}()
		defer context.AfterFunc(ctx, body.end)() // The Transport doesn't give up while it waits for the body
	}
	backendHeaders(request, client.ip, upgrade)

	response, err := askBackend(outgoing)
	if err != nil {
		var tooLarge *customNetHttp.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			return 413, nil
		case body != nil && body.failed.Load(): // What the client sent, as in a script: it isn't the backend's fault
			return 400, nil
		case request.Context().Err() != nil: // The client went away
			panic(customNetHttp.ErrAbortHandler)
		case errors.Is(context.Cause(ctx), errBackendSilent):
			return 504, errBackendSilent
		}
		return 502, err
	}
	defer response.Body.Close()
	watch.touch()

	header := responseWriter.Header()
	if response.StatusCode == customNetHttp.StatusSwitchingProtocols {
		if !upgrade {
			return 502, errors.New("the backend changed the protocol without being asked")
		}
		return relayWebSocket(ctx, cancel, responseWriter, response, watch)
	}
	if response.StatusCode < 200 { // The Transport takes "099", and WriteHeader would panic
		return 502, errors.New("the backend answered with a status that isn't one")
	}
	withoutConnectionHeaders(response.Header)
	for name, values := range response.Header {
		if name == "Content-Security-Policy" && len(header[name]) > 0 { // panelCSP, on the panel's own host: both apply
			values = append(header[name], values...)
		}
		header[name] = values
	}
	if _, typed := header[contentTypeHeader]; !typed {
		header[contentTypeHeader] = nil // Not guessed by the server
	}
	before()
	cgiResponseWriter{ResponseWriter: responseWriter, vary: vary, last: lastAnswer()}.WriteHeader(response.StatusCode)
	if strings.HasPrefix(response.Header.Get(contentTypeHeader), "text/event-stream") {
		defer context.AfterFunc(openStreams, func() { cancel(errTurboStopping) })()
	}
	if err := relay(responseWriter, response.Body, response.ContentLength < 0, watch.touch); err != nil {
		_ = customNetHttp.NewResponseController(responseWriter).Flush()
		panic(customNetHttp.ErrAbortHandler) // Cut, so that it doesn't look complete
	}
	return 0, nil
}

// activity moves the limits of a relayed request each time that something passes. It may be told so by the Transport,
// which reads the body of the request on its own: the response is only touched while forward holds it, as after that
// using it may end the program.
type activity struct {
	timer          *time.Timer
	limit          time.Duration
	last           atomic.Int64
	mutex          sync.Mutex
	responseWriter customNetHttp.ResponseWriter // nil once released
}

func (a *activity) touch() {
	now := monotonicNow()
	if last := a.last.Load(); last != 0 && now-last < int64(time.Second)/4 {
		return
	}
	a.last.Store(now)
	a.timer.Reset(a.limit)
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.responseWriter != nil {
		writeWithin(a.responseWriter, a.limit+2*time.Second) // Later than the 504
	}
}

// endBody ends the read of the body of the request, and with it the connection, over HTTP/1.1 (P7).
func (a *activity) endBody() {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	if a.responseWriter != nil {
		_ = customNetHttp.NewResponseController(a.responseWriter).SetReadDeadline(time.Now())
	}
}

// release has the others leave the response alone from now on.
func (a *activity) release() {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	a.responseWriter = nil
}

type watchedBody struct {
	io.Reader
	watch  *activity
	ended  atomic.Bool
	failed atomic.Bool // It was cut, malformed, or slower than RT or BT
	closed atomic.Bool
}

// end has the read of a body that hasn't ended wait for no more.
func (b *watchedBody) end() {
	if !b.ended.Load() {
		b.watch.endBody()
	}
}

// Close is of the Transport, when it has sent the body or the backend fails: what a read gives then says nothing of the
// client. The body itself is closed by forward, as closing it may wait for the client.
func (b *watchedBody) Close() error {
	b.closed.Store(true)
	return nil
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if n > 0 {
		b.watch.touch()
	}
	if err == io.EOF {
		b.ended.Store(true)
	} else if err != nil && !b.closed.Load() {
		b.failed.Store(true)
	}
	return n, err
}

// relay copies a body, sending each piece at once if flushed says so.
func relay(responseWriter customNetHttp.ResponseWriter, body io.Reader, flushed bool, touch func()) error {
	piece := filePieces.Get().(*filePiece)
	defer filePieces.Put(piece)
	control := customNetHttp.NewResponseController(responseWriter)
	if flushed {
		_ = control.Flush() // The headers, before the first piece
	}
	for {
		size, readErr := body.Read(piece[:])
		if size > 0 {
			touch()
			if _, err := responseWriter.Write(piece[:size]); err != nil {
				return err
			}
			if flushed {
				if err := control.Flush(); err != nil {
					return err
				}
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// relayWebSocket joins both connections until either ends, nothing passes for the time of watch, or Turbo stops.
func relayWebSocket(ctx context.Context, cancel context.CancelCauseFunc, responseWriter customNetHttp.ResponseWriter, response *customNetHttp.Response, watch *activity) (int, error) {
	backend, writable := response.Body.(io.ReadWriteCloser)
	if !writable {
		return 502, errors.New("the backend changed the protocol of a connection that can't be written")
	}
	header := responseWriter.Header()
	for name, values := range response.Header {
		header[name] = values
	}
	responseWriter.WriteHeader(customNetHttp.StatusSwitchingProtocols)
	watch.release() // The connection has no limits of the server any more
	connection, buffered, err := customNetHttp.NewResponseController(responseWriter).Hijack()
	if err != nil {
		return 502, err
	}
	defer connection.Close()
	defer context.AfterFunc(openStreams, func() { cancel(errTurboStopping) })()
	defer context.AfterFunc(ctx, func() { _ = connection.Close(); _ = backend.Close() })()
	// Closed with something unread, a connection is reset, and its other side may lose the last that it was sent: once one
	// of them ends, what comes from the other is still read for a moment.
	closing := sync.OnceFunc(func() { time.AfterFunc(webSocketFarewell, func() { cancel(nil) }) })
	var joined sync.WaitGroup
	join := func(to io.Writer, from io.Reader) {
		piece := filePieces.Get().(*filePiece)
		defer filePieces.Put(piece)
		for written := true; ; {
			size, readErr := from.Read(piece[:])
			if size > 0 && written {
				watch.touch()
				if _, err := to.Write(piece[:size]); err != nil {
					written = false
					closing()
				}
			}
			if readErr != nil {
				break
			}
		}
		_ = closeWrite(to)
		closing()
	}
	early, _ := buffered.Peek(buffered.Reader.Buffered()) // What the client sent after its request may be read already
	// The rest isn't read through buffered: the end of the client's side would end the context, and with it the other
	joined.Go(func() { join(backend, io.MultiReader(bytes.NewReader(early), connection)) })
	joined.Go(func() { join(connection, backend) })
	joined.Wait()
	_ = backend.Close()
	return 0, nil
}

// webSocketFarewell is what the end of one side of a WebSocket waits for that of the other.
const webSocketFarewell = 500 * time.Millisecond

// webSocketAsked reports whether the request asks for a WebSocket, the only change of protocol that is relayed: with
// that of h2c, a client could send the backend requests that Turbo doesn't see. As RFC 6455 has it, it is a GET of
// HTTP/1.1 without a body: one would still be read from the connection once this is handed over, which ends the program.
func webSocketAsked(request *customNetHttp.Request) bool {
	return request.Method == customNetHttp.MethodGet && request.ContentLength == 0 && request.ProtoMajor == 1 && request.ProtoMinor >= 1 && headerHasToken(request.Header["Connection"], "upgrade") && len(request.Header["Upgrade"]) == 1 && strings.EqualFold(request.Header["Upgrade"][0], "websocket")
}

func headerHasToken(values []string, token string) bool {
	for _, value := range values {
		for _, one := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(one), token) {
				return true
			}
		}
	}
	return false
}

// withoutConnectionHeaders removes the headers about the connection, those that Connection names too.
func withoutConnectionHeaders(header customNetHttp.Header) {
	for _, value := range header["Connection"] {
		for _, name := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range cgiHopByHopHeaders {
		header.Del(name)
	}
}

// headersOfAProxy are those that a backend may believe as they are of who is in front of it: with the last two, some take
// another path for the one asked for, which may be covered.
var headersOfAProxy = []string{"Forwarded", "X-Real-Ip", "X-Original-Url", "X-Rewrite-Url"}

// backendHeaders leaves in the request the headers that the backend gets.
func backendHeaders(request *customNetHttp.Request, client string, upgrade bool) {
	header := request.Header
	withoutConnectionHeaders(header)
	withoutPanelCredentials(request)
	header.Del("Expect")
	header.Del("Proxy") // A CGI would take it for HTTP_PROXY (httpoxy)
	previous, proto, host := "", "http", request.Host
	if request.TLS != nil {
		proto = "https"
	}
	if ip, err := netip.ParseAddr(client); err == nil && ip.IsLoopback() { // A proxy in front, on this machine
		if came := strings.Join(header["X-Forwarded-For"], ", "); came != "" {
			previous = came + ", "
		}
		if came := header.Get("X-Forwarded-Proto"); came != "" {
			proto = came
		}
		if came := header.Get("X-Forwarded-Host"); came != "" {
			host = came
		}
	}
	for name := range header {
		if strings.IndexByte(name, '_') != -1 || strings.HasPrefix(name, "X-Forwarded-") || slices.Contains(headersOfAProxy, name) {
			delete(header, name)
		}
	}
	header["X-Forwarded-For"] = []string{previous + client}
	header["X-Forwarded-Proto"] = []string{proto}
	header["X-Forwarded-Host"] = []string{host}
	header.Add("Cdn-Loop", proxyLoopID)
	if _, sent := header["User-Agent"]; !sent {
		header["User-Agent"] = []string{""} // Not Go's
	}
	if upgrade {
		header["Connection"] = []string{"Upgrade"}
		header["Upgrade"] = []string{"websocket"}
	}
}

// backendName is the same for all the ways of writing the address of a backend, which share its BR.
func backendName(address *url.URL) string {
	port := address.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[address.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(address.Hostname()), port)
}

// backendHost is the Host that the backend gets: the visitor's, or its own if it is named by a domain.
func backendHost(address *url.URL, visitors string) string {
	name := address.Hostname()
	if _, err := netip.ParseAddr(name); err == nil || strings.IndexByte(name, '.') == -1 {
		return visitors
	}
	return address.Host
}

// proxyTargetProblem says why the text after "proxy>" can't be the address of a backend, or "".
func proxyTargetProblem(target string) string {
	lower := strings.ToLower(target)
	rest, plain := strings.CutPrefix(lower, "http://")
	if !plain {
		var secure bool
		if rest, secure = strings.CutPrefix(lower, "https://"); !secure {
			return "The backend of a proxy must start with http:// or https://"
		}
	}
	host := rest
	if end := strings.IndexAny(rest, "/?#"); end != -1 {
		host = rest[:end]
	}
	if host == "" {
		return "The target needs a host"
	}
	if strings.ContainsAny(host, "{}@") {
		return "The host of a proxy is written as it is: without keywords, users nor passwords"
	}
	address, err := url.Parse("http://" + host)
	if err != nil || address.Hostname() == "" || strings.HasSuffix(host, ":") {
		return "Invalid host for a proxy"
	}
	if port := address.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return "The port of a proxy goes from 1 to 65535"
		}
	}
	return ""
}

// proxyOfOnePath reports whether every request that source takes would ask the backend for the same path: in other
// servers, a target that ends in "/" takes the source away, and here it is the exact target, as in a redirection. target
// has no scheme.
func proxyOfOnePath(source string, target string) bool {
	path := strings.IndexByte(target, '/')
	return strings.HasSuffix(source, "/") && path != -1 && strings.IndexByte(target[path:], '{') == -1
}

func stopOpenStreams() { endOpenStreams(errTurboStopping) }

// fromTurbo reports whether Turbo sent the request to itself, through a proxy whose backend it is.
func fromTurbo(request *customNetHttp.Request) bool {
	for _, loop := range request.Header["Cdn-Loop"] {
		if strings.Contains(loop, proxyLoopID) {
			return true
		}
	}
	return false
}
