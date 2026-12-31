package server

import (
	"context"
	"crypto/rand"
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
var backends = sync.OnceValue(func() *customNetHttp.Transport {
	protocols := new(customNetHttp.Protocols)
	protocols.SetHTTP1(true)
	return &customNetHttp.Transport{
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		DisableCompression:     true,
		Protocols:              protocols,
		MaxIdleConns:           256,
		MaxIdleConnsPerHost:    64,
		IdleConnTimeout:        4 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
})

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

// coveredSpelledOtherwise reports whether path, which the proxy of matched takes, would be of another rewrite, which
// covers a part of its endpoint, if it didn't count what some backends ignore: capitals, a final "/", the dots and
// spaces that end a name, and what follows a ";" in it. Such a request is neither for that rewrite nor for the backend.
// It also reports a ".." followed by ";", which a server that drops what follows takes for "..". Callers hold the
// global lock.
func coveredSpelledOtherwise(path string, matched string, domain string, subdomain string) bool {
	names := strings.Split(path, "/")
	for i, name := range names {
		name, _, _ = strings.Cut(name, ";")
		if strings.TrimRight(name, " ") == ".." {
			return true
		}
		names[i] = strings.TrimRight(name, ". ")
	}
	loose := pathpkg.Clean("/" + strings.Join(names, "/")) // Without its final "/", which rewrite adds too
	_, source := rewrite(loose, domain, subdomain)
	if alike := rewriteLookalikes(loose, source, domain, subdomain); len(alike) > 0 {
		source = alike[0].source
	}
	// One that takes less of the path than the proxy doesn't cover any of it
	return source != "" && source != matched && len(strings.TrimSuffix(lookalikeKey(source), "/")) >= len(strings.TrimSuffix(lookalikeKey(matched), "/"))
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
	most := backendRequests.Load()
	clientMost, networkMost := cgiSlotShares(most)
	clientLine, networkLine := cgiSlotShares(backendLine)
	keys := []slotKey{{address.Host, most, backendLine}, {address.Host + "|" + client.key, clientMost, clientLine}}
	if network := cgiOutputNetworkKey(client.ip); network != "" {
		keys = append(keys, slotKey{address.Host + "|" + network, networkMost, networkLine})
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
	if request.ContentLength != 0 && request.Body != nil && request.Body != customNetHttp.NoBody {
		control := customNetHttp.NewResponseController(responseWriter)
		_ = control.EnableFullDuplex() // The backend may answer before it has the whole body
		body = &watchedBody{ReadCloser: customNetHttp.MaxBytesReader(unwrapped(responseWriter), request.Body, bodyMax), watch: watch}
		outgoing.Body = body
		defer func() {
			if !body.ended.Load() { // The Transport may still wait for it: its read ends now, and the connection with it (P7)
				_ = control.SetReadDeadline(time.Now())
			}
			_ = body.Close()
		}()
	}
	backendHeaders(request, client.ip, upgrade)

	response, err := backends().RoundTrip(outgoing)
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
	cgiResponseWriter{ResponseWriter: responseWriter, vary: vary}.WriteHeader(response.StatusCode)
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

// release has touch leave the response alone from now on.
func (a *activity) release() {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	a.responseWriter = nil
}

type watchedBody struct {
	io.ReadCloser
	watch  *activity
	ended  atomic.Bool
	failed atomic.Bool // It was cut, malformed or slower than RT
	closed atomic.Bool
}

func (b *watchedBody) Close() error {
	b.closed.Store(true) // By the Transport, when the backend fails: what a read gives then says nothing of the client
	return b.ReadCloser.Close()
}

func (b *watchedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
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
	backend, joined := response.Body.(io.ReadWriteCloser)
	if !joined {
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
	ended := make(chan struct{}, 2)
	join := func(to io.Writer, from io.Reader) {
		piece := filePieces.Get().(*filePiece)
		defer filePieces.Put(piece)
		for {
			size, readErr := from.Read(piece[:])
			if size > 0 {
				watch.touch()
				if _, err := to.Write(piece[:size]); err != nil {
					break
				}
			}
			if readErr != nil {
				break
			}
		}
		ended <- struct{}{}
	}
	go join(backend, buffered) // What the client sent after its request may be read already
	go join(connection, backend)
	<-ended
	_ = connection.Close()
	_ = backend.Close()
	<-ended
	return 0, nil
}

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
		if strings.IndexByte(name, '_') != -1 || strings.HasPrefix(name, "X-Forwarded-") || name == "Forwarded" || name == "X-Real-Ip" {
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
