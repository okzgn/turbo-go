package server

// Review of v2.5.5: the time that a request has to arrive (RT), and its answer to be written (WT).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255Server is a server of Turbo, with a client that speaks one protocol with it.
type r255Server struct {
	base   string
	client *http.Client
}

// r255Servers are the HTTP and the HTTPS servers of Turbo, by the protocol that their clients speak.
func r255Servers(t *testing.T) map[string]r255Server {
	t.Helper()
	config := selfSignedTLS(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	secure := newHTTPSServer(config) // As Main builds it
	go secure.Serve(listener)
	t.Cleanup(func() { secure.Close() })
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true} // #nosec G402 -- self-signed test certificate
	t.Cleanup(transport.CloseIdleConnections)
	return map[string]r255Server{
		"HTTP/1": {startServer(t), &http.Client{Timeout: time.Minute}},
		"HTTP/2": {"https://" + listener.Addr().String(), &http.Client{Transport: transport, Timeout: time.Minute}},
	}
}

// r255SlowBody is a body that is sent in pieces, with a pause before each one but the first; then it ends or, with
// stopped, nothing more comes until the client closes it, once it is answered. A piece is longer than the buffer of Go's
// client (4 KiB), which would send several of them at once.
type r255SlowBody struct {
	pieces  []string
	pause   time.Duration
	stopped chan struct{}
	closing sync.Once
	sent    int
}

func (body *r255SlowBody) Close() error {
	if body.stopped != nil {
		body.closing.Do(func() { close(body.stopped) })
	}
	return nil
}

func (body *r255SlowBody) Read(p []byte) (int, error) {
	if len(body.pieces) == 0 {
		if body.stopped != nil {
			<-body.stopped
		}
		return 0, io.EOF
	}
	if body.sent++; body.sent > 1 {
		time.Sleep(body.pause)
	}
	n := copy(p, body.pieces[0])
	body.pieces = body.pieces[1:]
	return n, nil // Every piece fits: they are shorter than what the client reads at once
}

// r255Piece is a piece of a slow body.
var r255Piece = strings.Repeat("x", 8<<10)

// r255Answer is what a request of r255Ask got.
type r255Answer struct {
	what   string // The protocol, and what was asked
	status int
	header http.Header
	body   string
	err    error
	took   time.Duration
}

// r255Request is a request for r255Ask: a POST to path, where {protocol} is http1 or http2, of the body that body gives.
type r255Request struct {
	what, path, contentType, token string
	body                           func() *r255SlowBody
	length                         bool // Its length is said beforehand
}

// r255Ask makes each request with each protocol, all of them at once, and returns the answers.
func r255Ask(servers map[string]r255Server, requests ...r255Request) []r255Answer {
	var group sync.WaitGroup
	answers := make([]r255Answer, len(servers)*len(requests))
	next := 0
	for protocol, server := range servers {
		for _, asked := range requests {
			answer := &answers[next]
			next++
			group.Add(1)
			go func() {
				defer group.Done()
				answer.what = protocol + ", " + asked.what
				body := asked.body()
				request, _ := http.NewRequest("POST", server.base+strings.ReplaceAll(asked.path, "{protocol}", strings.ReplaceAll(strings.ToLower(protocol), "/", "")), body)
				if len(body.pieces) == 0 {
					request.Body = nil // None: a body that turns out empty is sent as one of unknown length
				}
				if asked.length {
					for _, piece := range body.pieces {
						request.ContentLength += int64(len(piece))
					}
					if body.stopped != nil { // What never comes
						request.ContentLength += 1000
					}
				}
				request.Host = "localhost"
				request.Header.Set("Content-Type", asked.contentType)
				if asked.token != "" {
					request.Header.Set(sessionHeaderName, asked.token)
				}
				began := time.Now()
				response, err := server.client.Do(request)
				if err != nil {
					answer.err = err
					return
				}
				defer response.Body.Close()
				text, err := io.ReadAll(response.Body)
				answer.status, answer.header, answer.body, answer.err, answer.took = response.StatusCode, response.Header, string(text), err, time.Since(began)
			}()
		}
	}
	group.Wait()
	return answers
}

// r255Pieces gives a body of n pieces, pause apart.
func r255Pieces(n int, pause time.Duration) func() *r255SlowBody {
	return func() *r255SlowBody {
		body := &r255SlowBody{pause: pause}
		for i := 0; i < n; i++ {
			body.pieces = append(body.pieces, r255Piece)
		}
		return body
	}
}

const r255Boundary = "b0undary"

// r255UploadStart is the start of the body of an upload: the current password, and a file up to its content.
const r255UploadStart = "--" + r255Boundary + "\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nAdmin\r\n" +
	"--" + r255Boundary + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"site/new.txt\"\r\nContent-Type: text/plain\r\n\r\n"

// r255Upload gives the body of an upload of a file of n pieces, pause apart.
func r255Upload(n int, pause time.Duration) func() *r255SlowBody {
	return func() *r255SlowBody {
		body := r255Pieces(n, pause)()
		body.pieces[0] = r255UploadStart + body.pieces[0]
		body.pieces = append(body.pieces, "\r\n--"+r255Boundary+"--\r\n")
		return body
	}
}

// r255TimesSite leaves localhost with a CGI, x.cgi, which tells how many bytes of body it got, and a site for each
// protocol, to upload to it or delete it. It returns the sites directory, the servers and a session of the panel.
func r255TimesSite(t *testing.T) (string, map[string]r255Server, string) {
	t.Helper()
	dir := initForTest(t)
	os.WriteFile(dir+"localhost/@/x.cgi", []byte("x"), 0644)
	if applied, answer := lockedCheck(func() (bool, string) {
		return subdomainContentCheckers["?"](true, map[string]interface{}{"cgi": toolPath("cgiecho")}, false, "localhost", "")
	}); !applied {
		t.Fatal(answer)
	}
	for _, site := range []string{"http1.test", "http2.test"} {
		if applied, answer := addSiteFromPanel(site, ""); !applied {
			t.Fatal(answer)
		}
		os.WriteFile(dir+site+"/@/old.txt", []byte("old"), 0644)
	}
	servers := r255Servers(t)
	return dir, servers, login(t, servers["HTTP/1"].base)
}

// r255Limits sets the time limits RT and WT.
func r255Limits(read, write time.Duration) {
	setTimeLimits(func(limits *customNetHttp.Timeouts) { limits.RT, limits.WT = read, write })
}

const r255FormType = "application/x-www-form-urlencoded"

// M3: WT counted from the headers of a request. Over HTTP/2, it cut the request when it was over, also while its body was
// still arriving, however long RT gave it: an upload to a script, or to the panel, that took longer than WT ended with a
// reset, and nothing had run. Over HTTP/1 the upload to the panel was applied, and its answer never came.
func TestR255_M3_ABodySlowerThanWT(t *testing.T) {
	dir, servers, token := r255TimesSite(t)
	script := r255Request{what: "an upload to a script", path: "/x.cgi", contentType: "application/octet-stream", body: r255Pieces(4, 1100*time.Millisecond), length: true}
	upload := r255Request{what: "an upload to the panel", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token,
		contentType: "multipart/form-data; boundary=" + r255Boundary, body: r255Upload(4, 1100*time.Millisecond), length: true}
	unknown := script
	unknown.what, unknown.length = script.what+", of unknown length", false
	action := r255Request{what: "an action of the panel", path: "/admin:inside:sites", token: token, contentType: r255FormType, body: script.body, length: true}
	for _, read := range []time.Duration{time.Minute, 0} { // With RT at 0, nothing limits a body
		r255Limits(read, 3*time.Second)
		for _, answer := range r255Ask(servers, script, unknown, upload, action) {
			expected := fmt.Sprintf("BODY_BYTES=%d\n", 4*len(r255Piece))
			switch {
			case strings.HasSuffix(answer.what, upload.what):
				expected = "Data uploaded"
			case strings.HasSuffix(answer.what, action.what):
				expected = `"http1.test"`
			}
			if answer.err != nil || answer.status != 200 || !strings.Contains(answer.body, expected) {
				t.Errorf("RT %v: %s, in more than WT: %d %.80q, %v; expected 200 and %q", read, answer.what, answer.status, answer.body, answer.err, expected)
			}
		}
		for _, site := range []string{"http1.test", "http2.test"} {
			if content, _ := os.ReadFile(dir + site + "/@/new.txt"); len(content) != 4*len(r255Piece) || fileExists(dir+site+"/@/old.txt") {
				t.Errorf("RT %v: %s after its upload: a file of %d bytes, and the old one there: %v", read, site, len(content), fileExists(dir+site+"/@/old.txt"))
			}
		}
	}
}

// M3: neither did the errors that Turbo answers with once a slow body has arrived, or the time to wait for it is over: the
// 413 of one that turned out too large, the 503 of a script without a slot, the 400 of one that RT cut.
func TestR255_M3_TheErrorsAfterASlowBody(t *testing.T) {
	_, servers, _ := r255TimesSite(t)
	const pause = 600 * time.Millisecond
	r255Limits(time.Minute, time.Second)
	maxBodySize.Store(20000) // Passed with the third piece
	slow := r255Request{path: "/x.cgi", contentType: "application/octet-stream", body: r255Pieces(4, pause)}
	slow.what = "a body that is too large"
	for _, answer := range r255Ask(servers, slow) {
		if answer.err != nil || answer.status != 413 || !isTemplate(answer.body, "413") {
			t.Errorf("%s: %d %.80q, %v; expected the 413", answer.what, answer.status, answer.body, answer.err)
		}
	}

	// The only slot is taken by another client. A request without a body waits for it longer than WT too
	maxBodySize.Store(1 << 20)
	if applied, answer := setting("CGP", "1"); !applied {
		t.Fatal(answer)
	}
	keys, taken := acquireCGISlot(context.Background(), "192.0.2.1", 0)
	if !taken {
		t.Fatal("no slot to take")
	}
	slow.what, slow.body = "a script without a slot", r255Pieces(3, pause)
	none := r255Request{what: "without a body, a script without a slot", path: "/x.cgi", contentType: r255FormType, body: r255Pieces(0, 0), length: true}
	for _, answer := range r255Ask(servers, slow, none) {
		if answer.err != nil || answer.status != 503 || answer.header.Get("Retry-After") != "2" || !isTemplate(answer.body, "503") {
			t.Errorf("%s: %d %.80q, %v; expected the 503", answer.what, answer.status, answer.body, answer.err)
		}
	}
	releaseCGISlot(keys)

	// RT still limits a body, whatever WT is
	const read = 2 * time.Second
	r255Limits(read, 500*time.Millisecond)
	slow.what = "a body that stops coming"
	slow.body = func() *r255SlowBody {
		return &r255SlowBody{pieces: []string{r255Piece}, stopped: make(chan struct{})}
	}
	for _, answer := range r255Ask(servers, slow) {
		if answer.err != nil || answer.status != 400 || !isTemplate(answer.body, "400") {
			t.Errorf("%s: %d %.80q, %v; expected the 400", answer.what, answer.status, answer.body, answer.err)
		}
		if answer.took < read-500*time.Millisecond || answer.took > read+10*time.Second {
			t.Errorf("%s: answered after %v; expected it when RT (%v) is over", answer.what, answer.took, read)
		}
	}
}

// M3: an action of the panel that took longer than WT was done, and its answer never came: the page said "Network error:
// try again", and the site just deleted was then "not found". With WT below what the check of a password takes, no one
// could sign in, to change it back.
func TestR255_M3_AnActionOfThePanelSlowerThanWT(t *testing.T) {
	dir, servers, token := r255TimesSite(t)
	const work = 1500 * time.Millisecond
	previousRemove, previousSwap, previousKey := siteFolderRemove, beforeUploadSwap, derivePasswordKey
	defer func() {
		siteFolderRemove, beforeUploadSwap, derivePasswordKey = previousRemove, previousSwap, previousKey
	}()
	siteFolderRemove = func(folder string) error { time.Sleep(work); return previousRemove(folder) }
	beforeUploadSwap = func() { time.Sleep(work) }
	derivePasswordKey = func(password string, salt []byte, iterations int, keyLength int) ([]byte, error) {
		time.Sleep(work)
		return previousKey(password, salt, iterations, keyLength)
	}
	r255Limits(time.Minute, 500*time.Millisecond)
	form := func(text string) func() *r255SlowBody {
		return func() *r255SlowBody { return &r255SlowBody{pieces: []string{text}} }
	}
	check := func(answers []r255Answer, status int, expected string) {
		t.Helper()
		for _, answer := range answers {
			if answer.err != nil || answer.status != status || answer.body != expected {
				t.Errorf("%s: %d %.80q, %v; expected %d %q", answer.what, answer.status, answer.body, answer.err, status, expected)
			}
		}
	}
	check(r255Ask(servers, r255Request{what: "a wrong password", path: "/admin:", contentType: r255FormType, body: form("u=Turbo&p=not-this-one"), length: true}), 403, "")
	check(r255Ask(servers, r255Request{what: "an upload", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token,
		contentType: "multipart/form-data; boundary=" + r255Boundary, body: r255Upload(1, 0), length: true}), 200, "Data uploaded")
	check(r255Ask(servers, r255Request{what: "a site deleted", path: "/admin:inside:delSite?s={protocol}.test&d=", token: token, contentType: r255FormType, body: form("b=Admin"), length: true}), 200, "Site deleted")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".test") || strings.HasPrefix(entry.Name(), deletedFolderMark) {
			t.Errorf("%s is still there after its site was deleted", entry.Name())
		}
	}
}

// r255WrittenWithin is a response that notes the limits that it is given to be written.
type r255WrittenWithin struct {
	customNetHttp.ResponseWriter
	limits []string
}

func (response *r255WrittenWithin) SetWriteDeadline(deadline time.Time) error {
	limit := time.Until(deadline)
	switch {
	case deadline.IsZero(): // HTTP/2 would leave a timer to a stream that its client had closed
		response.limits = append(response.limits, "zero")
	case limit > 24*time.Hour:
		response.limits = append(response.limits, "none")
	default:
		response.limits = append(response.limits, limit.Round(time.Minute).String())
	}
	return customNetHttp.NewResponseController(response.ResponseWriter).SetWriteDeadline(deadline)
}

func (response *r255WrittenWithin) Unwrap() customNetHttp.ResponseWriter {
	return response.ResponseWriter
}

// M3: what limits each part of a request: RT and WT while its body arrives, nothing while the panel does what it was
// asked, and WT from when the answer starts, or from when a script does.
func TestR255_M3_WhatLimitsEachPartOfARequest(t *testing.T) {
	r255TimesSite(t)
	limits := make(chan []string, 1)
	handler := serverHandlerFn(false)
	server := &customNetHttp.Server{ConnState: connHandler, Handler: customNetHttp.HandlerFunc(func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		noted := &r255WrittenWithin{ResponseWriter: w}
		defer func() { limits <- noted.limits }()
		handler(noted, r)
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	defer server.Close()
	base := "http://" + listener.Addr().String()
	r255Limits(10*time.Minute, 3*time.Minute)
	token := login(t, base)
	const uploadType = "multipart/form-data; boundary=" + r255Boundary
	check := func(what string, expected string) {
		t.Helper()
		if got := strings.Join(<-limits, ", "); got != expected {
			t.Errorf("%s: %s; expected %s", what, got, expected)
		}
	}
	ask := func(path, contentType, origin, body string) {
		t.Helper()
		request, _ := http.NewRequest("POST", base+path, strings.NewReader(body))
		request.Host = "localhost"
		request.Header.Set("Content-Type", contentType)
		request.Header.Set(sessionHeaderName, token)
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		response, err := (&http.Client{Timeout: time.Minute}).Do(request)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		response.Body.Close()
	}
	check("a login", "13m0s, none, 3m0s")
	ask("/admin:", r255FormType, "http://elsewhere.test", "u=Turbo&p=Admin")
	check("a login from another origin, whose body isn't read", "13m0s, 3m0s")
	ask("/admin:", r255FormType, "", "u=Turbo&p=not-this-one")
	check("a login with a wrong password, answered without a body", "13m0s, none, 3m0s")
	ask("/admin:inside:sites", r255FormType, "", "a=b")
	check("an action", "13m0s, none, 3m0s")
	ask("/admin:inside:sites", r255FormType, "", "a=%")
	check("an action whose body is malformed", "13m0s, none, 3m0s")
	whole := r255Upload(1, 0)()
	ask("/admin:inside:hardUpload?s=http1.test&d=", uploadType, "", strings.Join(whole.pieces, ""))
	check("an upload", "13m0s, none, none, 3m0s") // For the check of its password, and for its files
	ask("/admin:inside:hardUpload?s=http1.test&d=", uploadType, "", strings.Replace(strings.Join(whole.pieces, ""), "Admin", "not-this-one", 1))
	check("an upload with a wrong password", "13m0s, none, 3m0s")
	ask("/x.cgi", "text/plain", "", "abc")
	check("a script", "13m0s, 3m0s, 3m0s") // For its slot (2 s more), and for itself (another 2 s)
	r255Limits(0, 3*time.Minute)
	ask("/admin:inside:sites", r255FormType, "", "a=b")
	check("an action, with RT at 0", "none, none, 3m0s")
	ask("/x.cgi", "text/plain", "", "abc")
	check("a script, with RT at 0", "none, 3m0s, 3m0s")
	r255Limits(10*time.Minute, 0)
	ask("/admin:inside:sites", r255FormType, "", "a=b")
	check("an action, with WT at 0", "") // Nothing to move: HTTP/2 would keep a stream that its client had closed
	ask("/x.cgi", "text/plain", "", "abc")
	check("a script, with WT at 0", "")
}

// M3: the answer of the panel still has WT, though nothing limits what comes before it: a client that doesn't read it
// doesn't keep it.
func TestR255_M3_AnAnswerThatIsNotReadIsCut(t *testing.T) {
	_, servers, token := r255TimesSite(t)
	r255Limits(time.Minute, time.Second)
	client := dialH2(t, strings.TrimPrefix(servers["HTTP/2"].base, "https://"))
	client.frame(4, 0, 0, []byte{0, 4, 0, 0, 0, 0}) // SETTINGS: its streams take nothing (INITIAL_WINDOW_SIZE 0)
	var block bytes.Buffer
	for _, field := range [][2]string{{":method", "POST"}, {":scheme", "https"}, {":path", "/admin:inside:sites"}, {":authority", "localhost"}, {sessionHeaderName, token}} {
		hpackLiteral(&block, field[0], field[1])
	}
	client.frame(1, 0x5, 1, block.Bytes()) // HEADERS, with END_STREAM and END_HEADERS
	began, answered := time.Now(), false
	for {
		header := make([]byte, 9)
		if _, err := io.ReadFull(client.br, header); err != nil {
			t.Fatalf("no reset, after %v (its headers had come: %v): %v", time.Since(began), answered, err)
		}
		payload := make([]byte, int(header[0])<<16|int(header[1])<<8|int(header[2]))
		if _, err := io.ReadFull(client.br, payload); err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint32(header[5:])&0x7fffffff != 1 {
			continue
		}
		if header[3] == 1 {
			answered = true
		}
		if header[3] == 3 { // RST_STREAM
			if !answered || time.Since(began) < 500*time.Millisecond {
				t.Errorf("reset after %v, its headers sent: %v; expected it when WT (1 s) is over, from its start", time.Since(began), answered)
			}
			return
		}
	}
}

// M3: what gives the answers of the panel their time doesn't hide from Go's reader of a body that this one is too large:
// it is answered then, not when the client sends the rest or RT is over, and the connection is closed.
func TestR255_M3_ABodyTooLargeIsAnsweredAtOnce(t *testing.T) {
	_, servers, token := r255TimesSite(t)
	r255Limits(time.Minute, 10*time.Second)
	maxBodySize.Store(loginMaxBodyBytes + 1000)
	chunk := func(text string) string { return fmt.Sprintf("%x\r\n%s\r\n", len(text), text) }
	head := func(path, contentType string) string {
		return "POST " + path + " HTTP/1.1\r\nHost: localhost\r\n" + sessionHeaderName + ": " + token + "\r\nContent-Type: " + contentType + "\r\nTransfer-Encoding: chunked\r\n\r\n"
	}
	for what, sent := range map[string]string{
		"a login":   head("/admin:", r255FormType) + chunk(strings.Repeat("u", loginMaxBodyBytes+1)),
		"an upload": head("/admin:inside:hardUpload?s=http1.test&d=", "multipart/form-data; boundary="+r255Boundary) + chunk(r255UploadStart+strings.Repeat("x", loginMaxBodyBytes+1000+uploadFieldsBeforeFiles+uploadFramingAllowance)),
	} {
		connection, err := net.Dial("tcp", strings.TrimPrefix(servers["HTTP/1"].base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(20 * time.Second)) // Well before RT
		io.WriteString(connection, sent)
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			t.Errorf("%s, too large, its end still to come: %v", what, err)
			continue
		}
		if response.StatusCode != 413 || !response.Close {
			t.Errorf("%s, too large: %d, the connection closed: %v; expected 413, and closed", what, response.StatusCode, response.Close)
		}
	}
}

// B15: an upload that took longer than RT (5 s by default, for the whole of any request) was answered with "Invalid
// parameters", the text of a malformed body: nothing said which setting cut it.
func TestR255_B15_ABodySlowerThanRTSaysSo(t *testing.T) {
	dir, servers, token := r255TimesSite(t)
	r255Limits(time.Second, 10*time.Second)
	started := func(text string) func() *r255SlowBody {
		return func() *r255SlowBody {
			return &r255SlowBody{pieces: []string{text}, stopped: make(chan struct{})}
		}
	}
	const uploadType = "multipart/form-data; boundary=" + r255Boundary
	field := "--" + r255Boundary + "\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n" + r255Piece
	for _, answer := range r255Ask(servers,
		r255Request{what: "an upload, in its files", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token, contentType: uploadType, body: started(r255UploadStart + r255Piece), length: true},
		r255Request{what: "an upload, between two files", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token, contentType: uploadType, body: started(r255UploadStart + r255Piece + "\r\n--" + r255Boundary + "\r\nContent-Disp"), length: true},
		r255Request{what: "an upload, before its password", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token, contentType: uploadType, body: started(field), length: true},
		r255Request{what: "an upload, between two fields before its password", path: "/admin:inside:hardUpload?s={protocol}.test&d=", token: token, contentType: uploadType, body: started(field + "\r\n--" + r255Boundary + "\r\nContent-Disp"), length: true},
		r255Request{what: "another action", path: "/admin:inside:addSite", token: token, contentType: r255FormType, body: started("s=new.test&x=" + r255Piece), length: true},
	) {
		if answer.err != nil || answer.status != 400 || !strings.Contains(answer.body, `"Total request read" (RT, 1s)`) || !strings.Contains(answer.body, "Nothing was changed") {
			t.Errorf("%s, longer than RT: %d %.200q, %v; expected 400, with the name of the limit and its value", answer.what, answer.status, answer.body, answer.err)
		}
	}
	for _, site := range []string{"http1.test", "http2.test"} {
		if content, _ := os.ReadFile(dir + site + "/@/old.txt"); string(content) != "old" || fileExists(dir+site+"/@/new.txt") {
			t.Errorf("%s changed with an upload that didn't arrive whole", site)
		}
	}
	// A malformed one, or one that the client cut, still says what it did
	base := servers["HTTP/1"].base
	if code, answer := hardUploadBody(t, base, token, uploadType, []byte(r255UploadStart+"cut")); code != 400 || answer != "Invalid parameters" {
		t.Errorf("a malformed upload: %d %q", code, answer)
	}
	if code, answer, err := post(base, "/admin:inside:addSite?s=%", token); err != nil || code != 400 || answer != "Invalid parameters" {
		t.Errorf("a malformed parameter: %d %q, %v", code, answer, err)
	}
}

// B15: over HTTP/1, a browser that is still sending finds the connection cut, and not that answer (nor the 413 of files
// that are too large): the page said "Network error: try again". It says which limit it may be, by the name that the
// answer of the server gives it too.
func TestR255_B15_ThePageSaysWhichLimitCutAnUpload(t *testing.T) {
	page, err := fs.ReadFile(embeddedGUI, "turbo.dev/inside/#.html")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(page, []byte("data = new FormData(), data.append('b', password)"))
	if start == -1 {
		t.Fatal("the page no longer uploads files as it did")
	}
	upload := string(page[start:min(start+2000, len(page))])
	for _, expected := range []string{
		"bytes += file.size + 600",
		"if(s === 0 && bytes > generalSettingsDefs['MBB'].value){ s = 413; }",
		"if(s === 0 && parseFloat(generalSettingsDefs['RT'].value)){ e += '. An upload that takes longer than \"Total request read\" (' + generalSettingsDefs['RT'].value + ') is cut",
	} {
		if !strings.Contains(upload, expected) {
			t.Errorf("an upload that is cut: the page doesn't have %q:\n%s", expected, upload)
		}
	}
	if !bytes.Contains(page, []byte(`<a href="/admin:inside:setRT">Total request read</a>`)) {
		t.Error("the page has another name for RT: the texts of an upload that took too long name it (formRejected, and the page)")
	}
}

// I10: the answer of a site that is deleted said only that, also when part of its files couldn't be: the log had it.
func TestR255_I10_ASiteWhoseFilesStay(t *testing.T) {
	dir, servers, token := r255TimesSite(t)
	base := servers["HTTP/1"].base
	previous := siteFolderRemove
	defer func() { siteFolderRemove = previous }()
	var asked string
	siteFolderRemove = func(folder string) error { asked = folder; return errors.New("a file that can't be deleted") }
	remove := func(site string) (int, string) {
		t.Helper()
		code, answer, err := post(base, "/admin:inside:delSite?s="+site+"&d=&b="+url.QueryEscape("Admin"), token)
		if err != nil {
			t.Fatal(err)
		}
		return code, answer
	}
	code, answer := remove("http1.test")
	if code != 200 || !strings.HasPrefix(answer, "Site deleted, but ") || !strings.Contains(answer, asked) || !strings.HasPrefix(asked, dir+deletedFolderMark) {
		t.Errorf("a site whose files couldn't be deleted: %d %q; expected 200, and the folder where they are (%s)", code, answer, asked)
	}
	siteFolderRemove = previous
	// The folder put aside is named after the time, and the first one is still there: on Windows, whose clock moves in
	// steps, a deletion in the same step couldn't put its own aside
	for first := time.Now().UnixNano(); time.Now().UnixNano() == first; {
	}
	if code, answer = remove("http2.test"); code != 200 || answer != "Site deleted" {
		t.Errorf("a site deleted with its files: %d %q", code, answer)
	}
	withReadLock(func() {
		if siteExists("http1.test", "") || siteExists("http2.test", "") {
			t.Error("a site deleted is still there")
		}
	})
}
