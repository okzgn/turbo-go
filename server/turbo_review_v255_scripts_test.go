package server

// Review of v2.5.5: the answer of a script and what it says of itself. Its Content-Length (M4), the body of a status
// that has none (B26), an answer, or the body of a request, that can't be read back from its temporary file (B25), when
// its headers reach its client (B27), and what is cut of the answers when Turbo has no temporary files (B28).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255Written is an answer as its script writes it.
type r255Written struct {
	status int    // 0: it says none, which is a 200
	length string // The Content-Length that it declares; "", none
	body   int    // The bytes of body that it writes
}

// r255ScriptsSite makes localhost run its .cgi with cgiecho and its .dx with dxecho, and starts the servers of Turbo.
func r255ScriptsSite(t *testing.T) (string, map[string]r255Server) {
	t.Helper()
	dir := initForTest(t)
	for extension, program := range map[string]string{"cgi": toolPath("cgiecho"), "dx": "dx>" + toolPath("dxecho")} {
		if applied, answer := lockedCheck(func() (bool, string) {
			return subdomainContentCheckers["?"](true, map[string]interface{}{extension: program}, false, "localhost", "")
		}); !applied {
			t.Fatal(answer)
		}
		if err := os.WriteFile(dir+"localhost/@/x."+extension, []byte("the script"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { stopPreprocessorModes(time.Second) })
	previous := maxBodySize.Load()
	maxBodySize.Store(5 << 20)
	t.Cleanup(func() { maxBodySize.Store(previous) })
	return dir, r255Servers(t)
}

// r255Script writes a script of a mode (cgi or dx) that answers as written says, and returns what to ask for.
func r255Script(t *testing.T, dir string, mode string, name string, written r255Written) string {
	t.Helper()
	text, path := "the script", "/"+name+"."+mode
	if mode == "cgi" { // The file is the answer
		text = "Content-Type: text/plain\r\n"
		if written.status != 0 {
			text += "Status: " + strconv.Itoa(written.status) + "\r\n"
		}
		if written.length != "" {
			text += "Content-Length: " + written.length + "\r\n"
		}
		text += "\r\n" + strings.Repeat("x", written.body)
		path += "?raw=1"
	} else {
		query := url.Values{"chunks": {"1"}, "size": {strconv.Itoa(written.body)}}
		if written.body == 0 {
			query.Set("chunks", "0")
		}
		if written.status != 0 {
			query.Set("status", strconv.Itoa(written.status))
		}
		if written.length != "" {
			query.Set("header", "Content-Length: "+written.length)
		}
		path += "?" + query.Encode()
	}
	if err := os.WriteFile(dir+"localhost/@/"+name+"."+mode, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

// r255ErrorLines is where the lines of the errors of the CGIs go until the test ends.
func r255ErrorLines(t *testing.T) *syncBuffer {
	t.Helper()
	lines := &syncBuffer{}
	previous := cgiErrorLog.Writer()
	cgiErrorLog.SetOutput(lines)
	t.Cleanup(func() { cgiErrorLog.SetOutput(previous) })
	return lines
}

// r255Get asks a server for a path of localhost. opened is whether it took a new connection.
func r255Get(server r255Server, method string, path string) (response *http.Response, body string, opened bool, err error) {
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(got httptrace.GotConnInfo) { opened = !got.Reused }})
	request, _ := http.NewRequestWithContext(ctx, method, server.base+path, nil)
	request.Host = "localhost"
	if response, err = server.client.Do(request); err != nil {
		return nil, "", opened, err
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	return response, string(text), opened, err
}

// M4: an answer has the bytes that its Content-Length declares, however many more its script writes, and its connection
// goes on. Over HTTP/1 the write that went beyond was refused whole, with what did fit of it: a short answer came empty,
// and a long one without its last piece. Over HTTP/2 the first ones went out, beyond what was declared.
func TestR255_M4_WhatIsDeclaredIsWhatIsSent(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	lines := r255ErrorLines(t)
	answered := map[string]time.Time{}
	for _, method := range []string{"GET", "HEAD"} {
		for i, test := range []struct {
			what    string
			written r255Written
			sent    int
		}{
			{"a byte more", r255Written{length: "10", body: 11}, 10},
			{"a byte more, in many writes", r255Written{length: "100000", body: 100001}, 100000},
			{"many more", r255Written{length: "10", body: 300000}, 10},
			{"a body after declaring none", r255Written{length: "0", body: 5}, 0},
			{"as many", r255Written{length: "10", body: 10}, 10},
			{"none", r255Written{length: "0"}, 0},
			{"a length that no body has", r255Written{length: "99999999999999999999", body: 5}, 5},
		} {
			for _, mode := range []string{"cgi", "dx"} {
				path := r255Script(t, dir, mode, "sent"+strconv.Itoa(i), test.written)
				for protocol, server := range servers {
					what := fmt.Sprintf("%s, %s, %s, %s", protocol, mode, method, test.what)
					idle := time.Since(answered[protocol])
					response, body, opened, err := r255Get(server, method, path)
					answered[protocol] = time.Now()
					if opened && idle < time.Second/2 { // One idle for longer, while the other server was answering, is let go
						t.Errorf("%s: a new connection; expected that the one of the answer before went on", what)
					}
					if err != nil {
						t.Errorf("%s: %d bytes, and %v", what, len(body), err)
						continue
					}
					sent := test.sent
					if method == "HEAD" {
						sent = 0
					}
					if response.StatusCode != 200 || len(body) != sent {
						t.Errorf("%s: %d with %d bytes; expected 200 with %d", what, response.StatusCode, len(body), sent)
					}
					if length := response.Header.Get("Content-Length"); length != test.written.length && len(test.written.length) < 19 {
						t.Errorf("%s: Content-Length %q; expected its script's, %s", what, length, test.written.length)
					}
				}
			}
		}
		if text := lines.String(); method == "GET" && text != "" { // Over HTTP/2 a HEAD ends with its headers, and lets go of its script
			t.Errorf("errors of the CGIs: %q; expected none", text)
		}
	}
}

// r255Client is a client of an output that takes everything.
type r255Client struct {
	header customNetHttp.Header
	status int
	mutex  sync.Mutex
	body   bytes.Buffer
}

func (client *r255Client) Header() customNetHttp.Header { return client.header }
func (client *r255Client) WriteHeader(status int)       { client.status = status }
func (client *r255Client) Write(p []byte) (int, error) {
	client.mutex.Lock()
	defer client.mutex.Unlock()
	return client.body.Write(p)
}

// M4: whatever the pieces that a script writes its answer in, what goes out is its beginning, and every write is taken.
func TestR255_M4_InWhateverPieces(t *testing.T) {
	const text = "0123456789ab"
	for _, status := range []int{200, 204, 304, 404} {
		for declared := -1; declared <= len(text)+1; declared++ {
			for cuts := 0; cuts < 1<<(len(text)-1); cuts += 7 { // A cut after each byte whose bit is set
				client := &r255Client{header: customNetHttp.Header{}}
				output := newCGIOutput(client, "203.0.113.9", nil)
				expected := text
				if declared >= 0 {
					output.Header().Set("Content-Length", strconv.Itoa(declared))
					expected = text[:min(declared, len(text))]
				}
				if status == 204 || status == 304 {
					expected = ""
				}
				output.WriteHeader(status)
				for from, to := 0, 1; to <= len(text); to++ {
					if to == len(text) || cuts&(1<<(to-1)) != 0 {
						if n, err := output.Write([]byte(text[from:to])); n != to-from || err != nil {
							t.Fatalf("%d declaring %d, cut as %b: a write of %d bytes: %d, %v", status, declared, cuts, to-from, n, err)
						}
						from = to
					}
				}
				output.finish()
				if sent := client.body.String(); sent != expected || client.status != status {
					t.Fatalf("%d declaring %d, cut as %b: %d with %q; expected %q", status, declared, cuts, client.status, sent, expected)
				}
			}
		}
	}
	checkCGIOutputsEnded(t)
}

// r255Stream is an answer as it came over HTTP/2.
type r255Stream struct {
	fields map[string]string
	data   int    // Its bytes of body
	end    string // "whole", or how it was cut
}

// r255Streams asks for some paths of localhost over one HTTP/2 connection, all at once, and returns their answers.
func r255Streams(t *testing.T, server r255Server, paths ...string) []*r255Stream {
	t.Helper()
	h := dialH2(t, strings.TrimPrefix(server.base, "https://"))
	decoder := customNetHttp.NewDecoder(4096, nil)
	answers, streams := make([]*r255Stream, len(paths)), map[uint32]*r255Stream{}
	for i, path := range paths {
		var fields bytes.Buffer
		for _, field := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", path}, {":authority", "localhost"}} {
			hpackLiteral(&fields, field[0], field[1])
		}
		answers[i] = &r255Stream{fields: map[string]string{}}
		streams[h.id] = answers[i]
		h.frame(1, 0x5, h.id, fields.Bytes()) // HEADERS, with END_STREAM and END_HEADERS
		h.id += 2
	}
	for left := len(paths); left > 0; {
		header := make([]byte, 9)
		if _, err := io.ReadFull(h.br, header); err != nil {
			t.Fatalf("%d answers haven't ended: %v", left, err)
		}
		payload := make([]byte, int(header[0])<<16|int(header[1])<<8|int(header[2]))
		if _, err := io.ReadFull(h.br, payload); err != nil {
			t.Fatal(err)
		}
		kind, flags := header[3], header[4]
		answer := streams[binary.BigEndian.Uint32(header[5:])&0x7fffffff]
		switch {
		case kind == 4 && flags&1 == 0: // SETTINGS
			h.frame(4, 1, 0, nil)
		case kind == 7: // GOAWAY
			t.Fatalf("the server closes the connection, with %d answers to come", left)
		case answer == nil || answer.end != "":
		case kind == 3: // RST_STREAM
			answer.end = fmt.Sprintf("reset %d", binary.BigEndian.Uint32(payload))
			left--
		case kind == 0 || kind == 1: // DATA, HEADERS
			if kind == 0 {
				answer.data += len(payload)
			} else {
				fields, err := decoder.DecodeFull(payload)
				if err != nil {
					t.Fatal(err)
				}
				for _, field := range fields {
					answer.fields[field.Name] = field.Value
				}
			}
			if flags&1 == 1 {
				answer.end = "whole"
				left--
			}
		}
	}
	return answers
}

// M4: over HTTP/2, no answer that ends well has another length than the one it declares: a client that counts (nghttp2:
// curl, and what is made with it) takes it for a broken server, and closes the connection with every other request that
// it had there. One that is shorter is cut alone.
func TestR255_M4_OneAnswerDoesNotEndTheOthers(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	tests := []struct {
		what    string
		written r255Written
		data    int
		end     string
	}{
		{"longer", r255Written{length: "10", body: 11}, 10, "whole"},
		{"longer than nothing", r255Written{length: "0", body: 5}, 0, "whole"},
		{"as long", r255Written{length: "10", body: 10}, 10, "whole"},
		{"shorter", r255Written{length: "20", body: 10}, 10, "reset 2"},
		{"nothing of what it declares", r255Written{length: "20"}, 0, "reset 2"},
		{"without a length", r255Written{body: 10}, 10, "whole"},
		{"a 204 with a length", r255Written{status: 204, length: "4", body: 4}, 0, "whole"},
		{"a 304 with a length", r255Written{status: 304, length: "4", body: 4}, 0, "whole"},
	}
	for _, mode := range []string{"cgi", "dx"} {
		paths := []string{"/x." + mode + "?sleep=400"} // In progress while the others are answered
		for i, test := range tests {
			paths = append(paths, r255Script(t, dir, mode, "stream"+strconv.Itoa(i), test.written))
		}
		answers := r255Streams(t, servers["HTTP/2"], paths...)
		if slow := answers[0]; slow.end != "whole" || slow.fields[":status"] != "200" || slow.data == 0 {
			t.Errorf("%s, the request in progress: %v, %d bytes, %s", mode, slow.fields, slow.data, slow.end)
		}
		for i, test := range tests {
			answer := answers[i+1]
			length, declared := answer.fields["content-length"]
			if answer.data != test.data || answer.end != test.end {
				t.Errorf("%s, %s: %d bytes, %s; expected %d, %s", mode, test.what, answer.data, answer.end, test.data, test.end)
			}
			if answer.end == "whole" && declared && length != strconv.Itoa(answer.data) {
				t.Errorf("%s, %s: %d bytes, declaring %s", mode, test.what, answer.data, length)
			}
			if test.written.status != 0 && declared {
				t.Errorf("%s, %s: Content-Length %s; expected none", mode, test.what, length)
			}
		}
	}
}

// M4: an answer shorter than what it declares reaches its client as far as it goes, and is seen cut.
func TestR255_M4_AShorterAnswerIsSeenCut(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	for protocol, server := range servers {
		for _, mode := range []string{"cgi", "dx"} {
			what := protocol + ", " + mode
			path := r255Script(t, dir, mode, "shorter", r255Written{length: "20", body: 10})
			if response, body, _, err := r255Get(server, "GET", path); err == nil || response == nil || body != strings.Repeat("x", 10) {
				t.Errorf("%s: %q, %v; expected its 10 bytes, and an error", what, body, err)
			}
			if response, _, _, err := r255Get(server, "HEAD", path); err != nil || response.Header.Get("Content-Length") != "20" {
				t.Errorf("%s, HEAD: %v, %v; expected its headers, as they are", what, response, err)
			}
			if response, _, _, err := r255Get(server, "GET", "/x."+mode); err != nil || response.StatusCode != 200 {
				t.Errorf("%s, the next request: %v, %v", what, response, err)
			}
		}
	}
}

// M4: the log says which script writes another length than the one it declares, once a minute for each one. It said nothing
// of it, or spoke of a copy error without a name, neither when its answer came cut nor when it broke the connection of its
// client.
func TestR255_M4_TheScriptIsInTheLog(t *testing.T) {
	logs := captureLog(t)
	dir, servers := r255ScriptsSite(t)
	tests := []struct {
		name    string
		written r255Written
		method  string
		texts   []string // Of its line; none, no line
	}{
		{"longer", r255Written{length: "10", body: 11}, "GET", []string{"longer than", "declared=10", "written=11"}},
		{"much-longer", r255Written{length: "0", body: 300000}, "GET", []string{"longer than", "declared=0", "written=300000"}},
		{"shorter", r255Written{length: "20", body: 10}, "GET", []string{"shorter than", "declared=20", "written=10"}},
		{"as-long", r255Written{length: "10", body: 10}, "GET", nil},
		{"undeclared", r255Written{body: 10}, "GET", nil},
		{"no-content", r255Written{status: 204, length: "4", body: 5}, "GET", nil},
		{"not-modified", r255Written{status: 304, length: "4", body: 5}, "GET", nil},
		{"head-longer", r255Written{length: "10", body: 11}, "HEAD", nil},
		{"head-shorter", r255Written{length: "20"}, "HEAD", nil},
	}
	for _, mode := range []string{"cgi", "dx"} {
		for _, test := range tests {
			path := r255Script(t, dir, mode, test.name, test.written)
			for range 2 {
				for _, server := range servers {
					r255Get(server, test.method, path)
					if runtime.GOOS == "windows" { // The same script
						r255Get(server, test.method, strings.Replace(path, test.name, strings.ToUpper(test.name), 1))
					}
				}
			}
		}
	}
	for _, mode := range []string{"cgi", "dx"} {
		for _, test := range tests {
			script := "localhost/@/" + test.name + "." + mode
			lines := append(r255Lines(logs, script), r255Lines(logs, "localhost/@/"+strings.ToUpper(test.name)+"."+mode)...)
			if len(test.texts) == 0 {
				if len(lines) > 0 {
					t.Errorf("%s: %q; expected nothing of it", script, lines)
				}
				continue
			}
			if len(lines) != 1 || len(r255Lines(logs, append(test.texts, script, "level=WARN")...)) != 1 {
				t.Errorf("%s: %q; expected one line, with %q", script, lines, test.texts)
			}
		}
	}
}

// B26, and M4: a CGI whose answer takes no more of what it writes goes on to its end. It was killed at its next write: one
// that answered 204 at once, and went on with its work, left it halfway, and who called it saw a good answer.
func TestR255_B26_TheScriptGoesOnToItsEnd(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	lines := r255ErrorLines(t)
	folder := t.TempDir()
	var group sync.WaitGroup
	for protocol, server := range servers {
		for i, test := range []struct {
			what, method string
			status, sent int
			written      r255Written
		}{
			{"204", "GET", 204, 0, r255Written{status: 204, body: 5}},
			{"304", "GET", 304, 0, r255Written{status: 304, body: 5}},
			{"longer than declared", "GET", 200, 10, r255Written{length: "10", body: 11}},
			{"HEAD, longer than declared", "HEAD", 200, 0, r255Written{length: "10", body: 11}},
		} {
			if test.method == "HEAD" && protocol == "HTTP/2" {
				continue // Its answer ends with its headers, and the request with it
			}
			path := r255Script(t, dir, "cgi", "goes"+strconv.Itoa(i), test.written)
			group.Add(1)
			go func() {
				defer group.Done()
				what := protocol + ", " + test.what
				done := filepath.Join(folder, strings.ReplaceAll(protocol, "/", "")+"-"+strconv.Itoa(i))
				response, body, _, err := r255Get(server, test.method, path+"&again=10&done="+url.QueryEscape(done))
				if err != nil || response.StatusCode != test.status || len(body) != test.sent {
					t.Errorf("%s: %d bytes, %v; expected a %d with %d", what, len(body), err, test.status, test.sent)
				}
				if !eventually(5*time.Second, func() bool { _, err := os.Stat(done); return err == nil }) {
					t.Errorf("%s: its script didn't get to its end", what)
				}
			}()
		}
	}
	group.Wait()
	if text := lines.String(); text != "" {
		t.Errorf("errors of the CGIs: %q; expected none", text)
	}
}

// B26: with a status that has no body, what a script writes of one is read and dropped, in both modes, and nothing says
// that there was one; the worker of the mode dx is kept.
func TestR255_B26_AStatusWithoutABody(t *testing.T) {
	_, servers := r255ScriptsSite(t)
	lines := r255ErrorLines(t)
	before := pidAfter(t, servers["HTTP/1"].base)
	for protocol, server := range servers {
		for _, status := range []int{204, 304} {
			for mode, path := range map[string]string{
				"cgi": fmt.Sprintf("/x.cgi?header=Status:%%20%d&header=Content-Length:%%2015", status),
				"dx":  fmt.Sprintf("/x.dx?status=%d&header=Content-Length:%%2015&chunks=3&size=5&pause=20", status),
			} {
				response, body, _, err := r255Get(server, "GET", path)
				if err != nil || response.StatusCode != status || body != "" {
					t.Errorf("%s, %s, %d: %q, %v", protocol, mode, status, body, err)
				} else if length := response.Header.Get("Content-Length"); length != "" {
					t.Errorf("%s, %s, %d: Content-Length %s; expected none", protocol, mode, status, length)
				}
			}
		}
	}
	if after := pidAfter(t, servers["HTTP/1"].base); after != before {
		t.Errorf("the worker after those answers: %s; it was %s", after, before)
	}
	if text := lines.String(); text != "" {
		t.Errorf("errors of the CGIs: %q; expected none", text)
	}
}

// r255TempFiles gives the scripts the temporary files that open makes, until the test ends.
func r255TempFiles(t *testing.T, open func(pattern string) (*os.File, error)) {
	t.Helper()
	previous := cgiTempFile
	cgiTempFile = open
	t.Cleanup(func() { cgiTempFile = previous })
}

// r255Unreadable makes temporary files that can be written and not read, as on a disk that fails.
func r255Unreadable(folder string) func(string) (*os.File, error) {
	var mutex sync.Mutex
	made := 0
	return func(string) (*os.File, error) {
		mutex.Lock()
		defer mutex.Unlock()
		made++
		return os.OpenFile(filepath.Join(folder, "unreadable"+strconv.Itoa(made)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	}
}

// B25: an answer whose temporary file can't be read back is cut there, and the log says why. The rest of it was dropped,
// and it ended as if it were whole, with a 200 that a cache could keep; with a file cut short, it never ended.
func TestR255_B25_AnAnswerThatCantBeReadBackIsCut(t *testing.T) {
	const size = 16 << 20 // More than what a client that doesn't read takes meanwhile
	_, servers := r255ScriptsSite(t)
	withCGIOutputLimits(t, cgiOutputLimitSet{memory: 64 << 10, budget: 64 << 20, fileMax: 256 << 20, fileBudget: 1 << 30})
	var mutex sync.Mutex
	var files []*os.File
	noted := func(pattern string) (*os.File, error) {
		file, err := openCGITempFile(pattern)
		if err == nil {
			mutex.Lock()
			files = append(files, file)
			mutex.Unlock()
		}
		return file, err
	}
	for what, open := range map[string]func(string) (*os.File, error){"a file that can't be read": r255Unreadable(t.TempDir()), "a file cut short": noted} {
		lines := r255ErrorLines(t)
		r255TempFiles(t, open)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		answers := map[string]*http.Response{}
		for protocol, server := range servers {
			for mode, path := range map[string]string{"cgi": "/x.cgi?big=" + strconv.Itoa(size), "dx": "/x.dx?chunks=16&size=" + strconv.Itoa(size/16)} {
				request, _ := http.NewRequestWithContext(ctx, "GET", server.base+path, nil)
				request.Host = "localhost"
				response, err := server.client.Do(request)
				if err != nil {
					t.Errorf("%s, %s, %s: %v", what, protocol, mode, err)
					continue
				}
				defer response.Body.Close()
				answers[protocol+", "+mode] = response
			}
		}
		if !eventually(10*time.Second, func() bool { return cgiSlotsRunning() == 0 }) {
			t.Errorf("%s: the scripts go on", what)
		}
		mutex.Lock()
		for _, file := range files { // The answers are written, and most of each one waits there
			if info, err := file.Stat(); err == nil {
				_ = file.Truncate(info.Size() / 3)
			}
		}
		mutex.Unlock()
		var group sync.WaitGroup
		for which, response := range answers {
			group.Add(1)
			go func() {
				defer group.Done()
				got, err := io.Copy(io.Discard, response.Body)
				if got >= size || err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("%s, %s: %d bytes of %d, %v; expected that it was seen cut", what, which, got, size, err)
				}
			}()
		}
		group.Wait()
		cancel()
		if text := lines.String(); strings.Count(text, "Can't read the temporary file of the output of a CGI") != len(answers) {
			t.Errorf("%s: the errors of the CGIs: %q; expected the reason of each of the %d", what, text, len(answers))
		}
	}
	checkCGIOutputsEnded(t)
}

// B25: a script never takes a part of the body of its request for the whole of it, when the temporary file of that body
// can't be read to its end: it is ended, and its client gets a 500, or sees the answer that had started cut. A CGI saw its
// input end, with the CONTENT_LENGTH of the whole, and answered as if it had it.
func TestR255_B25_AScriptDoesNotTakeAPartOfABodyForAllOfIt(t *testing.T) {
	const size = 2 << 20 // More than what is kept in memory
	_, servers := r255ScriptsSite(t)
	unreadable, marks := r255Unreadable(t.TempDir()), t.TempDir()
	mark := func(name string) string {
		return "whole=" + url.QueryEscape(filepath.ToSlash(marks)+"/"+strings.ReplaceAll(name, " ", "-")) + "{protocol}"
	}
	cutShort := func(pattern string) (*os.File, error) { // Once all of the body is there, while its script sleeps
		file, err := openCGITempFile(pattern)
		if err == nil {
			go func() {
				eventually(5*time.Second, func() bool { info, err := file.Stat(); return err != nil || info.Size() == size })
				_ = file.Truncate(100 << 10)
			}()
		}
		return file, err
	}
	for what, open := range map[string]func(string) (*os.File, error){"unreadable": unreadable, "cut short": cutShort} {
		lines := r255ErrorLines(t)
		r255TempFiles(t, open)
		requests := []r255Request{
			{what: "a CGI", path: "/x.cgi?sleep=500&" + mark(what), body: r255Pieces(size/len(r255Piece), 0), length: true},
			{what: "a CGI whose answer has started", path: "/x.cgi?early=1&sleep=500&" + mark(what+" early"), body: r255Pieces(size/len(r255Piece), 0), length: true},
		}
		if what == "unreadable" { // A worker gets a body at once: it would be before the file was cut
			requests = append(requests, r255Request{what: "a worker", path: "/x.dx?echo=body", body: r255Pieces(size/len(r255Piece), 0), length: true})
		}
		for _, answer := range r255Ask(servers, requests...) {
			switch started := strings.HasSuffix(answer.what, "started"); {
			case started && answer.err == nil && answer.status != 500: // Its first line may not have gone out yet
				t.Errorf("%s, %s: %d %.200q; expected that it was seen cut", what, answer.what, answer.status, answer.body)
			case !started && (answer.err != nil || answer.status != 500 || !isTemplate(answer.body, "500")):
				t.Errorf("%s, %s: %d %.200q, %v; expected a 500", what, answer.what, answer.status, answer.body, answer.err)
			}
		}
		if text := lines.String(); strings.Count(text, "the body of the request") != 4 {
			t.Errorf("%s: the errors of the CGIs: %q; expected the reason of each one", what, text)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if left, _ := os.ReadDir(marks); len(left) > 0 {
		t.Errorf("%d scripts took what they got for the whole body: %v", len(left), left)
	}
}

// B25: a CGI that doesn't read the body of its request, or not all of it, goes on as it was.
func TestR255_B25_ABodyThatIsNotRead(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	lines := r255ErrorLines(t)
	path := r255Script(t, dir, "cgi", "unread", r255Written{body: 10})
	done := filepath.ToSlash(t.TempDir()) + "/"
	for _, answer := range r255Ask(servers, r255Request{what: "a body that no one reads", path: path + "&again=10&done=" + url.QueryEscape(done) + "{protocol}", body: r255Pieces(256, 0), length: true}) {
		if answer.err != nil || answer.status != 200 || answer.body != strings.Repeat("x", 10)+strings.Repeat("again\n", 10) {
			t.Errorf("%s: %d %q, %v", answer.what, answer.status, answer.body, answer.err)
		}
	}
	if left, _ := os.ReadDir(done); len(left) != 2 {
		t.Errorf("%d scripts got to their end; expected 2", len(left))
	}
	if text := lines.String(); text != "" {
		t.Errorf("errors of the CGIs: %q; expected none", text)
	}
}

// r255ManyScripts lets the scripts of a test run at the same time, however few processors there are.
func r255ManyScripts(t *testing.T) {
	t.Helper()
	previous := cgiProcesses.Load()
	cgiProcesses.Store(100)
	t.Cleanup(func() { cgiProcesses.Store(previous) })
}

// B27: the headers of a script that goes on, and has nothing of its body yet, reach its client, which waits for it. They
// went out with the first byte of the body: the open event of an EventSource, or the answer of a fetch(), waited for the
// first data, and a client that gives an answer some time to start could give up.
func TestR255_B27_TheHeadersGoAheadOfTheBody(t *testing.T) {
	const silence = 1500 * time.Millisecond // Of the script, between its headers and its body
	r255ManyScripts(t)
	dir, servers := r255ScriptsSite(t)
	then := fmt.Sprintf("&again=1&every=%d", silence.Milliseconds())
	var group sync.WaitGroup
	for protocol, server := range servers {
		for _, test := range []struct {
			what, path string
			status     int
			length     int64
			body       string
		}{
			{"a CGI", r255Script(t, dir, "cgi", "silent", r255Written{}) + then, 200, -1, "again\n"},
			{"a CGI that declares a length", r255Script(t, dir, "cgi", "silent-length", r255Written{length: "6"}) + then, 200, 6, "again\n"},
			{"a CGI that answers an error", r255Script(t, dir, "cgi", "silent-error", r255Written{status: 500}) + then, 500, -1, "again\n"},
			{"a worker", fmt.Sprintf("/x.dx?chunks=1&size=6&hold=%d", silence.Milliseconds()), 200, -1, "xxxxxx"},
		} {
			group.Add(1)
			go func() {
				defer group.Done()
				what := protocol + ", " + test.what
				var response *http.Response
				var body []byte
				var err error
				for try, ahead := 1, time.Duration(0); ahead < silence/2; try++ { // Again: a machine that stops for as long as the silence gives both at once
					if try > 3 {
						t.Errorf("%s: its headers came %v before the end of its body, and its script wrote them %v before", what, ahead, silence)
						break
					}
					request, _ := http.NewRequest("GET", server.base+test.path, nil)
					request.Host = "localhost"
					if response, err = server.client.Do(request); err != nil {
						t.Errorf("%s: %v", what, err)
						return
					}
					headers := time.Now()
					body, err = io.ReadAll(response.Body)
					ahead = time.Since(headers)
					response.Body.Close()
				}
				if err != nil || response.StatusCode != test.status || response.ContentLength != test.length || string(body) != test.body {
					t.Errorf("%s: %d, length %d, %q, %v; expected %d, %d, %q", what, response.StatusCode, response.ContentLength, body, err, test.status, test.length, test.body)
				}
			}()
		}
	}
	group.Wait()
}

// B27: an answer that is its headers alone, or that sends its client elsewhere, goes out when its script ends, as it did.
// Its client leaves with them, and a script ends when its client goes away: one that answers at once and goes on with its
// work would be ended halfway.
func TestR255_B27_AnAnswerWithoutABodyWaitsForItsScript(t *testing.T) {
	r255ManyScripts(t)
	dir, servers := r255ScriptsSite(t)
	lines := r255ErrorLines(t)
	marks := t.TempDir()
	var group sync.WaitGroup
	for protocol, server := range servers {
		for i, test := range []struct {
			what, method, headers string
			status                int
		}{
			{"204", "POST", "Status: 204\r\nContent-Type: text/plain\r\n", 204},
			{"304", "GET", "Status: 304\r\nContent-Type: text/plain\r\n", 304},
			{"a length of 0", "POST", "Status: 202\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n", 202},
			{"a redirect", "POST", "Status: 303\r\nContent-Type: text/html\r\nLocation: /elsewhere\r\n", 303},
			{"HEAD", "HEAD", "Content-Type: text/plain\r\n", 200},
		} {
			script := "headers" + strconv.Itoa(i) + ".cgi"
			if err := os.WriteFile(dir+"localhost/@/"+script, []byte(test.headers+"\r\n"), 0644); err != nil {
				t.Fatal(err)
			}
			group.Add(1)
			go func() {
				defer group.Done()
				what := protocol + ", " + test.what
				done := filepath.Join(marks, strings.ReplaceAll(protocol, "/", "")+"-"+strconv.Itoa(i))
				request, _ := http.NewRequest(test.method, server.base+"/"+script+"?raw=1&after=1000&done="+url.QueryEscape(done), nil)
				request.Host = "localhost"
				transport, ok := server.client.Transport.(*http.Transport) // One of its own: its connection closes with it
				if !ok {
					transport = http.DefaultTransport.(*http.Transport)
				}
				transport = transport.Clone()
				response, err := transport.RoundTrip(request)
				if err != nil {
					t.Errorf("%s: %v", what, err)
					return
				}
				response.Body.Close() // It has what it asked for, and leaves
				transport.CloseIdleConnections()
				if response.StatusCode != test.status {
					t.Errorf("%s: %d; expected %d", what, response.StatusCode, test.status)
				}
				if !eventually(4*time.Second, func() bool { _, err := os.Stat(done); return err == nil }) {
					t.Errorf("%s: its script didn't get to its end", what)
				}
			}()
		}
	}
	group.Wait()
	if text := lines.String(); text != "" {
		t.Errorf("errors of the CGIs: %q; expected none", text)
	}
}

// B27: when a script doesn't say the type of its answer, the server does, by the first bytes of its body: the headers wait
// for them, as they did.
func TestR255_B27_TheTypeThatTheBodyTells(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	if err := os.WriteFile(dir+"localhost/@/untyped.cgi", []byte("Status: 200\r\n\r\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for protocol, server := range servers {
		response, body, _, err := r255Get(server, "GET", "/untyped.cgi?raw=1&again=1&every=600")
		if err != nil || body != "again\n" || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Errorf("%s: %v, %q, %v; expected the type of its body", protocol, response, body, err)
		}
	}
}

// B27: an answer cut before its body (its script ran out of time) doesn't look whole to its client. Over HTTP/1.0 nothing
// would tell it, with the headers there: none of it goes out, as before.
func TestR255_B27_CutBeforeItsBody(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	r255ErrorLines(t)
	setTimeLimits(func(limits *customNetHttp.Timeouts) { limits.WT = time.Second })
	path := r255Script(t, dir, "cgi", "cut", r255Written{}) + "&after=8000"
	for protocol, server := range servers {
		if response, body, _, err := r255Get(server, "GET", path); err == nil {
			t.Errorf("%s: %v, %q; expected an error", protocol, response, body)
		}
	}
	connection, err := net.Dial("tcp", strings.TrimPrefix(servers["HTTP/1"].base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(connection, "GET %s HTTP/1.0\r\nHost: localhost\r\n\r\n", path)
	if answer, err := io.ReadAll(connection); len(answer) > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("HTTP/1.0: %q, %v; expected the connection closed, and nothing of the answer", answer, err)
	}
}

// B27: only what a script that goes on has written is flushed. One that ends soon after its headers goes out whole, with
// its length; one that is silent after them has them flushed once, and then all that it writes at once.
func TestR255_B27_OnlyAScriptThatGoesOnIsFlushed(t *testing.T) {
	answer := func() (*flushRecorder, *cgiOutput) {
		client := &flushRecorder{header: customNetHttp.Header{"Content-Type": {"text/event-stream"}}}
		output := newCGIOutput(client, "192.0.2.49", nil)
		output.ahead = true
		output.WriteHeader(200)
		return client, output
	}
	client, output := answer()
	if err := output.finish(); err != nil { // It ends at once
		t.Error(err)
	}
	time.Sleep(3 * cgiQuietFlushDelay)
	if flushed := client.flushes(); len(flushed) != 0 {
		t.Errorf("a script that ended at once: flushes %q; expected none", flushed)
	}
	client, output = answer()
	t.Cleanup(func() { output.finish() })
	eventually(3*time.Second, func() bool { return len(client.flushes()) > 0 })
	time.Sleep(3 * cgiQuietFlushDelay)
	if flushed := client.flushes(); len(flushed) != 1 || flushed[0] != "" {
		t.Fatalf("a script that is silent after its headers: flushes %q; expected one, of them alone", flushed)
	}
	if _, err := output.Write([]byte("data: 1\n\n")); err != nil {
		t.Fatal(err)
	}
	if !eventually(3*time.Second, func() bool { flushed := client.flushes(); return len(flushed) == 2 && flushed[1] == "data: 1\n\n" }) {
		t.Errorf("what it writes then: flushes %q; expected it flushed at once", client.flushes())
	}
	output.finish()
	checkCGIOutputsEnded(t)
}

// r255NoFiles are the ways in which Turbo has no temporary files: none can be made (its temporary folder isn't there), or
// none can be written (it is full).
func r255NoFiles(t *testing.T) map[string]func(string) (*os.File, error) {
	t.Helper()
	full := filepath.Join(t.TempDir(), "full")
	if err := os.WriteFile(full, nil, 0600); err != nil {
		t.Fatal(err)
	}
	return map[string]func(string) (*os.File, error){
		"none can be made":    func(string) (*os.File, error) { return nil, errors.New("no temporary folder") },
		"none can be written": func(string) (*os.File, error) { return os.Open(full) }, // To read it
	}
}

// r255Slots lets n scripts run at the same time, until the test ends. After r255ScriptsSite, which sets every setting to
// its default.
func r255Slots(t *testing.T, n int64) {
	t.Helper()
	previous := cgiProcesses.Load()
	cgiProcesses.Store(n)
	t.Cleanup(func() { cgiProcesses.Store(previous) })
}

// r255Large is what to ask a script of a mode for an answer of 16 MiB: more than what goes out to a client that doesn't
// read it.
func r255Large(mode string) string {
	if mode == "dx" {
		return "/x.dx?chunks=16&size=1048576"
	}
	return "/x.cgi?big=16777216"
}

// B28: without temporary files (the temporary folder is full, or isn't there), a script waits for its client from the
// first megabyte on, whatever that client does: its answers go on while there are slots for all. Those beyond a quarter of
// the slots were cut, however fast their client read and though the other slots were free.
func TestR255_B28_WithoutTemporaryFilesNoAnswerIsCut(t *testing.T) {
	_, servers := r255ScriptsSite(t)
	r255Slots(t, 16) // Four CGIs of a client may wait for it when it is over its limits
	withWT(t, time.Minute)
	for what, open := range r255NoFiles(t) {
		lines := r255ErrorLines(t)
		r255TempFiles(t, open)
		answers := map[string]*http.Response{}
		for protocol, server := range servers {
			for _, mode := range []string{"cgi", "dx"} {
				for i := range 2 {
					request, _ := http.NewRequest("GET", server.base+r255Large(mode), nil)
					request.Host = "localhost"
					response, err := server.client.Do(request)
					if err != nil {
						t.Fatalf("%s, %s, %s: %v", what, protocol, mode, err)
					}
					defer response.Body.Close()
					answers[fmt.Sprintf("%s, %s, %d", protocol, mode, i+1)] = response
				}
			}
		}
		if !eventually(10*time.Second, func() bool { return shareOf("127.0.0.1").waiting == 8 }) { // It has read nothing of them
			t.Errorf("%s: %d scripts wait for their client; expected the 8 of its answers", what, shareOf("127.0.0.1").waiting)
		}
		var group sync.WaitGroup
		for which, response := range answers {
			group.Add(1)
			go func() {
				defer group.Done()
				if got, err := io.Copy(io.Discard, response.Body); got != 16<<20 || err != nil {
					t.Errorf("%s, %s: %d bytes, and %v; expected its 16 MiB", what, which, got, err)
				}
			}()
		}
		group.Wait()
		if text := lines.String(); strings.Count(text, "\n") != 8 || strings.Count(text, ", which waits for its client without") != 8 {
			t.Errorf("%s: the errors of the CGIs: %q; expected that of the temporary file of each answer, and nothing else", what, text)
		}
		checkCGIOutputsEnded(t)
	}
}

// r255Unread is a request whose client reads nothing of its answer until rest.
type r255Unread struct {
	net.Conn
}

// r255AskUnread asks the server at base for path of localhost, and reads nothing.
func r255AskUnread(t *testing.T, base string, path string) r255Unread {
	t.Helper()
	connection, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	fmt.Fprintf(connection, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", path)
	return r255Unread{connection}
}

// rest reads the answer to its end, and returns how many bytes of body it had.
func (unread r255Unread) rest() (int64, error) {
	_ = unread.SetDeadline(time.Now().Add(30 * time.Second))
	response, err := http.ReadResponse(bufio.NewReader(unread), nil)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return io.Copy(io.Discard, response.Body)
}

// B28: without temporary files, a client that doesn't read can't keep every slot: a request that waits for one gets that
// of the answer that has waited the longest, of a client with more of them than its share, which is cut. The log says why
// in both modes: it blamed the client, and said nothing of a worker's answer. That answer isn't always the first one: some
// systems (the CI's Windows) take a bit more of one that no one reads, now and then, and it waits since then.
func TestR255_B28_ARequestGetsItsSlot(t *testing.T) {
	_, servers := r255ScriptsSite(t)
	r255Slots(t, 4) // One CGI of each client may wait for it, whoever needs its slot
	withWT(t, time.Minute)
	other, _ := startServerAs(t, func() net.IP { return net.ParseIP("127.0.0.2") })
	base := servers["HTTP/1"].base
	r255TempFiles(t, r255NoFiles(t)["none can be made"])
	for _, mode := range []string{"cgi", "dx"} {
		lines := r255ErrorLines(t)
		const reason = "cut for a request that needed its slot"
		expect := func(when string, waiting int64, cut int) {
			t.Helper()
			if !eventually(5*time.Second, func() bool {
				return shareOf("127.0.0.1").waiting == waiting && strings.Count(lines.String(), reason) == cut
			}) {
				t.Errorf("%s, %s: %d answers wait for their client, and %q; expected %d, and %d cut", mode, when, shareOf("127.0.0.1").waiting, lines.String(), waiting, cut)
			}
		}
		page := func(when string, base string) {
			t.Helper()
			if response, _, err := rawGet(base, "localhost", "/x."+mode); err != nil || response.StatusCode != 200 {
				t.Errorf("%s, %s: %v, %v; expected a 200", mode, when, response, err)
			}
		}
		var answers []r255Unread
		// Which answer is each one, and those that were cut
		number, cut := map[*cgiOutput]int{}, map[int]bool{}
		// One after the other: each has waited longer than the next ones, unless its system takes more of it
		large := func() {
			t.Helper()
			before := r255Waits()
			answers = append(answers, r255AskUnread(t, base, r255Large(mode)))
			if !r255Stalled(len(before) + 1) {
				t.Fatalf("%s: a large answer that its client doesn't read doesn't wait for it", mode)
			}
			for output := range r255Waits() {
				if _, there := before[output]; !there {
					number[output] = len(answers)
				}
			}
		}
		needsOne := func(when string, base string) { // A request while every slot is taken
			t.Helper()
			before := r255Waits()
			page(when, base)
			after := r255Waits()
			for output, since := range before {
				if _, there := after[output]; there {
					continue
				}
				cut[number[output]] = true
				for other, longer := range after {
					if longer != 0 && longer < since { // 0: its client takes some of it right now
						t.Errorf("%s, %s: the answer %d is cut, and the %d has waited %v longer", mode, when, number[output], number[other], time.Duration(since-longer))
					}
				}
			}
		}
		for range 4 {
			large()
		}
		time.Sleep(2 * cgiSlotPatience)
		expect("every slot taken, and no one needs one", 4, 0)
		needsOne("another client", other)
		expect("after its request", 3, 1)
		page("another client, with a slot free", other)
		expect("after its second request", 3, 1)
		large()
		needsOne("the same client, as those behind a proxy", base)
		expect("after its request", 3, 2)
		if len(number) != 5 || len(cut) != 2 {
			t.Errorf("%s: %d answers waited, and %v were cut; expected 5, and 2 of them", mode, len(number), cut)
		}
		for i, answer := range answers {
			got, err := answer.rest()
			if cut[i+1] && (err == nil || got >= 16<<20) {
				t.Errorf("%s, the answer %d: %d bytes, %v; expected that it was seen cut", mode, i+1, got, err)
			} else if !cut[i+1] && (err != nil || got != 16<<20) {
				t.Errorf("%s, the answer %d: %d bytes, %v; expected its 16 MiB", mode, i+1, got, err)
			}
		}
		if text := lines.String(); strings.Count(text, mode+": copy error: "+reason) != 2 || strings.Count(text, "copy error") != 2 {
			t.Errorf("%s: the errors of the CGIs: %q; expected the reason of the 2 that were cut", mode, text)
		}
		checkCGIOutputsEnded(t)
	}
}

// B28: a request that found nothing to cut gets a slot as soon as there is: the scripts that had them all start to wait for
// their client while it waits.
func TestR255_B28_ARequestGoesOnLooking(t *testing.T) {
	_, servers := r255ScriptsSite(t)
	r255Slots(t, 4)
	withWT(t, time.Minute)
	other, _ := startServerAs(t, func() net.IP { return net.ParseIP("127.0.0.2") })
	r255ErrorLines(t)
	r255TempFiles(t, r255NoFiles(t)["none can be made"])
	for range 4 {
		r255AskUnread(t, servers["HTTP/1"].base, r255Large("dx")+"&sleep=450")
	}
	if !eventually(5*time.Second, func() bool { return cgiSlotsRunning() == 4 }) {
		t.Fatal("the scripts of the first client don't have every slot")
	}
	if response, _, err := rawGet(other, "localhost", "/x.dx"); err != nil || response.StatusCode != 200 {
		t.Errorf("another client: %v, %v; expected a 200", response, err)
	}
}

// B28: with temporary files, an answer that would wait beyond the share of its client is cut at once, as it was, and the
// log says so of a worker's too.
func TestR255_B28_TheLogOfAWorkersAnswerThatWasCut(t *testing.T) {
	_, servers := r255ScriptsSite(t)
	r255Slots(t, 4)
	withWT(t, time.Minute)
	withCGIOutputLimits(t, cgiOutputLimitSet{memory: 64 << 10, budget: 64 << 20, fileMax: 256 << 10, fileBudget: 1 << 30})
	lines := r255ErrorLines(t)
	whole := r255AskUnread(t, servers["HTTP/1"].base, r255Large("dx"))
	if !eventually(10*time.Second, func() bool { return shareOf("127.0.0.1").waiting == 1 }) {
		t.Fatal("a large answer that its client doesn't read doesn't wait for it")
	}
	if got, err := r255AskUnread(t, servers["HTTP/1"].base, r255Large("dx")).rest(); err == nil {
		t.Errorf("a second one: %d bytes, whole; expected it cut", got)
	}
	if got, err := whole.rest(); err != nil || got != 16<<20 {
		t.Errorf("the first one: %d bytes, %v; expected its 16 MiB", got, err)
	}
	if text := lines.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "dx: copy error: "+errCGIOutputWaitLimit.Error()) {
		t.Errorf("the errors of the CGIs: %q; expected the reason of the one that was cut", text)
	}
	if kind := aggregatedLogKind("dx: copy error: " + errCGIOutputSlotNeeded.Error()); kind == aggregatedLogKind("dx: copy error: "+errCGIOutputWaitLimit.Error()) {
		t.Errorf("the log groups both reasons as %q: it would write only one of them within a minute", kind)
	}
	checkCGIOutputsEnded(t)
}

// r255Waits is since when each answer without a temporary file waits for its client to take some of it: 0, it doesn't.
func r255Waits() map[*cgiOutput]int64 {
	cgiOutputSharesMutex.Lock()
	defer cgiOutputSharesMutex.Unlock()
	waits := map[*cgiOutput]int64{}
	for output := range cgiOutputsWithoutFile {
		waits[output] = output.waitsSince.Load()
	}
	return waits
}

// r255Stalled waits until n CGIs without a temporary file wait for their clients, which take nothing more: the buffers of
// their connections, which take the first part of an answer that no one reads, are full.
func r255Stalled(n int) bool {
	return eventually(10*time.Second, func() bool {
		before := r255Waits()
		time.Sleep(100 * time.Millisecond)
		for _, since := range before {
			if since == 0 {
				return false
			}
		}
		return len(before) == n && maps.Equal(before, r255Waits())
	})
}

// r255Blocked is an answer without a temporary file whose CGI writes until stop, and whose client takes a piece for each
// token of takes.
type r255Blocked struct {
	output *cgiOutput
	takes  chan struct{}
	stop   atomic.Bool
	ended  chan struct{} // Closed once its CGI writes no more, because of err
	err    error
	killed atomic.Bool // Its CGI was ended, with what it started
}

// r255BlockedAnswers returns how to start one of them for the client at ip, whose CGI writes pieces of those sizes first,
// and of 16 KiB, which is all that waits in memory, then; how to wait until its CGI waits since later than since, and
// how to check that the next answer cut for a request that needs a slot is the expected one, or none.
func r255BlockedAnswers(t *testing.T) (start func(ip string, sizes ...int) *r255Blocked, waits func(answer *r255Blocked, since int64), cut func(when string, expected *r255Blocked)) {
	t.Helper()
	withCGIOutputLimits(t, cgiOutputLimitSet{memory: 16 << 10, budget: 64 << 20, fileMax: 1 << 20, fileBudget: 1 << 30})
	r255TempFiles(t, r255NoFiles(t)["none can be made"])
	r255ErrorLines(t)
	var all []*r255Blocked
	t.Cleanup(func() {
		for _, answer := range all { // Those left, whole
			answer.stop.Store(true)
			close(answer.takes)
		}
		for _, answer := range all {
			<-answer.ended
			answer.output.finish()
		}
		checkCGIOutputsEnded(t)
		if left := len(cgiOutputsWithoutFile); left != 0 {
			t.Errorf("%d answers kept among those that wait; expected none", left)
		}
	})
	waits = func(answer *r255Blocked, since int64) {
		t.Helper()
		if !eventually(5*time.Second, func() bool { return answer.output.waitsSince.Load() > since }) {
			t.Fatal("a CGI doesn't wait for its client")
		}
		time.Sleep(50 * time.Millisecond) // So that the next wait starts later, by any clock
	}
	start = func(ip string, sizes ...int) *r255Blocked {
		t.Helper()
		answer := &r255Blocked{takes: make(chan struct{}), ended: make(chan struct{})}
		answer.output = newCGIOutput(&tokenClientWriter{header: customNetHttp.Header{}, gate: answer.takes}, ip, func() { answer.killed.Store(true) })
		all = append(all, answer)
		go func() {
			defer close(answer.ended)
			for i := 0; answer.err == nil && !answer.stop.Load(); i++ {
				size := 16 << 10
				if i < len(sizes) {
					size = sizes[i]
				}
				_, answer.err = answer.output.Write(make([]byte, size))
			}
		}()
		waits(answer, 0)
		return answer
	}
	cut = func(when string, expected *r255Blocked) {
		t.Helper()
		got := cutOutputForSlot()
		if expected == nil {
			if got != nil {
				t.Errorf("%s: an answer of %s is cut; expected none", when, got.client)
			}
			return
		}
		if got != expected.output {
			t.Fatalf("%s: another answer is cut, or none", when)
		}
		select {
		case <-expected.ended:
			if !errors.Is(expected.err, errCGIOutputSlotNeeded) && !errors.Is(expected.err, errCGIOutputCut) || !expected.killed.Load() {
				t.Errorf("%s: its CGI gets %v, and it is ended: %v", when, expected.err, expected.killed.Load())
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: its CGI goes on waiting", when)
		}
	}
	return start, waits, cut
}

// B28: no answer of a client that has its share of the slots, or less, is cut for a request that needs one, however long
// it has waited.
func TestR255_B28_NoAnswerWithinItsShareIsCut(t *testing.T) {
	r255Slots(t, 8) // Two CGIs may wait per client, and four per /48
	start, _, cut := r255BlockedAnswers(t)
	start("192.0.2.51")
	start("192.0.2.51")
	first := start("192.0.2.52")
	start("192.0.2.52")
	cut("two clients within their share", nil)
	start("192.0.2.52")
	cut("a client with one more", first)
	cut("the same one, whose CGI has not ended yet", nil)
	first = start("2001:db8:7:1::1")
	for i := 2; i <= 4; i++ {
		start(fmt.Sprintf("2001:db8:7:%d::1", i))
	}
	cut("a /48 within its share", nil)
	start("2001:db8:7:5::1")
	cut("a /48 with one more", first)
}

// B28: of the answers that may be cut for a request that needs a slot, it is the one whose client has taken nothing for
// the longest, not the first that had to wait, nor one whose CGI doesn't wait at that moment.
func TestR255_B28_TheAnswerCutIsTheOneThatNoOneReads(t *testing.T) {
	r255Slots(t, 4) // One CGI may wait per client
	start, waits, cut := r255BlockedAnswers(t)
	const client = "192.0.2.53"
	reads, piece, unread, runs := start(client), start(client, 4<<10, 4<<10, 4<<10, 4<<10), start(client), start(client)
	since := reads.output.waitsSince.Load()
	reads.takes <- struct{}{} // Its CGI writes another piece, and waits again
	waits(reads, since)
	since = piece.output.waitsSince.Load()
	piece.takes <- struct{}{} // Its CGI waits in the same write: it has no room for its next piece yet
	waits(piece, since)
	cut("the client of the two first ones reads", unread)
	runs.stop.Store(true) // Its CGI writes no more, and goes on
	runs.takes <- struct{}{}
	if <-runs.ended; runs.err != nil {
		t.Fatal(runs.err)
	}
	time.Sleep(50 * time.Millisecond)
	last := start(client)
	for _, answer := range []*r255Blocked{reads, piece} {
		since = answer.output.waitsSince.Load()
		answer.takes <- struct{}{}
		waits(answer, since)
	}
	cut("the CGI of the first one doesn't wait any more", last)
}

// B28: a request counts on the slot of an answer whose CGI is being ended already (its client went away, or its time ran
// out), and the next one on another.
func TestR255_B28_AnAnswerThatIsEndingGivesItsSlot(t *testing.T) {
	r255Slots(t, 4) // One CGI may wait per client
	start, _, cut := r255BlockedAnswers(t)
	ending, second := start("192.0.2.54"), start("192.0.2.54")
	start("192.0.2.54")
	ending.output.contextDone()
	cut("one that is ending", ending)
	cut("the next request", second)
	cut("one more", nil)
}

// B28: requests that need a slot at the same time cut an answer each, and no more than those beyond the share.
func TestR255_B28_RequestsAtTheSameTimeCutOneEach(t *testing.T) {
	r255Slots(t, 4) // One CGI may wait per client
	start, _, _ := r255BlockedAnswers(t)
	for round := range 4 {
		for range 6 {
			start(fmt.Sprintf("192.0.2.%d", 60+round))
		}
		begin, taken := make(chan struct{}), make(chan *cgiOutput, 8)
		for range cap(taken) {
			go func() {
				<-begin
				taken <- cutOutputForSlot()
			}()
		}
		close(begin)
		different, none := map[*cgiOutput]bool{}, 0
		for range cap(taken) {
			if output := <-taken; output == nil {
				none++
			} else {
				different[output] = true
			}
		}
		if len(different) != 5 || none != 3 {
			t.Errorf("round %d: %d answers cut, and nothing for %d requests; expected 5, all but the share of their client, and 3", round+1, len(different), none)
		}
	}
}

// B28: a request that waits for a slot cuts one answer, however long its CGI takes to end; and another if the slot that
// it left went to someone else.
func TestR255_B28_ARequestCutsNoMoreThanItNeeds(t *testing.T) {
	r255Slots(t, 4) // One CGI may wait per client
	start, _, _ := r255BlockedAnswers(t)
	var slots [][]string
	take := func(ip string) {
		t.Helper()
		slot, taken := acquireCGISlot(context.Background(), ip, 0)
		if !taken {
			t.Fatal("no slot is free")
		}
		slots = append(slots, slot)
	}
	give := func() {
		releaseCGISlot(slots[0])
		slots = slots[1:]
	}
	t.Cleanup(func() {
		for len(slots) > 0 {
			give()
		}
	})
	var answers []*r255Blocked
	for range 4 {
		take("192.0.2.56")
		answers = append(answers, start("192.0.2.56"))
	}
	cut := func() (count int) {
		for _, answer := range answers {
			select {
			case <-answer.ended:
				count++
			default:
			}
		}
		return count
	}
	type result struct {
		slot  []string
		taken bool
	}
	got := make(chan result, 1)
	go func() {
		slot, taken := acquireCGISlot(context.Background(), "192.0.2.57", time.Minute)
		got <- result{slot, taken}
	}()
	if !eventually(5*time.Second, func() bool { return cut() == 1 }) {
		t.Fatalf("%d answers cut for a request that waits for a slot; expected 1", cut())
	}
	time.Sleep(3 * cgiSlotPatience)
	if count := cut(); count != 1 {
		t.Errorf("%d answers cut while the CGI of the first one ends; expected 1", count)
	}
	cgiProcesses.Store(3) // Its slot goes to no one, as if someone else had got it
	give()
	go answers[0].output.finish() // It waits for its client, which reads nothing
	if !eventually(5*time.Second, func() bool { return cut() == 2 }) {
		t.Errorf("%d answers cut once the slot of the first one is gone; expected 2", cut())
	}
	give()
	select {
	case request := <-got:
		if request.taken {
			slots = append(slots, request.slot)
		} else {
			t.Error("the request got no slot")
		}
	case <-time.After(5 * time.Second):
		t.Error("the request goes on waiting for a slot that is free")
	}
}
