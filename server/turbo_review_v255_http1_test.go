package server

// The tests of the findings about HTTP/1 of the review of v2.5.5: each failed before its fix.

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255Wrong are requests that can't be read, each with the error that it has to get, which is the one of Go's own server.
var r255Wrong = []struct {
	what   string
	line   string // Its first line, if that is what is wrong
	field  string // The field that is wrong, or that can't go with the others
	inLine bool   // It is seen when that line is read, whatever comes behind it; the others need all the headers
	code   int
}{
	{"no version", "POST /", "", true, 400},
	{"a method that isn't one", "P@ST / HTTP/1.1", "", true, 400},
	{"a version that isn't one", "POST / HTTP/1.x", "", true, 400},
	{"a space in the address", "POST /my file HTTP/1.1", "", true, 400},
	{"an address that isn't one", "POST /%zz HTTP/1.1", "", true, 400},
	{"a field without a colon", "", "Nothing\r\n", true, 400},
	{"a control character", "", "X-Field: a\x01b\r\n", true, 400},
	{"a space before the colon", "", "X-Field : a\r\n", false, 400},
	{"two hosts", "", "Host: other\r\n", false, 400},
	{"a length that isn't one", "", "Content-Length: many\r\n", false, 400},
	{"two lengths", "", "Content-Length: 1\r\nContent-Length: 2\r\n", false, 400},
	{"an unknown encoding", "", "Transfer-Encoding: foo\r\n", false, 501},
	{"two encodings", "", "Transfer-Encoding: gzip, chunked\r\n", false, 501},
	{"another version of HTTP", "POST / HTTP/2.0", "", false, 505},
}

// r255Head is a header block of size bytes, or as short as it can be with 0, with field before the padding or after it.
func r255Head(line, field string, size int, fieldLast bool) string {
	if line == "" {
		line = "POST / HTTP/1.1"
	}
	head, end := line+"\r\nHost: x\r\n", "\r\n"
	if fieldLast {
		end = field + end
	} else {
		head += field
	}
	for left := size - len(head) - len(end); left > 0; left = size - len(head) - len(end) {
		n := min(left, 70)
		if rest := left - n; rest > 0 && rest < 7 {
			n -= 7 // The last line needs 7 bytes
		}
		head += "X-P: " + strings.Repeat("p", n-7) + "\r\n"
	}
	return head + end
}

// r255AskRaw sends a request in pieces, behind some others that are right (before), and gives the answer to it, and what
// went wrong while it was read: also at the end of the connection, if it is the last answer.
func r255AskRaw(c net.Conn, before int, pieces ...string) (*http.Response, string, error) {
	c.SetDeadline(time.Now().Add(clientTimeout()))
	var sending sync.WaitGroup
	defer sending.Wait()
	sending.Go(func() {
		for i, piece := range pieces {
			if i > 0 {
				time.Sleep(5 * time.Millisecond) // So that they are read apart
			}
			if _, err := io.WriteString(c, piece); err != nil {
				return // What comes back says it
			}
		}
	})
	r := bufio.NewReader(c)
	for ; ; before-- {
		response, err := http.ReadResponse(r, nil)
		if err != nil {
			return nil, "", err
		}
		body, err := io.ReadAll(response.Body)
		if err == nil && before == 0 && response.Close {
			if _, err = r.Discard(1); err == io.EOF { // Its end, and not a reset
				err = nil
			}
		}
		if err != nil || before == 0 {
			return response, string(body), err
		}
	}
}

// r255AskAgain is r255AskRaw over a new connection, 5 times at most until all goes right: the connection of a request that
// can't be read lasts half a second, and a client that isn't given its turn in that time, on a machine that is very busy,
// loses it.
func r255AskAgain(dial func() (net.Conn, error), before int, pieces ...string) (response *http.Response, body string, err error) {
	for range 5 {
		var c net.Conn
		if c, err = dial(); err != nil {
			break
		}
		response, body, err = r255AskRaw(c, before, pieces...)
		if c.Close(); err == nil {
			break
		}
	}
	return response, body, err
}

// r255CheckEach sends each request over a connection of its own, some at once, and checks its error.
type r255CheckEach struct {
	t     *testing.T
	addr  string
	tasks sync.WaitGroup
	slots chan bool
}

func (each *r255CheckEach) ask(what string, code, before int, pieces ...string) {
	each.slots <- true
	each.tasks.Go(func() {
		defer func() { <-each.slots }()
		response, body, err := r255AskAgain(func() (net.Conn, error) { return net.Dial("tcp", each.addr) }, before, pieces...)
		if err != nil {
			each.t.Errorf("%s: %v; expected %d", what, err, code)
		} else if code == 200 {
			if response.StatusCode != 200 {
				each.t.Errorf("%s: %d; expected 200", what, response.StatusCode)
			}
		} else {
			r255CheckError(each.t, what, response, body, code)
		}
	})
}

func r255CheckError(t *testing.T, what string, response *http.Response, body string, code int) {
	t.Helper()
	detail := ""
	if code == 501 {
		detail = "Unsupported transfer encoding"
	}
	checkError(t, what, response, body, code, detail)
}

// B5: a request that is wrong gets the error of what is wrong in it, whatever comes behind its headers and wherever it is
// cut on its way. It got a 431 when what had been read with it, its body for one, reached MHB: with the default settings,
// one whose headers came in two segments did, and the same one in a single segment didn't.
func TestR255_B5_AWrongRequestGetsItsOwnError(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 5000)
	addr := forkServer(t, false, okHandler)
	for _, limit := range []int{600, 2000, 4096, 5000} {
		customNetHttp.TurboMaxHeaderBytes.Store(int64(limit)) // Read by each request
		each := &r255CheckEach{t: t, addr: addr, slots: make(chan bool, 24)}
		for i, wrong := range r255Wrong {
			for _, size := range []int{0, limit / 2, limit} { // The headers fit
				head := r255Head(wrong.line, wrong.field, size, i%2 == 0)
				for _, behind := range []int{0, 3000, 30000} {
					request := head + strings.Repeat("b", behind)
					what := "MHB of " + strconv.Itoa(limit) + ", " + wrong.what + ", headers of " + strconv.Itoa(len(head)) + " bytes and " + strconv.Itoa(behind) + " behind them"
					each.ask(what, wrong.code, 0, request)
					cut := len(head) * 3 / 4
					each.ask(what+", in two pieces", wrong.code, 0, request[:cut], request[cut:])
					each.ask(what+", behind another request", wrong.code, 1, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"+request)
				}
			}
		}
		each.tasks.Wait()
	}
}

// B5: a request whose headers don't fit in MHB gets its 431, also when the limit cuts a line that then looks wrong; one
// that is wrong before that gets the error of what is wrong.
func TestR255_B5_WhatDoesNotFitIsStillA431(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 5000)
	withLimit(t, &customNetHttp.TurboMaxURILength, 1000)
	addr := forkServer(t, false, okHandler)
	for _, limit := range []int{600, 5000} {
		customNetHttp.TurboMaxHeaderBytes.Store(int64(limit))
		each := &r255CheckEach{t: t, addr: addr, slots: make(chan bool, 24)}
		for _, behind := range []string{"", strings.Repeat("b", 9000)} {
			what := "MHB of " + strconv.Itoa(limit) + ", " + strconv.Itoa(len(behind)) + " bytes behind the headers, "
			each.ask(what+"headers that fit exactly", 200, 0, r255Head("", "", limit, false)+behind)
			for _, size := range []int{limit + 1, limit + 2, 2 * limit} {
				each.ask(what+"headers of "+strconv.Itoa(size)+" bytes", 431, 0, r255Head("", "", size, false)+behind)
			}
			for _, wrong := range r255Wrong {
				first, last := 431, 431
				if wrong.inLine {
					first = wrong.code
				}
				if wrong.line != "" && wrong.inLine {
					last = wrong.code // It is in the first line anyway
				}
				each.ask(what+wrong.what+", and then too much", first, 0, r255Head(wrong.line, wrong.field, 2*limit, false)+behind)
				each.ask(what+"too much, and then "+wrong.what, last, 0, r255Head(wrong.line, wrong.field, 2*limit, true)+behind)
			}
			each.ask(what+"an address that doesn't fit", 431, 0, "GET /"+strings.Repeat("u", 2*limit)+" HTTP/1.1\r\nHost: x\r\n\r\n"+behind)
			each.ask(what+"a line without its colon that doesn't fit", 431, 0, "GET / HTTP/1.1\r\nHost: x\r\n"+strings.Repeat("n", 2*limit)+"\r\n\r\n"+behind)
			each.ask(what+"a method that doesn't fit", 431, 0, strings.Repeat("M", 2*limit)+" / HTTP/1.1\r\nHost: x\r\n\r\n"+behind)
		}
		each.tasks.Wait()
	}

	line := "GET /" + strings.Repeat("u", 1000) + " HTTP/1.1" // Over MUB, and it ends where MHB does: still its 414
	customNetHttp.TurboMaxHeaderBytes.Store(int64(len(line)))
	each := &r255CheckEach{t: t, addr: addr, slots: make(chan bool, 1)}
	each.ask("an address over MUB whose line is all that fits", 414, 0, line+"\r\nHost: x\r\n\r\n")
	each.tasks.Wait()
}

// B5: the error of a request that can't be read reaches a client that hasn't finished sending it, also over HTTPS: the
// connection is closed as after a 431. It was closed at once, which resets it when there is something unread, and a client
// on Windows loses the answer then if it hadn't read it yet.
func TestR255_B5_TheErrorReachesAClientThatIsSending(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 5000)
	plain, secure := forkServer(t, false, okHandler), forkServer(t, true, okHandler)
	var tasks sync.WaitGroup
	defer tasks.Wait()
	for _, wrong := range r255Wrong {
		for scheme, dial := range map[string]func() (net.Conn, error){
			"http":  func() (net.Conn, error) { return net.Dial("tcp", plain) },
			"https": func() (net.Conn, error) { return tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true}) },
		} {
			tasks.Go(func() {
				response, body, err := r255AskAgain(dial, 0, r255Head(wrong.line, wrong.field, 0, false)+strings.Repeat("b", 30000))
				if err != nil {
					t.Errorf("%s, %s, a client that is sending: %v; expected the whole answer and its end", scheme, wrong.what, err)
				} else {
					r255CheckError(t, scheme+", "+wrong.what, response, body, wrong.code)
				}
			})
		}
	}
}
