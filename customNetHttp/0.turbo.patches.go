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

package customNetHttp

// Functions that Turbo's patches over Go's code call (PATCHES.md).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"html"
	"io"
	"strconv"
	"strings"
	"time"
)

type turboFormLimitsKey struct{}

type turboFormLimitValues struct {
	parts   int
	headers int64
}

// TurboWithFormLimits returns r with its own maximums of parts and headers for ParseMultipartForm, instead of
// TurboMaxFormParts and TurboMaxFormHeaders: for an authenticated upload of many files. turbo:P10
func TurboWithFormLimits(r *Request, parts int, headers int64) *Request {
	return r.WithContext(context.WithValue(r.Context(), turboFormLimitsKey{}, turboFormLimitValues{parts, headers}))
}

// turboFormLimits returns the maximums set by TurboWithFormLimits, or 0, 0.
// turbo:P10
func turboFormLimits(r *Request) (parts int, headers int64) {
	limits, _ := r.Context().Value(turboFormLimitsKey{}).(turboFormLimitValues)
	return limits.parts, limits.headers
}

// turboIdleTimeout is how long an idle connection may stay open: IT, or RT if IT is 0, as in Go. turbo:P6
func turboIdleTimeout() time.Duration {
	t := TurboTimeLimits.Load()
	if t.IT != 0 {
		return t.IT
	}
	return t.RT
}

// turboErrorTemplate returns the Content-Type and the body of an error response with Turbo's template for the code, or
// the 0 one. A template that starts with '<' is HTML; in the others `\n` is a line break. The detail goes on the next
// line, escaped in HTML, as it may carry text from the client. turbo:P1 turbo:P9
func turboErrorTemplate(code int, detail string) (contentType, body string) {
	templates := *TurboErrorTemplates.Load()
	v, ok := templates[code]
	if !ok {
		v = templates[0]
	}
	kind := "plain"
	if strings.HasPrefix(v, "<") {
		kind = "html"
		detail = html.EscapeString(detail)
	} else {
		v = strings.ReplaceAll(v, `\n`, "\n")
	}
	body = strings.ReplaceAll(v, "{TURBO_RESPONSE_CODE}", strconv.Itoa(code)) + "\n"
	if detail != "" {
		body += detail + "\n"
	}
	return "text/" + kind + "; charset=utf-8", body
}

// turboErrorCSP is the Content-Security-Policy of every error response with Turbo's template. The host may be the
// panel's, and isn't always known yet: a template with scripts would run on the panel's origin. Only styles and data:
// images are allowed, and sandbox stops redirections (a meta refresh to a copy of the panel's login), forms and new
// windows. turbo:P1 turbo:P2 turbo:P3 turbo:P9
const turboErrorCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox"

// TurboErrorCSP is turboErrorCSP, for the server package.
const TurboErrorCSP = turboErrorCSP

// turboWriteError responds with Turbo's template to the errors of HTTP/2 that happen before Turbo's handler. turbo:P2
// turbo:P3
func turboWriteError(w ResponseWriter, detail string, code int) {
	contentType, body := turboErrorTemplate(code, detail)
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", turboErrorCSP)
	w.WriteHeader(code)
	io.WriteString(w, body)
}

// turboErrorHandler returns a handler that responds with the template of the code. turbo:P3
func turboErrorHandler(code int) HandlerFunc {
	return func(w ResponseWriter, r *Request) { turboWriteError(w, "", code) }
}

// errTurboURITooLong is the error of readRequest when the URI exceeds TurboMaxURILength, answered with 414. turbo:P3
var errTurboURITooLong = errors.New("http: request URI too large")

// turboMaxRSTStreamPerSecond is the maximum of RST_STREAM frames per second that cancel an open stream of an HTTP/2
// connection; above it, the connection is closed (ENHANCE_YOUR_CALM). It allows cancelling all the open streams twice
// in a second, and adds to Go's mitigation of Rapid Reset (CVE-2023-44487), which only limits the pending handlers.
// turbo:P11
func turboMaxRSTStreamPerSecond(maxStreams uint32) int {
	return 4 * int(max(maxStreams, 1))
}

// turboRSTLimiter counts the RST_STREAM frames of a connection in windows of one second. Only the connection's
// goroutine uses it. turbo:P11
type turboRSTLimiter struct {
	window   time.Time
	received int
}

func (l *turboRSTLimiter) exceeded(now time.Time, limit int) bool {
	if now.Sub(l.window) > time.Second {
		l.window = now
		l.received = 0
	}
	l.received++
	return l.received > limit
}

// turboConnError writes to the connection a whole HTTP/1.1 error response with Turbo's template, for the errors that
// happen before any handler. The caller closes the connection. turbo:P1
func turboConnError(w io.Writer, detail string, code int) {
	contentType, body := turboErrorTemplate(code, detail)
	io.WriteString(w, "HTTP/1.1 "+strconv.Itoa(code)+" "+StatusText(code)+"\r\nContent-Type: "+contentType+"\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nDate: "+time.Now().UTC().Format(TimeFormat)+"\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: "+turboErrorCSP+"\r\nServer: "+TurboServerName+"\r\nConnection: close\r\n\r\n"+body)
}

// turboRefuse answers a request that can't be read, and closes the connection with closeWriteAndWait and not at once.
// The client may still be sending: closing with something unread resets the connection, and a client on Windows could
// lose the answer. turbo:P14
func (c *conn) turboRefuse(detail string, code int) {
	turboConnError(c.rwc, detail, code)
	c.closeWriteAndWait()
}

// Limits of the headers a CGI writes: each line and the whole block. turbo:P12
const (
	turboCGIMaxHeaderLine  = 16 << 10
	turboCGIMaxHeaderBytes = 64 << 10
)

// turboCGIStatus reads the Status header of a CGI ("404" or "404 Not Found"): three digits from 200 to 599, as a 1xx
// isn't a final response. turbo:P12
func turboCGIStatus(value string) (int, bool) {
	if len(value) < 3 || (len(value) > 3 && value[3] != ' ') {
		return 0, false
	}
	for _, c := range value[:3] {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	code, _ := strconv.Atoi(value[:3])
	return code, code >= 200 && code <= 599
}

// turboMaxHeaderStringLen is the maximum length of an HPACK field: the largest of 64 KiB, MHB and MUB. Up to it, a
// field over MHB or a :path over MUB gets a 431 or a 414 on its stream; above it, it is a connection error. turbo:P5
func turboMaxHeaderStringLen() int {
	return int(max(64<<10, TurboMaxHeaderBytes.Load(), TurboMaxURILength.Load()))
}

// turboHTTP2MaxHeaderBytes is the limit of the header list: MHB, in the units of HTTP/2 (name and value plus 32 bytes
// per field). turbo:P5
func turboHTTP2MaxHeaderBytes() uint32 {
	n := TurboMaxHeaderBytes.Load()
	if n <= 0 {
		n = DefaultMaxHeaderBytes
	}
	return uint32(n)
}

// turboFillTruncated fills in what every request must have in one whose header list was cut because it exceeds MHB.
// Without it the request would be malformed, and its stream reset without an answer. Such a request only reaches the
// handler that answers 431, and what did arrive is still checked. turbo:P5
func turboFillTruncated(rp *ServerRequestParam) {
	if rp.Method == "" {
		rp.Method = "GET"
	}
	if rp.Method == "CONNECT" && rp.Protocol == "" { // It has only a host
		if rp.Authority == "" {
			rp.Authority = "truncated"
		}
		return
	}
	if rp.Scheme == "" {
		rp.Scheme = "https"
	}
	if rp.Path == "" {
		rp.Path = "/"
	}
}

// turboHeadersInBuffer reports whether the header block of the request that starts in the buffer ends within its first
// limit bytes. The empty lines before it, which Go discards, aren't its end: they would let through any request that
// fits in the buffer. turbo:P4
func turboHeadersInBuffer(br *bufio.Reader, limit int64) bool {
	data, _ := br.Peek(br.Buffered())
	data = bytes.TrimLeft(data, "\r\n")
	data = data[:min(int64(len(data)), limit)]
	// textproto also takes lines that end in LF, and a blank line that ends in CRLF after them ("\n\r\n")
	return bytes.Contains(data, []byte("\r\n\r\n")) || bytes.Contains(data, []byte("\n\n")) || bytes.Contains(data, []byte("\n\r\n"))
}
