package server

// The tests of the findings about HTTP/2 of the review of v2.5.5: each failed before its fix.

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255H2 is a client of HTTP/2 that sends the fields it is given, whatever they are and in that order.
type r255H2 struct {
	*h2
	decoder *customNetHttp.Decoder
}

// r255H2Answer is how a stream ended: with an answer, or with the code of the RST_STREAM that came in its place (-1
// without one).
type r255H2Answer struct {
	status, body string
	header       map[string]string
	reset        int
}

func r255DialH2(t *testing.T, addr string) *r255H2 {
	t.Helper()
	return &r255H2{h2: dialH2(t, addr), decoder: customNetHttp.NewDecoder(4096, nil)}
}

// ask opens a stream with fields (name, value) and the body, if there is one, and says how it ended. The connection has
// to go on.
func (h *r255H2) ask(body string, fields ...string) r255H2Answer {
	h.t.Helper()
	h.c.SetDeadline(time.Now().Add(clientTimeout()))
	var block bytes.Buffer
	for i := 0; i < len(fields); i += 2 {
		hpackLiteral(&block, fields[i], fields[i+1])
	}
	stream, flags := h.id, byte(0x5) // END_HEADERS and END_STREAM
	h.id += 2
	if body != "" {
		flags = 0x4
	}
	h.frame(1, flags, stream, block.Bytes())
	for flags == 0x4 && body != "" {
		piece := body[:min(len(body), 16000)]
		body = body[len(piece):]
		end := byte(0)
		if body == "" {
			end = 1
		}
		h.frame(0, end, stream, []byte(piece))
	}
	answer := r255H2Answer{header: map[string]string{}, reset: -1}
	for {
		header := make([]byte, 9)
		if _, err := io.ReadFull(h.br, header); err != nil {
			h.t.Fatalf("waiting for the answer to %.80q: %v", fields, err)
		}
		payload := make([]byte, int(header[0])<<16|int(header[1])<<8|int(header[2]))
		if _, err := io.ReadFull(h.br, payload); err != nil {
			h.t.Fatal(err)
		}
		kind, flags, id := header[3], header[4], binary.BigEndian.Uint32(header[5:])&0x7fffffff
		switch {
		case kind == 4 && flags&1 == 0: // The server's SETTINGS
			h.frame(4, 1, 0, nil)
		case kind == 7:
			h.t.Fatalf("the connection was closed (GOAWAY %d) by %.80q", binary.BigEndian.Uint32(payload[4:]), fields)
		case kind == 1:
			decoded, err := h.decoder.DecodeFull(payload)
			if err != nil {
				h.t.Fatal(err)
			}
			for _, field := range decoded {
				if id == stream && field.Name == ":status" {
					answer.status = field.Value
				} else if id == stream {
					answer.header[field.Name] = field.Value
				}
			}
		case kind == 0 && id == stream:
			answer.body += string(payload)
		case kind == 3 && id == stream:
			answer.reset = int(binary.BigEndian.Uint32(payload))
			return answer
		}
		if id == stream && (kind == 0 || kind == 1) && flags&1 == 1 {
			return answer
		}
	}
}

// check431 checks that a request got the 431 of Turbo, whole.
func (answer r255H2Answer) check431(t *testing.T, what string) {
	t.Helper()
	if answer.status != "431" || answer.body != expectedTemplate(431, "") || answer.reset != -1 {
		t.Errorf("%s: status %q, body %q, RST_STREAM %d; expected the template's 431", what, answer.status, answer.body, answer.reset)
	} else if answer.header["content-security-policy"] != customNetHttp.TurboErrorCSP || answer.header["x-content-type-options"] != "nosniff" || answer.header["server"] != serverName {
		t.Errorf("%s: a 431 with the headers %v", what, answer.header)
	}
}

// B4: over HTTP/2, a request whose headers don't fit in MHB gets its 431, as over HTTP/1, also when what doesn't fit is
// its address or another of the fields that every request has. It was taken for a request without them, and its stream
// was reset (PROTOCOL_ERROR) without an answer: with an MUB of 10240 and the MHB by default, any URI of more than some
// 4,800 bytes. Each client sends those fields in its own order.
func TestR255_B4_AnAddressThatDoesNotFitGets431(t *testing.T) {
	initForTest(t)
	const uriLimit, headerLimit = 10240, 5000
	withLimit(t, &customNetHttp.TurboMaxURILength, uriLimit)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, headerLimit)
	var served atomic.Int64
	handler := func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		served.Add(1)
		io.WriteString(w, "ok")
	}
	h, plain := r255DialH2(t, forkServer(t, true, handler)), forkServer(t, false, handler)
	fit := int64(0)
	for _, client := range []struct {
		name  string
		order []string
	}{
		{"Chrome", []string{":method", ":authority", ":scheme", ":path"}},
		{"Firefox", []string{":method", ":path", ":authority", ":scheme"}},
		{"Safari", []string{":method", ":scheme", ":path", ":authority"}},
		{"curl", []string{":method", ":scheme", ":authority", ":path"}},
		{"Go", []string{":authority", ":method", ":path", ":scheme"}},
	} {
		request := func(uri int) (fields []string) { // With a URI of that size
			values := map[string]string{":method": "GET", ":authority": "www.example.com", ":scheme": "https", ":path": "/" + strings.Repeat("u", uri-1)}
			for _, name := range client.order {
				fields = append(fields, name, values[name])
			}
			return append(fields, "user-agent", "a browser")
		}
		others := -1 // What the rest takes, as HTTP/2 counts it: 32 bytes for each field besides its name and its value
		for i, field := range request(1) {
			others += len(field) + 32*(i%2)
		}
		longest := headerLimit - others // The one that fits
		if answer := h.ask("", request(longest)...); answer.status != "200" || answer.body != "ok" {
			t.Errorf("%s, a URI of %d bytes: status %q, body %.60q, RST_STREAM %d; expected ok", client.name, longest, answer.status, answer.body, answer.reset)
		}
		fit++
		sizes := []int{headerLimit, 9000, uriLimit}
		for uri := longest + 1; uri < headerLimit; uri += 10 { // Each field in its turn is the first that doesn't fit
			sizes = append(sizes, uri)
		}
		for _, uri := range sizes {
			h.ask("", request(uri)...).check431(t, client.name+", a URI of "+strconv.Itoa(uri)+" bytes")
		}
		if answer := h.ask("", request(uriLimit+1)...); answer.status != "414" || answer.body != expectedTemplate(414, "") {
			t.Errorf("%s, a URI over MUB: status %q, body %.60q, RST_STREAM %d; expected the template's 414", client.name, answer.status, answer.body, answer.reset)
		}
	}
	for _, uri := range []int{headerLimit, 9000, uriLimit} {
		response, body := sendRaw(t, plain, "GET /"+strings.Repeat("u", uri-1)+" HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
		checkError(t, "HTTP/1, a URI of "+strconv.Itoa(uri)+" bytes", response, body, 431, "")
	}
	if served.Load() != fit {
		t.Errorf("%d requests reached the handler; expected the %d that fit", served.Load(), fit)
	}
}

// B4: the same with each of the other fields, and with each kind of request; none of them reaches the handler, not even
// one that never had an address.
func TestR255_B4_WhateverDoesNotFitGets431(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxURILength, 10240)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 5000)
	var served atomic.Int64
	h := r255DialH2(t, forkServer(t, true, func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		served.Add(1)
		io.WriteString(w, "ok")
	}))
	long := strings.Repeat("l", 6000)
	for what, fields := range map[string][]string{
		"the host, sent before the rest":    {":authority", long, ":method", "GET", ":path", "/", ":scheme", "https"},
		"the method":                        {":method", long, ":scheme", "https", ":authority", "x", ":path", "/"},
		"the scheme":                        {":method", "GET", ":path", "/", ":authority", "x", ":scheme", long},
		"the host of a CONNECT":             {":method", "CONNECT", ":authority", long},
		"a header":                          {":method", "GET", ":scheme", "https", ":authority", "x", ":path", "/", "x-long", long},
		"a header, in one with no :path":    {":method", "GET", ":scheme", "https", ":authority", "x", "x-long", long},
		"a header, in one with only a host": {":authority", "x", "x-long", long},
	} {
		h.ask("", fields...).check431(t, what)
	}
	address := []string{":scheme", "https", ":authority", "x", ":path", "/" + long}
	if answer := h.ask("", append([]string{":method", "HEAD"}, address...)...); answer.status != "431" || answer.body != "" || answer.reset != -1 {
		t.Errorf("HEAD: status %q, body %q, RST_STREAM %d; expected 431 without a body", answer.status, answer.body, answer.reset)
	}
	for range 3 { // What the client had already sent of its body doesn't stay in the way of what comes next
		h.ask(strings.Repeat("b", 40000), append([]string{":method", "POST"}, address...)...).check431(t, "POST")
	}
	if served.Load() != 0 {
		t.Errorf("%d requests that don't fit reached the handler", served.Load())
	}
	if answer := h.ask("", ":method", "GET", ":scheme", "https", ":authority", "x", ":path", "/"); answer.status != "200" || answer.body != "ok" {
		t.Errorf("a request that fits, on the same connection: status %q, body %q, RST_STREAM %d", answer.status, answer.body, answer.reset)
	}
}

// B4: what a request lacks is still an error when nothing of it was left out, and so is what is wrong in the part that
// arrived of one that doesn't fit.
func TestR255_B4_WhatIsWrongIsStillAnError(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxURILength, 10240)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 5000)
	var served atomic.Int64
	h := r255DialH2(t, forkServer(t, true, func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) { served.Add(1) }))
	long := strings.Repeat("l", 6000)
	for what, fields := range map[string][]string{
		"no path":                {":method", "GET", ":scheme", "https", ":authority", "x"},
		"no method":              {":scheme", "https", ":authority", "x", ":path", "/"},
		"no scheme":              {":method", "GET", ":authority", "x", ":path", "/"},
		"an empty path":          {":method", "GET", ":scheme", "https", ":authority", "x", ":path", ""},
		"a CONNECT without host": {":method", "CONNECT"},
		"a header before a path": {":method", "GET", ":scheme", "https", ":authority", "x", "a", "b", ":path", "/"},

		"a path that isn't one, and a long header":  {":method", "GET", ":scheme", "https", ":authority", "x", ":path", "x", "x-long", long},
		"another scheme, and a long path":           {":method", "GET", ":scheme", "ftp", ":authority", "x", ":path", "/" + long},
		"a user in the host, and a long header":     {":method", "GET", ":scheme", "https", ":authority", "u@x", ":path", "/", "x-long", long},
		"a CONNECT with a path, and a long header":  {":method", "CONNECT", ":authority", "x", ":path", "/", "x-long", long},
		"two methods, and a long header":            {":method", "GET", ":method", "GET", ":scheme", "https", ":authority", "x", ":path", "/", "x-long", long},
		"a status, and a long header":               {":method", "GET", ":scheme", "https", ":authority", "x", ":path", "/", ":status", "200", "x-long", long},
		"a method of extended CONNECT, long header": {":method", "CONNECT", ":protocol", "websocket", ":scheme", "https", ":authority", "x", ":path", "/", "x-long", long},
	} {
		if answer := h.ask("", fields...); answer.status != "" || answer.reset != 1 {
			t.Errorf("%s: status %q, RST_STREAM %d; expected no answer and PROTOCOL_ERROR (1)", what, answer.status, answer.reset)
		}
	}
	if served.Load() != 0 {
		t.Errorf("%d requests with an error reached the handler", served.Load())
	}
}

// B4: the panel took an MUB of 10240 with the MHB by default, with which a browser can't use a URI of more than some
// 4,000 bytes, and said nothing. Now the answer of each of the two settings says when they don't go together, with an MHB
// that is enough, and so does the log for those of a turbo.config. Both are used all the same.
func TestR255_B4_ThePanelSaysThatMHBIsLittleForMUB(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	page := r255PageOf(t, "localhost")
	for _, step := range []struct {
		setting string
		value   int64
		enough  int64 // What the answer says that MHB has to be, or 0 if it says nothing
	}{
		{"MUB", 2952, 0}, {"MUB", 2953, 5001}, {"MUB", 10240, 12288}, {"MHB", 12287, 12288}, {"MHB", 12288, 0},
		{"MHB", 5000, 12288}, {"MUB", 1000, 0}, {"MHB", 3047, 3048}, {"MHB", 3048, 0}, {"MUB", 40, 0},
	} {
		saved, inUse := "Maximum URI length saved", maxURILength
		if step.setting == "MHB" {
			saved, inUse = "Maximum header length saved", maxHeaderBytes
		}
		code, answer := page.send(false, "set"+step.setting, url.Values{"a": {strconv.FormatInt(step.value, 10)}, "b": {"Admin"}})
		expected := saved
		if step.enough != 0 {
			expected = saved + ". A URI counts for the max. size of headers too (MHB, " + strconv.FormatInt(maxHeaderBytes.Load(), 10) + " bytes): the longest ones allowed (MUB, " + strconv.FormatInt(maxURILength.Load(), 10) + ") may get 431 while it is under " + strconv.FormatInt(step.enough, 10)
		}
		if code != 200 || answer != expected || inUse.Load() != step.value {
			t.Errorf("set%s %d: %d %q, and it is %d; expected %q", step.setting, step.value, code, answer, inUse.Load(), expected)
		}
	}

	maxURILength.Store(10240)
	h := r255DialH2(t, strings.TrimPrefix(page.secure, "https://"))
	for headers, fits := range map[int64]bool{5000: false, 12288: true} { // What it says is enough is so for a browser, cookies included
		maxHeaderBytes.Store(headers)
		answer := h.ask("", ":method", "GET", ":authority", "localhost", ":scheme", "https", ":path", "/?"+strings.Repeat("q", 10238),
			"sec-ch-ua", `"Google Chrome";v="143", "Chromium";v="143", "Not A(Brand";v="24"`, "sec-ch-ua-mobile", "?0", "sec-ch-ua-platform", `"Windows"`,
			"upgrade-insecure-requests", "1", "user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
			"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
			"sec-fetch-site", "same-origin", "sec-fetch-mode", "navigate", "sec-fetch-user", "?1", "sec-fetch-dest", "document", "referer", "https://localhost/",
			"accept-encoding", "gzip, deflate, br, zstd", "accept-language", "es-ES,es;q=0.9,en;q=0.8", "cookie", "session="+strings.Repeat("0", 400), "priority", "u=0, i")
		if answer.reset != -1 || (answer.status != "431") != fits {
			t.Errorf("Chrome, with the longest URI for an MUB of 10240 and an MHB of %d: status %q, RST_STREAM %d; that it fits is %v", headers, answer.status, answer.reset, fits)
		}
	}

	for settings, enough := range map[string]string{``: "", `"MUB":"2952"`: "", `"MUB":"2953"`: "enough=5001", `"MUB":"10240"`: "enough=12288", `"MHB":"2000"`: "enough=3048", `"MHB":"12288","MUB":"10240"`: ""} {
		logs := captureLog(t)
		loadConfig(t, dir, `{"^":{"v":"2"},".":{`+settings+`},"localhost":{"":{}}}`)
		lines := r255Lines(logs, "level=WARN", "MHB is little for MUB")
		if enough == "" && len(lines) != 0 || enough != "" && (len(lines) != 1 || !strings.Contains(lines[0], enough)) {
			t.Errorf("a turbo.config with {%s}: the log says %q; expected %q", settings, lines, enough)
		}
		for key, inUse := range map[string]int64{"MUB": maxURILength.Load(), "MHB": maxHeaderBytes.Load()} {
			if strings.Contains(settings, key) && !strings.Contains(settings, `"`+key+`":"`+strconv.FormatInt(inUse, 10)+`"`) {
				t.Errorf("a turbo.config with {%s}: %s is %d", settings, key, inUse)
			}
		}
	}
}
