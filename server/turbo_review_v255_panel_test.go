package server

// The tests of the findings about the panel of the review of v2.5.5: each failed before its fix.

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"turbo/customNetHttp"
)

// r255Page sends requests to the panel as a browser with a session: over HTTP or, with secure, over HTTPS and HTTP/2.
type r255Page struct {
	t               *testing.T
	plain, secure   string // Where each server is
	host, token     string
	client, clientS *http.Client
}

func r255PageOf(t *testing.T, host string) *r255Page {
	t.Helper()
	page := &r255Page{t: t, plain: startServer(t), host: host, token: newSession(t, "127.0.0.1")}
	page.secure = "https://" + forkServer(t, true, serverHandlerFn(true))
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	t.Cleanup(transport.CloseIdleConnections)
	page.client, page.clientS = &http.Client{Timeout: clientTimeout()}, &http.Client{Timeout: clientTimeout(), Transport: transport}
	return page
}

// send sends parameters to an action, or opens the page without one, with the headers of fields (name, value) and those
// that every request of the page has.
func (page *r255Page) send(overHTTPS bool, action string, parameters url.Values, fields ...string) (int, string) {
	page.t.Helper()
	base, client, cookie := page.plain, page.client, sessionCookieName
	if overHTTPS {
		base, client, cookie = page.secure, page.clientS, sessionCookieNameTLS
	}
	method, body := "GET", io.Reader(nil)
	if action != "" {
		method, body = "POST", strings.NewReader(parameters.Encode())
	}
	request, err := http.NewRequest(method, base+"/admin:inside:"+action, body)
	if err != nil {
		page.t.Fatal(err)
	}
	request.Host = page.host
	if action != "" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", base[:strings.Index(base, "//")+2]+page.host)
	}
	request.Header.Set("Cookie", cookie+"="+page.token)
	for i := 0; i < len(fields); i += 2 {
		request.Header.Set(fields[i], fields[i+1])
	}
	response, err := client.Do(request)
	if err != nil {
		page.t.Fatal(err)
	}
	defer response.Body.Close()
	if overHTTPS && response.ProtoMajor != 2 {
		page.t.Fatalf("over HTTPS the answer came by %s: the test proves nothing", response.Proto)
	}
	answer, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(answer)
}

// B18: the panel set any MBB from 1 byte. With 10, meant as megabytes in a field in bytes, it answered "Maximum body size
// saved", and 413 from then on to every action with parameters: the one that puts it back and the one that saves among
// them. Now it keeps the room that its own requests need, also with the longest password; a turbo.config may still have
// less, and a limit can always be raised.
func TestR255_B18_TheBodyLimitLeavesRoomForThePanel(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	password := strings.Repeat("ñ", maxPasswordBytes/2) // The longest one there is, and each byte takes three in the body
	if err := setPanelPassword(password); err != nil {
		t.Fatal(err)
	}
	page := r255PageOf(t, "localhost")
	set := func(value string) (int, string) {
		return page.send(false, "setMBB", url.Values{"a": {value}, "b": {password}})
	}
	const refused = "Less than 1024 bytes: the panel's own requests wouldn't fit"
	for _, c := range []struct {
		value, says string
		code        int
	}{
		{"10", refused, 400}, {"0", refused, 400}, {"-1", refused, 400}, {"1023", refused, 400}, {"ten", "Invalid value", 400},
		{"1048576", "unchanged", 400}, {"104857601", "More than", 400}, {"1024", "Maximum body size saved", 200},
	} {
		code, answer := set(c.value)
		inUse := int64(1048576)
		if c.code == 200 {
			inUse = 1024
		}
		if code != c.code || !strings.Contains(answer, c.says) || maxBodySize.Load() != inUse {
			t.Errorf("setMBB %s: %d %q, and it is %d; expected %d with %q, and %d", c.value, code, answer, maxBodySize.Load(), c.code, c.says, inUse)
		}
	}
	if code, answer := page.send(false, "setC", url.Values{"a": {""}, "b": {password}}); code != 200 {
		t.Errorf("saving with an MBB of 1024: %d %q", code, answer)
	}
	if code, answer := set("104857600"); code != 200 || maxBodySize.Load() != 104857600 {
		t.Errorf("the largest MBB after one of 1024: %d %q, and it is %d", code, answer, maxBodySize.Load())
	}

	loadConfig(t, dir, `{"^":{"v":"2"},".":{"MBB":"10"},"localhost":{"":{"-":{"index.html":"1"}}}}`)
	if maxBodySize.Load() != 10 {
		t.Fatalf("a turbo.config with an MBB of 10: it is %d", maxBodySize.Load())
	}
	for _, c := range []struct {
		value string
		code  int
		inUse int64
	}{{"9", 400, 10}, {"500", 200, 500}, {"499", 400, 500}, {"2000", 200, 2000}} { // With the parameters in the address, as an API client may
		if code, answer := page.send(false, "setMBB?"+url.Values{"a": {c.value}, "b": {password}}.Encode(), nil); code != c.code || maxBodySize.Load() != c.inUse {
			t.Errorf("setMBB %s: %d %q, and it is %d; expected %d, and %d", c.value, code, answer, maxBodySize.Load(), c.code, c.inUse)
		}
	}
}

// B18: the panel set an MHB of 600, and browsers, whose requests take more over HTTPS, got 431 there, on the panel and on
// every site. Now it says how much the very request that sets it needs, with room for the others: with that limit, a
// browser that set it over HTTP, where it sends fewer headers, opens the panel, also over HTTPS (HTTP/2, where they take
// the most), and undoes it.
func TestR255_B18_TheHeaderLimitLeavesRoomForTheBrowser(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	page := r255PageOf(t, "panel.example.com")
	needs := regexp.MustCompile(`^Less than (\d+) bytes: the headers of this very request take (\d+), `)
	for _, browser := range []struct {
		name                               string
		always, insecure, secure           []string // Every request; over HTTP, on a host that isn't this machine; over HTTPS
		action, opening, actionS, openingS []string // Those of its scripts and that of opening the page; and, over HTTPS, too
	}{
		{"Chrome",
			[]string{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36", "Accept-Language", "es-ES,es;q=0.9,en;q=0.8"},
			[]string{"Accept-Encoding", "gzip, deflate"},
			[]string{"Accept-Encoding", "gzip, deflate, br, zstd", "Sec-Ch-Ua", `"Google Chrome";v="143", "Chromium";v="143", "Not A(Brand";v="24"`, "Sec-Ch-Ua-Mobile", "?0", "Sec-Ch-Ua-Platform", `"Windows"`},
			[]string{"Accept", "*/*"},
			[]string{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7", "Upgrade-Insecure-Requests", "1", "Cache-Control", "no-cache", "Pragma", "no-cache"},
			[]string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Priority", "u=1, i"},
			[]string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-User", "?1", "Sec-Fetch-Dest", "document", "Priority", "u=0, i"}},
		{"Firefox",
			[]string{"User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0", "Accept-Language", "es-ES,es;q=0.8,en-US;q=0.5,en;q=0.3"},
			[]string{"Accept-Encoding", "gzip, deflate"},
			[]string{"Accept-Encoding", "gzip, deflate, br, zstd", "Te", "trailers"},
			[]string{"Accept", "*/*"},
			[]string{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Upgrade-Insecure-Requests", "1", "Cache-Control", "no-cache", "Pragma", "no-cache"},
			[]string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Priority", "u=0"},
			[]string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-User", "?1", "Sec-Fetch-Dest", "document", "Priority", "u=0, i"}},
	} {
		join := func(parts ...[]string) (fields []string) {
			for _, part := range parts {
				fields = append(fields, part...)
			}
			return fields
		}
		action, opening := join(browser.always, browser.insecure, browser.action), join(browser.always, browser.insecure, browser.opening)
		actionS, openingS := join(browser.always, browser.secure, browser.action, browser.actionS), join(browser.always, browser.secure, browser.opening, browser.openingS)
		for _, overHTTPS := range []bool{false, true} {
			setter := action
			if overHTTPS {
				setter = actionS
			}
			set := func(value int) (int, string) {
				return page.send(overHTTPS, "setMHB", url.Values{"a": {strconv.Itoa(value)}, "b": {"Admin"}}, setter...)
			}
			maxHeaderBytes.Store(5000)
			code, answer := set(600)
			found := needs.FindStringSubmatch(answer)
			if code != 400 || found == nil || maxHeaderBytes.Load() != 5000 {
				t.Errorf("%s, over HTTPS %v: setMHB 600: %d %q, and it is %d; expected 400 with the size it needs", browser.name, overHTTPS, code, answer, maxHeaderBytes.Load())
				continue
			}
			least, _ := strconv.Atoi(found[1])
			if size, _ := strconv.Atoi(found[2]); least != size+1024 || size < 600 {
				t.Errorf("%s, over HTTPS %v: %q; expected 1024 more than the headers of the request", browser.name, overHTTPS, answer)
			}
			if code, answer := set(least - 1); code != 400 || maxHeaderBytes.Load() != 5000 {
				t.Errorf("%s, over HTTPS %v: setMHB %d: %d %q, and it is %d", browser.name, overHTTPS, least-1, code, answer, maxHeaderBytes.Load())
			}
			if code, answer := set(least); code != 200 || maxHeaderBytes.Load() != int64(least) {
				t.Errorf("%s, over HTTPS %v: setMHB %d: %d %q, and it is %d", browser.name, overHTTPS, least, code, answer, maxHeaderBytes.Load())
			}
			for _, request := range []struct {
				what      string
				overHTTPS bool
				fields    []string
			}{{"over HTTP", false, opening}, {"over HTTPS", true, openingS}} {
				if code, _ := page.send(request.overHTTPS, "", nil, request.fields...); code != 200 {
					t.Errorf("%s, with the MHB of %d that it set over HTTPS %v: opening the panel %s gives %d", browser.name, least, overHTTPS, request.what, code)
				}
			}
			if code, answer := page.send(!overHTTPS, "setMHB", url.Values{"a": {"5000"}, "b": {"Admin"}}, map[bool][]string{false: action, true: actionS}[!overHTTPS]...); code != 200 || maxHeaderBytes.Load() != 5000 {
				t.Errorf("%s, with the MHB of %d that it set over HTTPS %v: undoing it: %d %q", browser.name, least, overHTTPS, code, answer)
			}
		}
	}

	loadConfig(t, dir, `{"^":{"v":"2"},".":{"MHB":"600"},"localhost":{"":{"-":{"index.html":"1"}}}}`)
	if maxHeaderBytes.Load() != 600 {
		t.Fatalf("a turbo.config with an MHB of 600: it is %d", maxHeaderBytes.Load())
	}
	for _, c := range []struct {
		value string
		code  int
		inUse int64
	}{{"700", 200, 700}, {"650", 400, 700}, {"none", 400, 700}} { // A short request, as that of an API client
		if code, answer := page.send(false, "setMHB", url.Values{"a": {c.value}, "b": {"Admin"}}); code != c.code || maxHeaderBytes.Load() != c.inUse {
			t.Errorf("setMHB %s: %d %q, and it is %d; expected %d, and %d", c.value, code, answer, maxHeaderBytes.Load(), c.code, c.inUse)
		}
	}
}

// B18: headerListSize counts what MHB limits over HTTP/2, to the byte: a request is answered with a limit of its size, and
// gets 431 with one byte less.
func TestR255_B18_TheHeadersAreCountedAsOverHTTP2(t *testing.T) {
	initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxHeaderBytes, 20480)
	var counted atomic.Int64
	h := dialH2(t, forkServer(t, true, func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		counted.Store(headerListSize(r))
		io.WriteString(w, "ok")
	}))
	for _, c := range []struct {
		path   string
		fields []string
	}{
		{"/", nil},
		{"/admin:inside:setMHB?a=600&b=x%20y", []string{"user-agent", "x", "x-empty", ""}},
		{"/", []string{"cookie", "turbo_session=0123456789", "cookie", "other=1", "cookie", "a"}},
		{"/a", []string{"accept", "text/html", "accept", "*/*", "x-long", strings.Repeat("v", 3000)}},
	} {
		customNetHttp.TurboMaxHeaderBytes.Store(20480)
		if body, _, _ := h.read(h.request(c.path, c.fields...)); body != "ok" {
			t.Fatalf("%s %v: %q", c.path, c.fields, body)
		}
		size := counted.Load()
		for limit, expected := range map[int64]string{size: "ok", size - 1: expectedTemplate(431, "")} {
			customNetHttp.TurboMaxHeaderBytes.Store(limit)
			if body, _, _ := h.read(h.request(c.path, c.fields...)); body != expected {
				t.Errorf("%s %v, counted as %d, with a limit of %d: %q; expected %q", c.path, c.fields, size, limit, body, expected)
			}
		}
	}

	// And in the panel, where only the action is left of the address by then
	h = dialH2(t, forkServer(t, true, serverHandlerFn(true)))
	token := newSession(t, "127.0.0.1")
	setMHB := func(limit int64) string {
		customNetHttp.TurboMaxHeaderBytes.Store(limit)
		var block bytes.Buffer
		for _, field := range [][2]string{{":method", "POST"}, {":scheme", "https"}, {":path", "/admin:inside:setMHB?a=600&b=Admin"}, {":authority", "localhost"}, {sessionHeaderName, token}} {
			hpackLiteral(&block, field[0], field[1])
		}
		stream := h.id
		h.id += 2
		h.frame(1, 0x5, stream, block.Bytes())
		answer, _, _ := h.read(stream)
		return answer
	}
	answer := setMHB(5000)
	_, taken, _ := strings.Cut(answer, "of this very request take ")
	size, _ := strconv.ParseInt(strings.Split(taken, ",")[0], 10, 64)
	if answer := setMHB(size); !strings.HasPrefix(answer, "Maximum header length saved") { // It is raised
		t.Errorf("setMHB, which said that its headers take %d, with a limit of that size: %q", size, answer)
	}
	if answer := setMHB(size - 1); answer != expectedTemplate(431, "") {
		t.Errorf("setMHB, which said that its headers take %d, with a limit one byte smaller: %q; expected 431", size, answer)
	}
}
