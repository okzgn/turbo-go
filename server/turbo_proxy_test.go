package server

// Reverse proxies: a rewrite whose target Turbo asks for itself ("proxy>" in turbo.config). Every backend is of the test,
// on 127.0.0.1.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// proxied is what an echoing backend got.
type proxied struct {
	URI    string
	Host   string
	Method string
	Header http.Header
	Body   string
}

func echoProxied(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(proxied{r.RequestURI, r.Host, r.Method, r.Header, string(body)})
}

// proxyBackend starts a backend and returns its host and port.
func proxyBackend(t testing.TB, handler http.HandlerFunc) string {
	t.Helper()
	backend := httptest.NewServer(handler)
	t.Cleanup(backend.Close)
	return strings.TrimPrefix(backend.URL, "http://")
}

// addProxies adds rewrites to the site localhost, as the panel does.
func addProxies(t testing.TB, entries map[string]string) {
	t.Helper()
	withGlobalLock(func() {
		for source, target := range entries {
			if ok, message := subdomainContentCheckers["="](true, map[string]interface{}{source: target}, false, "localhost", ""); !ok {
				t.Fatalf("%s to %s: %s", source, target, message)
			}
		}
	})
}

// askRaw sends the lines of a request as they are, without its end, on a connection of its own.
func askRaw(t testing.TB, base string, request string) (*http.Response, string) {
	t.Helper()
	connection, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(clientTimeout()))
	io.WriteString(connection, request)
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatalf("%q: %v", request, err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response, string(body)
}

// visit is a GET of the site localhost whose body is still to be read, by a client that waits for longer than
// clientTimeout.
func visit(t testing.TB, base string, path string) *http.Response {
	t.Helper()
	request, _ := http.NewRequest("GET", base+path, nil)
	request.Host = "localhost"
	response, err := (&http.Client{Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func askProxied(t testing.TB, base string, path string, headers string) (got proxied, status int) {
	t.Helper()
	response, body := askRaw(t, base, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\n"+headers+"Connection: close\r\n\r\n")
	json.Unmarshal([]byte(body), &got)
	return got, response.StatusCode
}

func TestProxy_WhatTheBackendIsAskedFor(t *testing.T) {
	initForTest(t)
	backend := proxyBackend(t, echoProxied)
	addProxies(t, map[string]string{
		"/api/":         "proxy>http://" + backend,
		"/exact":        "proxy>http://" + backend,
		"/strip/":       "proxy>http://" + backend + "/{REWRITE_COMPLEMENT}",
		"/base/":        "proxy>http://" + backend + "/v1/{REWRITE_COMPLEMENT}",
		"/fixed/":       "proxy>http://" + backend + "/{REWRITE_COMPLEMENT}?role=user",
		"/one/":         "proxy>http://" + backend + "/",
		"/marked/":      "PROXY>HTTP://" + backend, // In any case
		"/api/private/": "/index.html",
		"/api/secret":   "/index.html",
	})
	base := startServer(t)
	for asked, want := range map[string]string{
		"/api/users?x=1&y=%2F":      "/api/users?x=1&y=%2F",
		"/api/":                     "/api/",
		"/api//a,b;c/%7Ex/./y":      "/api//a,b;c/%7Ex/./y", // As it was written
		"/api/a%2Fb":                "/api/a%2Fb",
		"/api/a%2Fb|c^{d}":          "/api/a%2Fb%7Cc%5E%7Bd%7D", // What Go would escape itself, without decoding "%2F"
		"/api/con/a:b.":             "/api/con/a:b.",            // What no file can be named on Windows
		"/api/secret:copy":          "/api/secret:copy",
		"/exact?a":                  "/exact?a",
		"/marked/x":                 "/marked/x",
		"/strip/users?x=1":          "/users?x=1",
		"/strip/":                   "/",
		"/strip/a%20b/%C3%B1":       "/a%20b/%C3%B1",
		"/base/users?x=1":           "/v1/users?x=1",
		"/fixed/a?role=admin&z=1":   "/a?role=user&z=1", // The target's win, as in a script
		"/fixed/a?ro%6Ce=admin&z=1": "/a?role=user&z=1",
		"/fixed/a":                  "/a?role=user",
		"/fixed/a?role=admin#":      "/a?role=user",           // A "#" doesn't keep what follows from the rule
		"/fixed/a?a=1#b=2":          "/a?role=user&a=1%23b=2", // Nor loses it
		"/api/x?a#b":                "/api/x?a%23b",
		"/one/a/b?q=1":              "/", // The exact target, as in a redirection
	} {
		if got, status := askProxied(t, base, asked, ""); status != 200 || got.URI != want {
			t.Errorf("%s: %d, the backend was asked for %q; expected %q", asked, status, got.URI, want)
		}
	}
	for asked, want := range map[string]int{
		"/api/../secret": 404, "/api/%2e%2e/secret": 404, "/api/a%5Cb": 404, "/api/%zz": 400, "/strip/a%2Fb": 404, // It would arrive as "/"
		"/other%2Fx": 404, "/exactly": 404,
	} {
		if got, status := askProxied(t, base, asked, ""); status != want || got.URI != "" {
			t.Errorf("%s: %d, the backend was asked for %q; expected %d and nothing", asked, status, got.URI, want)
		}
	}
	if status, body, _ := get(base, "/api/private/x", nil); status != 200 || body != "hello" {
		t.Errorf("a longer source has to win over the proxy: %d %q", status, body)
	}
	// What covers a part of the backend covers it however a backend may read the path: it isn't asked
	for _, asked := range []string{
		"/api/PRIVATE/x", "/api/Private", "/API/private/x", "/api/private;a/x", "/api/private./x", "/api/private%20/x", "/api/private.;v=1/x",
		"/api/secret/", "/api/secret//", "/api/Secret", "/api/secret.", "/api/secret;a", "/api/..;/x", "/strip/..;/x", "/api/x/%2e%2e;a/y",
		"/api/secret::$DATA", "/api/private::$INDEX_ALLOCATION/x", "/api/private:$I30:$INDEX_ALLOCATION/x", "/api/priv%C3%A1te/x",
	} {
		if got, _ := askProxied(t, base, asked, ""); got.URI != "" {
			t.Errorf("%s reached the backend, as %q", asked, got.URI)
		}
	}
	for _, asked := range []string{"/api/privateer", "/api/private-x/y", "/api/secrets", "/api/secret/x", "/api/a;v=2/b", "/api/...;x"} {
		if got, status := askProxied(t, base, asked, ""); status != 200 || got.URI != asked {
			t.Errorf("%s isn't covered: %d, the backend was asked for %q", asked, status, got.URI)
		}
	}
	if status, body, _ := get(base, "/", nil); status != 200 || body != "hello" {
		t.Errorf("the rest of the site: %d %q", status, body)
	}
}

// A redirection to another spelling of its own source covers nothing: the backend answers where it sends.
func TestProxy_ARedirectionToItself(t *testing.T) {
	initForTest(t)
	backend := proxyBackend(t, echoProxied)
	addProxies(t, map[string]string{
		"/":          "proxy>http://" + backend,
		"/blog":      "http://{SITE}/blog/",
		"/Contacto":  "https://localhost/contacto",
		"/peru/":     "http://localhost/per\u00fa/",
		"/Docs/":     "http://{SITE}/docs/{REWRITE_COMPLEMENT}",
		"/app":       "http://{SITE}/app/?from=app",
		"/app/":      "proxy>http://" + backend,
		"/old":       "http://{SITE}/old/",
		"/OLD/":      "/index.html", // The other covers it still
		"/elsewhere": "http://other.test/elsewhere/",
		"/port":      "http://{SITE}:9/port/",
		"/page":      "http://{SITE}/other/",
	})
	base := startServer(t)
	reached := []string{"/blog/", "/blog/x", "/per%C3%BA/", "/per%C3%BA/x?y=1", "/app/", "/app/x", "/elsewhere/x"}
	if rewriteFolds("localhost", "") == nil { // Otherwise the redirection takes them, as on a disk that ignores capitals
		reached = append(reached, "/contacto", "/docs/", "/docs/a/b", "/Blog/")
	}
	for _, asked := range reached {
		if got, status := askProxied(t, base, asked, ""); status != 200 || got.URI != asked {
			t.Errorf("%s: %d, the backend was asked for %q", asked, status, got.URI)
		}
	}
	for _, asked := range []string{"/blog", "/Contacto", "/peru/", "/peru/x", "/Docs/a", "/app", "/old", "/elsewhere", "/port", "/page"} {
		if got, status := askProxied(t, base, asked, ""); status != 302 {
			t.Errorf("%s: %d %q; expected a redirection", asked, status, got.URI)
		}
	}
	for _, asked := range []string{"/old;x/", "/old/;x/y", "/elsewhere/", "/port/", "/page/", "/page;a"} {
		if got, _ := askProxied(t, base, asked, ""); got.URI != "" {
			t.Errorf("%s reached the backend, as %q", asked, got.URI)
		}
	}
}

// Go sends what follows a CONNECT as it is, without saying where it ends: the backend would take it for more requests,
// and those skip what Turbo looks at.
func TestProxy_NeverAConnect(t *testing.T) {
	initForTest(t)
	var asked atomic.Int64
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, func(http.ResponseWriter, *http.Request) { asked.Add(1) })})
	base := startServer(t)
	hidden := "GET /api/hidden HTTP/1.1\r\nHost: localhost\r\n\r\n"
	for _, request := range []string{
		"CONNECT /api/x HTTP/1.1\r\nHost: localhost\r\n\r\n",
		"CONNECT /api/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: " + strconv.Itoa(len(hidden)) + "\r\n\r\n" + hidden,
		"CONNECT /api/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(hidden)), 16) + "\r\n" + hidden + "\r\n0\r\n\r\n",
	} {
		if response, _ := askRaw(t, base, request); response.StatusCode != 400 {
			t.Errorf("%q: %d", request, response.StatusCode)
		}
	}
	if asked.Load() != 0 {
		t.Errorf("the backend got %d requests", asked.Load())
	}
}

func TestProxy_HeadersOfTheRequest(t *testing.T) {
	initForTest(t)
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, echoProxied)})
	base, _ := startServerAs(t, func() net.IP { return net.IPv4(203, 0, 113, 9) })
	got, _ := askProxied(t, base, "/api/x", "X-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Port: 1\r\nForwarded: for=1.2.3.4\r\nX-Real-IP: 1.2.3.4\r\nX-Original-URL: /admin\r\nX-Rewrite-URL: /admin\r\nX_Forwarded_For: 1.2.3.4\r\nProxy: http://evil.example\r\n"+
		"Cookie: a=1; "+sessionCookieName+"=token; b=2\r\n"+sessionHeaderName+": token\r\nAuthorization: Basic eA==\r\nAccept-Encoding: br\r\nTE: trailers\r\nKeep-Alive: 5\r\nX-Hop: 1\r\nConnection: X-Hop\r\n")
	want := http.Header{
		"X-Forwarded-For": {"203.0.113.9"}, "X-Forwarded-Proto": {"http"}, "X-Forwarded-Host": {"localhost"},
		"Cookie": {"a=1; b=2"}, "Authorization": {"Basic eA=="}, "Accept-Encoding": {"br"}, "Cdn-Loop": {proxyLoopID},
	}
	for name := range got.Header {
		if len(want[name]) == 0 {
			t.Errorf("the backend got %s: %q", name, got.Header[name])
		}
	}
	for name, values := range want {
		if strings.Join(got.Header[name], "|") != values[0] {
			t.Errorf("the backend got %s: %q; expected %q", name, got.Header[name], values)
		}
	}
	// Another proxy on this machine is believed, and Turbo adds what it sees
	got, _ = askProxied(t, startServer(t), "/api/x", "X-Forwarded-For: 198.51.100.4\r\nX-Forwarded-Host: example.com\r\nX-Forwarded-Proto: https\r\n")
	if got.Header.Get("X-Forwarded-For") != "198.51.100.4, 127.0.0.1" || got.Header.Get("X-Forwarded-Host") != "example.com" || got.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("behind another proxy: %v", got.Header)
	}
}

// A backend written with an IP, localhost or a name without dots gets the Host that the visitor asked for, and one
// written with a domain, its own.
func TestProxy_HostOfTheBackend(t *testing.T) {
	initForTest(t)
	type arrival struct{ address, host, visitors string }
	arrivals := make(chan arrival, 1)
	dial := func(_ context.Context, _, address string) (net.Conn, error) { // No name leaves the test
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			if request, err := http.ReadRequest(bufio.NewReader(far)); err == nil {
				arrivals <- arrival{address, request.Host, request.Header.Get("X-Forwarded-Host")}
				io.WriteString(far, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
			}
		}()
		return near, nil
	}
	previous, transport := backends, &customNetHttp.Transport{DisableKeepAlives: true, DialContext: dial, DialTLSContext: dial}
	backends = func() *customNetHttp.Transport { return transport }
	t.Cleanup(func() { backends = previous })
	const visitors = "localhost:8443"
	cases := []struct{ target, headers, address, host string }{
		{"http://127.0.0.1:3000", "", "127.0.0.1:3000", visitors},
		{"http://[::1]:3000", "", "[::1]:3000", visitors},
		{"http://10.0.0.7", "", "10.0.0.7:80", visitors},
		{"http://localhost:3000", "", "localhost:3000", visitors},
		{"http://app:3000", "", "app:3000", visitors},
		{"http://app.office.test:3000", "", "app.office.test:3000", "app.office.test:3000"},
		{"https://api.other.test", "", "api.other.test:443", "api.other.test"},
		{"https://api.other.test/v1/{REWRITE_COMPLEMENT}", "", "api.other.test:443", "api.other.test"},
		{"=HEADER('X-Beta') == '1' ? 'https://api.other.test' : 'http://127.0.0.1:3000'", "X-Beta: 1\r\n", "api.other.test:443", "api.other.test"},
		{"=HEADER('X-Beta') == '1' ? 'https://api.other.test' : 'http://127.0.0.1:3000'", "", "127.0.0.1:3000", visitors},
	}
	base := startServer(t)
	for i, one := range cases {
		source := "/" + strconv.Itoa(i) + "/"
		addProxies(t, map[string]string{source: "proxy>" + one.target})
		response, _ := askRaw(t, base, "GET "+source+"x HTTP/1.1\r\nHost: LOCALHOST.:8443\r\n"+one.headers+"Connection: close\r\n\r\n")
		if response.StatusCode != 204 {
			t.Errorf("%s: %d", one.target, response.StatusCode)
			continue
		}
		if got := <-arrivals; got != (arrival{one.address, one.host, visitors}) {
			t.Errorf("%s: %+v; expected %+v", one.target, got, arrival{one.address, one.host, visitors})
		}
	}
}

func TestProxy_AnswerOfTheBackend(t *testing.T) {
	initForTest(t)
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		switch r.URL.Path {
		case "/api/headers":
			header.Set("Connection", "X-Secret")
			header.Set("X-Secret", "1")
			header.Set("Server", "backend/1")
			header.Set("Cache-Control", "max-age=9")
			header["Set-Cookie"] = []string{"a=1", "b=2"}
			header["Content-Type"] = nil
			io.WriteString(w, "<html>")
		case "/api/304":
			header.Set("ETag", `"x"`)
			w.WriteHeader(304)
		case "/api/500":
			w.WriteHeader(500)
			io.WriteString(w, "its own page")
		case "/api/cut":
			header.Set("Content-Length", "100")
			io.WriteString(w, "short")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
	})})
	withGlobalLock(func() {
		for name, value := range map[string]string{"Cache-Control": "no-store", "X-Path": "=urlencode(PATH)"} {
			if ok, message := subdomainContentCheckers["."](true, map[string]interface{}{name: value}, false, "localhost", ""); !ok {
				t.Fatal(name, message)
			}
		}
	})
	base := startServer(t)
	request := func(path string) string {
		return "GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	}
	response, body := askRaw(t, base, request("/api/headers"))
	if header := response.Header; response.StatusCode != 200 || body != "<html>" || header.Get("X-Secret") != "" || header.Get("Server") != serverName || header.Get("Cache-Control") != "no-store" || header.Get("X-Path") != "%2Fapi%2Fheaders" || len(header["Set-Cookie"]) != 2 || len(header["Content-Type"]) != 0 {
		t.Errorf("%d %q %v", response.StatusCode, body, header)
	}
	if response, _ = askRaw(t, base, request("/api/304")); response.StatusCode != 304 || response.Header.Get("ETag") != `"x"` {
		t.Errorf("304: %d %v", response.StatusCode, response.Header)
	}
	if response, body = askRaw(t, base, request("/api/500")); response.StatusCode != 500 || body != "its own page" {
		t.Errorf("an error of the backend: %d %q", response.StatusCode, body)
	}
	// One that ends halfway doesn't look complete
	if part, err := io.ReadAll(visit(t, base, "/api/cut").Body); err == nil {
		t.Errorf("an answer cut by the backend arrived as if it were complete: %q", part)
	}
}

func TestProxy_Expressions(t *testing.T) {
	dir := initForTest(t)
	one, two := proxyBackend(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "one "+r.RequestURI) }), proxyBackend(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "two "+r.RequestURI) })
	addProxies(t, map[string]string{
		"/canary/": "proxy>=HEADER('X-Beta') == '1' ? 'http://" + two + "' : 'http://" + one + "'",
		"/office/": "proxy>=IP == '203.0.113.7' ? 'http://" + one + "' : ''",
		"/page/":   "proxy>=IP == '203.0.113.7' ? 'http://" + one + "' : '/index.html'",
		"/pick/":   "proxy>='http://' + oneOf(QUERY('b'), ['" + one + "', '" + two + "']) +\r\n'/v2/' + REWRITE_COMPLEMENT", // As a text area sends it
		"/away/":   "='http://" + one + "'",
		"/user/":   "proxy>='http://u:p@" + one + "'", // What a text can't have either
		"/port/":   "proxy>='http://127.0.0.1:99999'",
	})
	base := startServer(t)
	for _, c := range []struct {
		path, beta string
		status     int
		body       string
	}{
		{"/canary/x", "", 200, "one /canary/x"}, {"/canary/x", "1", 200, "two /canary/x"},
		{"/office/x", "", 404, ""}, {"/page/x", "", 200, "hello"}, {"/user/x", "", 500, ""}, {"/port/x", "", 500, ""},
		{"/pick/a?b=" + two, "", 200, "two /v2/a?b=" + two}, {"/pick/a?b=evil.example", "", 500, ""},
	} {
		if status, body, _ := get(base, c.path, map[string]string{"X-Beta": c.beta}); status != c.status || c.body != "" && body != c.body {
			t.Errorf("%s (X-Beta %q): %d %q; expected %d %q", c.path, c.beta, status, body, c.status, c.body)
		}
	}
	if response, _, err := rawGet(base, "localhost", "/away/x"); err != nil || response.StatusCode != 302 || response.Header.Get("Location") != "http://"+one+"/away/x" {
		t.Errorf("the same address in a rewrite is still a redirection: %v %v", response, err)
	}

	// The visitor never chooses the backend, and the mark isn't written inside
	for source, why := range map[string]string{
		"'http://' + QUERY('h')": "the host of a proxy can only be written in the expression", "'http://' + SITE": "the host of a proxy can only be written in the expression",
		"'http://' + SUBDOMAIN + '.example.com'": "the host of a proxy can only be written in the expression", "'http://a.test' + HEADER('X')": "the host of a proxy can only be written in the expression",
		"QUERY('u')": "starts with a text", "'proxy>http://127.0.0.1:3000'": "starts with /, http:// or https://", "'ftp://a.test'": "starts with /, http:// or https://",
	} {
		withGlobalLock(func() {
			ok, message := subdomainContentCheckers["="](true, map[string]interface{}{"/no/": "proxy>=" + source}, false, "localhost", "")
			if ok || !strings.Contains(message, why) {
				t.Errorf("%s: %v %q; expected %q", source, ok, message, why)
			}
		})
	}
	// One of turbo.config that doesn't compile answers 500, and isn't lost
	loadConfig(t, dir, `{"^":{"v":"2"},"localhost":{"":{"=":{"/bad/":"proxy>='http://' + QUERY('h')"}}}}`)
	if status, _, _ := get(base, "/bad/x?h="+one, nil); status != 500 {
		t.Errorf("an expression that lets the visitor choose the backend: %d", status)
	}
}

// What the backend sends arrives as it comes, and what the visitor sends too, both at the same time; if either leaves,
// the other knows.
func TestProxy_AsItComes(t *testing.T) {
	initForTest(t)
	var left atomic.Int64
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			for next := 0; ; next++ {
				io.WriteString(w, "data: "+strconv.Itoa(next)+"\n\n")
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					left.Add(1)
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		}
		http.NewResponseController(w).EnableFullDuplex() // An echo of each piece
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		piece := make([]byte, 64)
		for {
			size, err := r.Body.Read(piece)
			w.Write(piece[:size])
			w.(http.Flusher).Flush()
			if err != nil {
				return
			}
		}
	})})
	base := startServer(t)
	response := visit(t, base, "/api/events")
	lines := bufio.NewScanner(response.Body)
	for want := 0; want < 3; want++ {
		if !lines.Scan() || lines.Text() != "data: "+strconv.Itoa(want) || !lines.Scan() {
			t.Fatalf("event %d: %q %v", want, lines.Text(), lines.Err())
		}
	}
	response.Body.Close()
	if !eventually(3*time.Second, func() bool { return left.Load() == 1 }) {
		t.Error("the visitor left, and the backend goes on")
	}

	connection, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(clientTimeout()))
	io.WriteString(connection, "POST /api/echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n")
	echo, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatalf("an answer before the body: %v", err)
	}
	for _, word := range []string{"first", "second"} {
		io.WriteString(connection, strconv.FormatInt(int64(len(word)), 16)+"\r\n"+word+"\r\n")
		got := make([]byte, len(word))
		if _, err := io.ReadFull(echo.Body, got); err != nil || string(got) != word {
			t.Fatalf("%q came back as %q: %v", word, got, err)
		}
	}
	io.WriteString(connection, "0\r\n\r\n")
	if rest, err := io.ReadAll(echo.Body); len(rest) != 0 || err != nil {
		t.Errorf("the end: %q %v", rest, err)
	}
}

// proxyWebSocket is a backend that greets and then echoes.
func proxyWebSocket(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Connection") != "Upgrade" {
		http.Error(w, "no upgrade: "+r.Header.Get("Upgrade"), 400)
		return
	}
	connection, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer connection.Close()
	io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\nhello")
	io.Copy(connection, buffered)
}

func TestProxy_WebSocket(t *testing.T) {
	initForTest(t)
	previous, end := openStreams, endOpenStreams // Those of the test: stopping ends them for good
	openStreams, endOpenStreams = context.WithCancelCause(context.Background())
	t.Cleanup(func() { openStreams, endOpenStreams = previous, end })
	addProxies(t, map[string]string{"/ws/": "proxy>http://" + proxyBackend(t, proxyWebSocket)})
	base := startServer(t)
	open := func(upgrade string) (net.Conn, *bufio.Reader, int) {
		connection, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { connection.Close() })
		connection.SetDeadline(time.Now().Add(clientTimeout()))
		io.WriteString(connection, "GET /ws/x HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\nUpgrade: "+upgrade+"\r\nSec-WebSocket-Key: eA==\r\n\r\n")
		reader := bufio.NewReader(connection)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		return connection, reader, response.StatusCode
	}
	connection, reader, status := open("websocket")
	if status != 101 {
		t.Fatalf("status %d", status)
	}
	io.WriteString(connection, "-ping")
	got := make([]byte, len("hello-ping"))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "hello-ping" {
		t.Fatalf("%q %v", got, err)
	}
	if _, _, status = open("h2c"); status != 400 { // With h2c a client could send requests that Turbo doesn't see
		t.Errorf("another change of protocol: %d", status)
	}
	// With a body that is still arriving, handing over the connection would end the program: it isn't a WebSocket, nor
	// is it with another method or HTTP/1.0
	const asks = "Host: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: eA==\r\n"
	for range 3 {
		sending, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		sending.SetDeadline(time.Now().Add(clientTimeout()))
		io.WriteString(sending, "GET /ws/x HTTP/1.1\r\n"+asks+"Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n")
		go func() {
			time.Sleep(100 * time.Millisecond)
			io.WriteString(sending, "4\r\nmore\r\n")
			time.Sleep(100 * time.Millisecond)
			io.WriteString(sending, "0\r\n\r\n")
		}()
		response, err := http.ReadResponse(bufio.NewReader(sending), nil)
		if err != nil || response.StatusCode != 400 {
			t.Fatalf("a WebSocket asked with a body: %v %v", response, err)
		}
		time.Sleep(300 * time.Millisecond)
		sending.Close()
	}
	for _, request := range []string{"POST /ws/x HTTP/1.1\r\n" + asks + "Content-Length: 4\r\n\r\nbody", "GET /ws/x HTTP/1.0\r\n" + asks + "\r\n"} {
		if response, _ := askRaw(t, base, request); response.StatusCode != 400 {
			t.Errorf("%q: %d", request, response.StatusCode)
		}
	}
	stopOpenStreams()
	if _, err := reader.ReadByte(); err == nil {
		t.Error("a WebSocket goes on after Turbo stops")
	}
}

// What one side of a WebSocket sent last arrives, though the other has already ended its own.
func TestProxy_WebSocketFarewell(t *testing.T) {
	initForTest(t)
	last := strings.Repeat("bye", 30_000)
	addProxies(t, map[string]string{"/ws/": "proxy>http://" + proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		connection, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		io.WriteString(connection, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		got, _ := io.ReadAll(buffered)
		time.Sleep(50 * time.Millisecond)
		if string(got) == last {
			io.WriteString(connection, last)
		}
	})})
	connection, err := net.Dial("tcp", strings.TrimPrefix(startServer(t), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(clientTimeout()))
	io.WriteString(connection, "GET /ws/x HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"+last)
	connection.(*net.TCPConn).CloseWrite()
	reader := bufio.NewReader(connection)
	if response, err := http.ReadResponse(reader, nil); err != nil || response.StatusCode != 101 {
		t.Fatal(response, err)
	}
	if got, err := io.ReadAll(reader); err != nil || string(got) != last {
		t.Errorf("%d bytes of %d: %v", len(got), len(last), err)
	}
}

// lateResponse says whether it was used once done with.
type lateResponse struct {
	header     customNetHttp.Header
	done, late atomic.Bool
}

func (r *lateResponse) Header() customNetHttp.Header { return r.header }
func (r *lateResponse) Write(p []byte) (int, error)  { return len(p), nil }
func (r *lateResponse) WriteHeader(int)              {}
func (r *lateResponse) SetWriteDeadline(time.Time) error {
	if r.done.Load() {
		r.late.Store(true)
	}
	return nil
}

// lateBody gives a byte at once, so that the request is sent, and another once it is told that it has arrived.
type lateBody struct {
	arrives chan struct{}
	reads   *atomic.Int64
}

func (b lateBody) Close() error { return nil }
func (b lateBody) Read(p []byte) (int, error) {
	read := b.reads.Add(1)
	if read == 2 {
		<-b.arrives
	} else if read > 2 {
		return 0, io.EOF
	}
	p[0] = 'x'
	return 1, nil
}

// The Transport reads the body on its own, and may get a piece of it once forward has returned: using the response then
// ends the program over HTTP/2.
func TestProxy_ABodyThatArrivesLate(t *testing.T) {
	initForTest(t)
	backendSilence.Store(int64(2 * time.Second))
	backend := proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex() // Answered before the body ends
		w.WriteHeader(204)
	})
	response := &lateResponse{header: customNetHttp.Header{}}
	body := lateBody{arrives: make(chan struct{}), reads: &atomic.Int64{}}
	request := &customNetHttp.Request{Method: "POST", Host: "localhost", RemoteAddr: "127.0.0.1:1", Header: customNetHttp.Header{}, ContentLength: -1, ProtoMajor: 1, ProtoMinor: 1, Body: body}
	if status, err := forward(response, request, "http://"+backend+"/x", nil, func() {}); status != 0 {
		t.Fatal(status, err)
	}
	response.done.Store(true)
	time.Sleep(300 * time.Millisecond) // The limits are only moved every quarter of a second
	close(body.arrives)
	if !eventually(3*time.Second, func() bool { return body.reads.Load() >= 2 }) {
		t.Fatal("the body wasn't read")
	}
	time.Sleep(100 * time.Millisecond)
	if response.late.Load() {
		t.Error("the response was used once forward had returned")
	}
}

// refusing is a connection with a backend that takes the headers of a request and none of its body: writing it fails at
// once, and the answer can only be read after that.
type refusing struct {
	net.Conn
	answer *strings.Reader
	failed chan struct{}
	closed atomic.Bool
	writes atomic.Int64
}

func (c *refusing) Write(p []byte) (int, error) {
	switch c.writes.Add(1) {
	case 1:
		return len(p), nil
	case 2:
		close(c.failed)
	}
	return 0, syscall.EPIPE
}

func (c *refusing) Read(p []byte) (int, error) {
	<-c.failed
	time.Sleep(50 * time.Millisecond)
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.answer.Read(p)
}

func (c *refusing) Close() error { c.closed.Store(true); return nil }

// A backend may answer before it has the whole body, and close: the visitor gets that answer, and not a 502 for what
// couldn't be written, and is told that the connection closes. Without an answer, the 502 doesn't wait.
func TestProxy_ABodyThatIsRefused(t *testing.T) {
	initForTest(t)
	answer := "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 2\r\n\r\nno"
	previous, transport := backends, &customNetHttp.Transport{DialContext: toBackend(func(context.Context, string, string) (net.Conn, error) {
		return &refusing{answer: strings.NewReader(answer), failed: make(chan struct{})}, nil
	})}
	backends = func() *customNetHttp.Transport { return transport }
	t.Cleanup(func() { backends = previous })
	addProxies(t, map[string]string{"/api/": "proxy>http://127.0.0.1:1"})
	base, piece := startServer(t), strings.Repeat("x", 20_000)
	ask := func(want int, page string) {
		t.Helper()
		for _, body := range []string{"Content-Length: 20000\r\n\r\n" + piece, "Content-Length: 40000\r\n\r\n" + piece, "Transfer-Encoding: chunked\r\n\r\n4e20\r\n" + piece + "\r\n"} {
			started := time.Now()
			response, text := askRaw(t, base, "POST /api/x HTTP/1.1\r\nHost: localhost\r\n"+body)
			if took := time.Since(started); response.StatusCode != want || !strings.Contains(text, page) || took > unwrittenWait {
				t.Errorf("%.30q: %d %.60q after %s; expected %d", body, response.StatusCode, text, took, want)
			}
			if whole := strings.Contains(body, ": 20000"); !whole && !response.Close {
				t.Errorf("%d without saying that the connection closes: %v", want, response.Header)
			}
		}
	}
	ask(401, "no")
	answer = ""
	ask(502, "502")
}

// A connection with a client whose body was read whole goes on.
func TestProxy_AConnectionIsUsedAgain(t *testing.T) {
	initForTest(t)
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, echoProxied)})
	connection, err := net.Dial("tcp", strings.TrimPrefix(startServer(t), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(clientTimeout()))
	reader := bufio.NewReader(connection)
	for i, body := range []string{"Content-Length: 4\r\n\r\nbody", "Transfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n", "Content-Length: 0\r\n\r\n"} {
		io.WriteString(connection, "POST /api/x HTTP/1.1\r\nHost: localhost\r\n"+body)
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(i, err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil || response.StatusCode != 200 || response.Close {
			t.Fatal(i, response.StatusCode, response.Header, err)
		}
	}
}

// A request that gives up doesn't leave a connection being opened with a backend that doesn't answer.
func TestProxy_AVisitorWhoLeavesWhileConnecting(t *testing.T) {
	initForTest(t)
	opening, ended := make(chan struct{}, 1), make(chan struct{}, 1)
	previous, transport := backends, &customNetHttp.Transport{DialContext: toBackend(func(ctx context.Context, _, _ string) (net.Conn, error) {
		opening <- struct{}{}
		<-ctx.Done()
		ended <- struct{}{}
		return nil, ctx.Err()
	})}
	backends = func() *customNetHttp.Transport { return transport }
	t.Cleanup(func() { backends = previous })
	addProxies(t, map[string]string{"/api/": "proxy>http://127.0.0.1:1"})
	connection, err := net.Dial("tcp", strings.TrimPrefix(startServer(t), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(connection, "GET /api/x HTTP/1.1\r\nHost: localhost\r\n\r\n")
	<-opening
	connection.Close()
	select {
	case <-ended:
	case <-time.After(clientTimeout()):
		t.Error("it is still being opened")
	}
}

func TestBackendName(t *testing.T) {
	for written, want := range map[string]string{
		"http://App.Test": "app.test:80", "https://app.test/x": "app.test:443", "http://app.test:80": "app.test:80",
		"https://app.test:8443": "app.test:8443", "http://[::1]": "[::1]:80", "http://[::1]:80": "[::1]:80",
	} {
		address, err := url.ParseRequestURI(written)
		if err != nil {
			t.Fatal(err)
		}
		if got := backendName(address); got != want {
			t.Errorf("%s: %s; expected %s", written, got, want)
		}
	}
}

// What a backend sends besides its answers isn't one, and doesn't fill the log. A status that isn't one is an error.
func TestProxy_ABackendThatBreaksTheProtocol(t *testing.T) {
	initForTest(t)
	log := captureLog(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				request, err := http.ReadRequest(bufio.NewReader(connection))
				if err != nil {
					return
				}
				if strings.HasSuffix(request.URL.Path, "/099") {
					io.WriteString(connection, "HTTP/1.1 099 Odd\r\nContent-Length: 0\r\n\r\n")
					return
				}
				io.WriteString(connection, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				time.Sleep(50 * time.Millisecond) // Once the connection is idle
				io.WriteString(connection, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmore")
				io.Copy(io.Discard, connection)
			}()
		}
	}()
	addProxies(t, map[string]string{"/api/": "proxy>http://" + listener.Addr().String()})
	base := startServer(t)
	for range 3 {
		if response := visit(t, base, "/api/x"); response.StatusCode != 200 {
			t.Errorf("status %d", response.StatusCode)
		} else if body, err := io.ReadAll(response.Body); string(body) != "ok" || err != nil {
			t.Errorf("%q %v", body, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if response := visit(t, base, "/api/099"); response.StatusCode != 502 {
		t.Errorf("a status that isn't one: %d", response.StatusCode)
	}
	if strings.Contains(log.String(), "nsolicited") {
		t.Errorf("the log has what the backend sent:\n%s", log)
	}
}

func TestProxy_WhenItCannotAnswer(t *testing.T) {
	initForTest(t)
	log := captureLog(t)
	onceAMinuteMutex.Lock() // It isn't of one directory: with -count, it would be known
	delete(onceAMinuteLogged, "proxy loop")
	onceAMinuteMutex.Unlock()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := closed.Addr().String()
	closed.Close()
	release := make(chan struct{})
	hung := proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/halfway") {
			io.WriteString(w, "some")
			w.(http.Flusher).Flush()
		}
		<-release
	})
	defer close(release)
	base := startServer(t)
	secure := httptest.NewTLSServer(http.HandlerFunc(echoProxied))
	defer secure.Close()
	secure.Config.ErrorLog = serverErrorLog
	addProxies(t, map[string]string{
		"/stopped/": "proxy>http://" + stopped, "/hung/": "proxy>http://" + hung, "/tls/": "proxy>" + secure.URL,
		"/loop/": "proxy>" + base, "/panel/": "proxy>" + base + "/admin:", // The panel isn't reached through a proxy
		"/echo/": "proxy>http://" + proxyBackend(t, echoProxied),
	})
	withGlobalLock(func() {
		subdomainContentCheckers["."](true, map[string]interface{}{"X-Site": "yes"}, false, "localhost", "")
	})
	for path, want := range map[string]int{"/stopped/x": 502, "/tls/x": 502, "/hung/x": 504, "/loop/x": 508, "/panel/x": 508} {
		silence := time.Minute // On a slow machine, TLS takes longer than what the hung one is waited for
		if want == 504 {
			silence = 300 * time.Millisecond
		}
		backendSilence.Store(int64(silence))
		response, body := askRaw(t, base, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		if response.StatusCode != want || response.Header.Get("X-Site") != "yes" || strings.Contains(body, "127.0.0.1") {
			t.Errorf("%s: %d %v %q; expected %d, with the headers of the site and without the address of the backend", path, response.StatusCode, response.Header, body, want)
		}
	}
	for _, reason := range []string{"source=/stopped/", "source=/hung/ status=504", "certificate", "backend is Turbo itself"} {
		if !strings.Contains(log.String(), reason) {
			t.Errorf("the log doesn't say %q:\n%s", reason, log)
		}
	}
	backendSilence.Store(int64(300 * time.Millisecond))
	if part, err := io.ReadAll(visit(t, base, "/hung/halfway").Body); err == nil {
		t.Errorf("an answer that stops halfway arrived as if it were complete: %q", part)
	}
	// The limit of the body, said before it is sent and found on the way
	maxBodySize.Store(1024)
	big := strings.Repeat("x", 2000)
	for _, head := range []string{"Content-Length: 2000\r\n\r\n" + big, "Transfer-Encoding: chunked\r\n\r\n7d0\r\n" + big + "\r\n0\r\n\r\n"} {
		if response, _ := askRaw(t, base, "POST /echo/x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"+head); response.StatusCode != 413 {
			t.Errorf("a body over MBB: %d", response.StatusCode)
		}
	}
	// A body cut, malformed or slower than BT or RT is the client's fault, as for a script, and the log doesn't blame the
	// backend
	errorsBefore := strings.Count(log.String(), "source=/echo/")
	halves := func(server string) {
		for _, head := range []string{"Content-Length: 100\r\n\r\nhalf", "Transfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n", "Transfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\nzz\r\n"} {
			if response, _ := askRaw(t, server, "POST /echo/x HTTP/1.1\r\nHost: localhost\r\n"+head); response.StatusCode != 400 || !response.Close {
				t.Errorf("%q: %d %v", head, response.StatusCode, response.Header)
			}
		}
	}
	halves(base)
	backendSilence.Store(int64(time.Minute))
	setTimeLimits(func(limits *customNetHttp.Timeouts) { limits.RT = 300 * time.Millisecond })
	halves(startServer(t))
	if strings.Count(log.String(), "source=/echo/") != errorsBefore || !strings.Contains(log.String(), "site=localhost source=/stopped/") {
		t.Errorf("the log blames the backend, or doesn't name the site:\n%s", log)
	}
	// One whose certificate is trusted, whatever the site's
	pool := x509.NewCertPool()
	pool.AddCert(secure.Certificate())
	previous, transport := backends, newBackends(&tls.Config{RootCAs: pool})
	backends = func() *customNetHttp.Transport { return transport }
	t.Cleanup(func() { backends = previous; transport.CloseIdleConnections() })
	if got, status := askProxied(t, base, "/tls/x", ""); status != 200 || got.URI != "/tls/x" {
		t.Errorf("a backend over TLS: %d %+v", status, got)
	}
}

// A backend that is full makes the others wait, and then says when to come back; the other backends go on.
func TestProxy_AFullBackend(t *testing.T) {
	initForTest(t)
	release := make(chan struct{})
	var held atomic.Int64
	addProxies(t, map[string]string{
		"/busy/":  "proxy>http://" + proxyBackend(t, func(w http.ResponseWriter, r *http.Request) { held.Add(1); <-release }),
		"/other/": "proxy>http://" + proxyBackend(t, echoProxied),
	})
	backendRequests.Store(16) // 4 for a client
	base := startServer(t)
	done := make(chan int, 5)
	for range 4 {
		go func() { status, _, _ := getWithin(20*time.Second, base, "/busy/x", nil); done <- status }()
	}
	if !eventually(3*time.Second, func() bool { return held.Load() == 4 }) {
		t.Fatalf("%d in the backend; expected 4", held.Load())
	}
	started := time.Now()
	response := visit(t, base, "/busy/x")
	if waited := time.Since(started); response.StatusCode != 503 || response.Header.Get("Retry-After") != "2" || waited < cgiSlotWait-100*time.Millisecond {
		t.Errorf("a fifth: %d %v after %s", response.StatusCode, response.Header, waited)
	}
	if _, status := askProxied(t, base, "/other/x", ""); status != 200 {
		t.Errorf("another backend: %d", status)
	}
	go func() { status, _, _ := getWithin(20*time.Second, base, "/busy/x", nil); done <- status }()
	time.Sleep(200 * time.Millisecond) // In the line
	close(release)
	for range 5 {
		if status := <-done; status != 200 {
			t.Errorf("one of those that had, or got, a place: %d", status)
		}
	}
}

func TestProxy_OverHTTP2(t *testing.T) {
	initForTest(t)
	addProxies(t, map[string]string{"/api/": "proxy>http://" + proxyBackend(t, echoProxied), "/no/": "proxy>http://" + proxyBackend(t, func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		w.WriteHeader(401)
	})})
	config := selfSignedLocalhost(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPSServer(config)
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}, ForceAttemptHTTP2: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	body := strings.Repeat("0123456789", 20_000)
	request, _ := http.NewRequest("PUT", "https://"+listener.Addr().String()+"/api/x?y=1", strings.NewReader(body))
	request.Host = "localhost"
	request.Header.Set("Cookie", "a=1")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var got proxied
	if err := json.NewDecoder(response.Body).Decode(&got); err != nil || response.ProtoMajor != 2 {
		t.Fatal(response.Proto, err)
	}
	if got.URI != "/api/x?y=1" || got.Host != "localhost" || got.Method != "PUT" || got.Body != body || got.Header.Get("Cookie") != "a=1" || got.Header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("%s %s of %s, with %d bytes and %v", got.Method, got.URI, got.Host, len(got.Body), got.Header)
	}
	// An answer that comes before the end of the body ends its stream, and not the connection with the others
	arriving, sending := io.Pipe()
	defer sending.Close()
	reused := false
	for path, piece := range map[string]io.Reader{"/no/x": arriving, "/api/y": nil} {
		trace := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: func(got httptrace.GotConnInfo) { reused = got.Reused }})
		request, _ := http.NewRequestWithContext(trace, "POST", "https://"+listener.Addr().String()+path, piece)
		request.Host = "localhost"
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(path, err)
		}
		response.Body.Close()
		if want := map[string]int{"/no/x": 401, "/api/y": 200}[path]; response.StatusCode != want || !reused {
			t.Errorf("%s: %d, on the same connection: %v; expected %d", path, response.StatusCode, reused, want)
		}
	}
}

// What the panel and the API do with a proxy, and what turbo.config keeps of it.
func TestProxy_FromThePanel(t *testing.T) {
	dir := initForTest(t)
	log := captureLog(t)
	handler := serverHandlerFn(false)
	password := useTestPassword(t)
	const ip = "198.51.100.30"
	token := newSession(t, ip)
	ask := func(action string, fields ...string) string {
		form := url.Values{"s": {"localhost"}, "d": {""}}
		for i := 0; i < len(fields); i += 2 {
			form.Set(fields[i], fields[i+1])
		}
		answer := apiFrom(handler, ip, token, "/admin:inside:"+action+"?"+form.Encode())
		return strconv.Itoa(answer.code) + " " + answer.body.String()
	}
	const target = "proxy>http://127.0.0.1:3000"
	const needsC, needsB = "400 Missing data: the current password (c)", "400 Missing data: the current password (b)"
	for _, step := range []struct {
		want, action string
		fields       []string
	}{
		{needsC, "addRewrite", []string{"a", "/api/", "b", target}},
		{"200 Proxy created", "addRewrite", []string{"a", "/api/", "b", target, "c", password}},
		{"400 Proxy unchanged", "addRewrite", []string{"a", "/api/", "b", target, "c", password}},
		{"200 Proxy changed", "addRewrite", []string{"a", "/api/", "b", target + "/{REWRITE_COMPLEMENT}", "c", password}},
		{needsC, "addRewrite", []string{"a", "/by/", "b", "proxy>=IP == '1.2.3.4' ? 'http://127.0.0.1:3000' : ''"}},
		{"200 Proxy created", "addRewrite", []string{"a", "/by/", "b", "proxy>=IP == '1.2.3.4' ? 'http://127.0.0.1:3000' : ''", "c", password}},
		// What is put in its endpoint or inside it covers a part of the backend
		{needsC, "addRewrite", []string{"a", "/api/private/", "b", "/index.html"}},
		{needsC, "addRewrite", []string{"a", "/API/private/", "b", "/index.html"}},
		{needsC, "addRewrite", []string{"a", "/Api", "b", "/index.html"}},
		{needsC, "addRewrite", []string{"a", "/api", "b", "/index.html"}},
		{needsC, "addRewrite", []string{"a", "/api/", "b", "/index.html"}},
		{"200 Rewrite created", "addRewrite", []string{"a", "/apiary/", "b", "/index.html"}},
		{"200 Rewrite created", "addRewrite", []string{"a", "/api/private/", "b", "/index.html", "c", password}},
		{needsB, "delRewrite", []string{"a", "/api/private/"}},
		{needsB, "delRewrite", []string{"a", "/api/"}},
		{needsB, "delRewrite", []string{"a", "/by/"}},
		{"400 Wrong current password", "delRewrite", []string{"a", "/api/", "b", "another"}},
		{"200 Proxy deleted", "delRewrite", []string{"a", "/by/", "b", password}},
		{"200 Rewrite deleted", "delRewrite", []string{"a", "/apiary/"}},
		{"400 The backend of a proxy must start with http:// or https://", "addRewrite", []string{"a", "/x/", "b", "proxy>127.0.0.1:3000", "c", password}},
		{"400 The backend of a proxy must start with http:// or https://", "addRewrite", []string{"a", "/x/", "b", "proxy>/x", "c", password}},
		{"400 The host of a proxy is written as it is: without keywords, users nor passwords", "addRewrite", []string{"a", "/x/", "b", "proxy>http://{SITE}:3000", "c", password}},
		{"400 The host of a proxy is written as it is: without keywords, users nor passwords", "addRewrite", []string{"a", "/x/", "b", "proxy>http://u:p@h", "c", password}},
		{"400 The port of a proxy goes from 1 to 65535", "addRewrite", []string{"a", "/x/", "b", "proxy>http://h:99999", "c", password}},
		{"200 Proxy created", "addRewrite", []string{"a", "/one/", "b", target + "/", "c", password}},
	} {
		if got := ask(step.action, step.fields...); got != step.want {
			t.Errorf("%s %v: %q; expected %q", step.action, step.fields, got, step.want)
		}
	}
	if warnings := strings.Count(log.String(), "Proxy whose target has a path without keywords"); warnings != 1 || !strings.Contains(log.String(), "source=/one/") {
		t.Errorf("%d warnings of a target of one path; expected that of /one/:\n%s", warnings, log)
	}
	if !saveDefaultConfig() {
		t.Error("not saved")
	}
	rewrites := savedConfig(t, dir)["localhost"][""].(map[string]interface{})["="].(map[string]interface{})
	if len(rewrites) != 3 || rewrites["/api/"] != target+"/{REWRITE_COMPLEMENT}" || rewrites["/one/"] != target+"/" || rewrites["/api/private/"] != "/index.html" {
		t.Errorf("saved: %v", rewrites)
	}
}

func TestProxy_WhatTurboConfigMayHave(t *testing.T) {
	dir := initForTest(t)
	log := captureLog(t)
	backend := proxyBackend(t, echoProxied)
	expression := `proxy>=METHOD == 'GET' ? 'http://` + backend + `' : ''`
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"BT":"2m0s","BR":"100000"},"localhost":{"":{"=":{"/a/":"proxy>http://`+backend+`","/b/":`+jsonString(expression)+`,"/c/":"proxy>127.0.0.1:3000","/d/":"proxy>http://h:0"}}}}`)
	base := startServer(t)
	for path, want := range map[string]int{"/a/x": 200, "/b/x": 200, "/c/x": 404, "/d/x": 404} {
		if _, status := askProxied(t, base, path, ""); status != want {
			t.Errorf("%s: %d; expected %d", path, status, want)
		}
	}
	if strings.Count(log.String(), "list=proxy") != 2 {
		t.Errorf("the log has to name the two that were discarded:\n%s", log)
	}
	if time.Duration(backendSilence.Load()) != 2*time.Minute || backendRequests.Load() != 1024 {
		t.Errorf("BT %s, BR %d", time.Duration(backendSilence.Load()), backendRequests.Load())
	}
	var kept map[string]map[string]string
	withReadLock(func() {
		if err := json.Unmarshal([]byte("{"+subdomainLists("localhost", "")+"}"), &kept); err != nil {
			t.Error(err)
		}
	})
	if kept["="]["/b/"] != expression || kept["="]["/a/"] != "proxy>http://"+backend {
		t.Errorf("as it is written: %v", kept["="])
	}
}
