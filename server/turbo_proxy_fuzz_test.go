package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"turbo/customNetHttp"
)

// FuzzProxyTarget: with any request, a proxy only opens connections with its own backend, sends it one request, and never
// one out of the path that its target has.
func FuzzProxyTarget(f *testing.F) {
	for _, uri := range []string{
		"/api/x?y=1", "/strip/@evil.example/x", "/strip//evil.example/", "/strip/:80@evil", "/strip/%2F%2Fevil.example",
		"/base/%2e%2e/x", "/base/..%2f..%2fx", "/base/.%2e/x", "/strip/\\evil", "/base/?../x", "/base/x#@evil.example/",
		"/strip/\r\nHost: evil", "/api/\u00f1 x", "/base/a:b/con/x.", "/strip/?a=1 HTTP/1.1", "/pick/127.0.0.1:3005", "/pick/evil",
		"/word/evil.example", "/base/%5c..%5cx", "/base/x%00", "/api/..%2f", "/base//x", "/base/%252e%252e/x",
	} {
		f.Add(uri)
	}
	initForTest(f)
	serverRequestLimits.CII.Store(1 << 40)
	withGlobalLock(func() {
		ok, message := subdomainContentCheckers["="](true, map[string]interface{}{"/api/": "proxy>http://127.0.0.1:3000"}, false, "localhost", "")
		if !ok {
			f.Fatal(message)
		}
		for source, target := range map[string]string{
			"/strip/": "proxy>http://127.0.0.1:3001/{REWRITE_COMPLEMENT}",
			"/base/":  "proxy>http://127.0.0.1:3002/v1/{REWRITE_COMPLEMENT}?role=user",
			"/word/":  "proxy>http://127.0.0.1:3003/v1/{FILE}/{DIR}/x?file={FILE}",
			"/pick/":  "proxy>='http://' + oneOf(FILE, ['127.0.0.1:3004', '127.0.0.1:3005']) + '/v1/' + REWRITE_COMPLEMENT",
		} {
			if ok, message := subdomainContentCheckers["="](true, map[string]interface{}{source: target}, false, "localhost", ""); !ok {
				f.Fatal(source, message)
			}
		}
	})
	type visit struct{ address, asked, problem string }
	visits := make(chan visit, 16)
	transport := &customNetHttp.Transport{DisableKeepAlives: true, DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			reader := bufio.NewReader(far)
			request, err := http.ReadRequest(reader)
			if err != nil {
				visits <- visit{address: address, problem: err.Error()}
				return
			}
			one := visit{address: address, asked: request.RequestURI}
			if reader.Buffered() > 0 {
				one.problem = "more than one request"
			}
			visits <- one
			_, _ = io.WriteString(far, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}()
		return near, nil
	}}
	previous := backends
	backends = func() *customNetHttp.Transport { return transport }
	f.Cleanup(func() { backends = previous })
	handler := serverHandlerFn(false)
	f.Fuzz(func(t *testing.T, uri string) {
		if uri == "" || uri[0] != '/' {
			return
		}
		address, err := url.ParseRequestURI(uri) // As the server does with the first line
		if err != nil {
			return
		}
		request := (&customNetHttp.Request{Method: "GET", RequestURI: uri, URL: address, Host: "localhost", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, RemoteAddr: "203.0.113.9:40000", Header: customNetHttp.Header{}, Body: customNetHttp.NoBody}).WithContext(context.Background())
		recorder := &responseRecorder{}
		handler(recorder, request)
		select {
		case one := <-visits:
			if one.problem != "" {
				t.Fatalf("%q: %s", uri, one.problem)
			}
			if len(one.address) != 14 || one.address[:13] != "127.0.0.1:300" || one.address[13] > '5' {
				t.Fatalf("%q opened %q", uri, one.address)
			}
			path, _, _ := strings.Cut(one.asked, "?")
			decoded, err := url.PathUnescape(path)
			if err != nil || path == "" || path[0] != '/' {
				t.Fatalf("%q asked for %q", uri, one.asked)
			}
			for _, segment := range strings.FieldsFunc(decoded, func(r rune) bool { return r == '/' || r == '\\' }) {
				if segment == ".." {
					t.Fatalf("%q asked for %q", uri, one.asked)
				}
			}
			if one.address[13] >= '2' && !strings.HasPrefix(path, "/v1/") {
				t.Fatalf("%q asked for %q, out of /v1/", uri, one.asked)
			}
			if one.address[13] == '2' && !strings.HasPrefix(one.asked[len(path):], "?role=user") {
				t.Fatalf("%q asked for %q, without the parameter of the target", uri, one.asked)
			}
		default:
		}
	})
}
