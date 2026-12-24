package server

// Review of v2.5.5: what the answer of a file carries.

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255KeepingHeaders are headers of a site that say how long its answers are to be kept, or how to take their body.
var r255KeepingHeaders = map[string]string{
	"Cache-Control":             "=EXT in ['css', 'html'] ? 'public, max-age=3600' : 'no-cache'", // Computed for each request
	"Expires":                   "Thu, 31 Dec 2037 23:55:55 GMT",
	"CDN-Cache-Control":         "max-age=3600",
	"ExampleCDN-Cache-Control":  "max-age=3600", // Of one CDN, by its name
	"Surrogate-Control":         "max-age=3600",
	"X-Accel-Expires":           "3600",
	"Content-Disposition":       "inline",
	"X-Frame-Options":           "DENY", // The only one that an error keeps
	"X-Example-Of-Another-Kind": "1",
}

// r255CheckKeeping checks which of r255KeepingHeaders an answer carries: all of them, or only those that an error keeps.
func r255CheckKeeping(t *testing.T, what string, header http.Header, all bool) {
	t.Helper()
	for name := range r255KeepingHeaders {
		kept := name == "X-Frame-Options" || name == "X-Example-Of-Another-Kind"
		if got := header.Get(name); (got != "") != (all || kept) {
			t.Errorf("%s: %s %q; expected it: %v", what, name, got, all || kept)
		}
	}
	if !all { // Nor those that Turbo and Go set for the file
		for _, name := range []string{"Etag", "Last-Modified", "Content-Encoding", "Accept-Ranges"} {
			if got := header.Get(name); got != "" {
				t.Errorf("%s: %s %q, which is the file's", what, name, got)
			}
		}
	}
}

// r255FilesSite leaves localhost with files that are served in each of the ways there are (as they are, by their
// precompressed copy, and an index.html that isn't the index of its folder by its name), and r255KeepingHeaders.
func r255FilesSite(t *testing.T) {
	t.Helper()
	dir := initForTest(t)
	os.MkdirAll(dir+"localhost/@/folder", 0755)
	for name, content := range map[string]string{
		"a.css": "body { margin: 0 }", "small.css": "p { margin: 0 }", "small.css.br": "BR-OF-SMALL",
		"folder/home.html": "HOME", "folder/index.html": "INDEX",
	} {
		if err := os.WriteFile(dir+"localhost/@/"+name, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	withGlobalLock(func() {
		indexFiles["localhost"] = map[string]int{}
		addIndex("localhost", "home.html")
		addIndex("localhost", "index.html")
	})
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	addSiteHeaders(t, r255KeepingHeaders)
}

// M2: an error of a file went out with the headers of its site that say how long to keep the file. A request with
// "If-Match: "x"", which anyone can make, was answered with an empty 412 that carried them all, and a cache in front of
// Turbo could keep it in the place of the file, for every visitor; a range outside the file, with a 416 that carried
// those that Go doesn't take out. The answers that are the file, or that say that it hasn't changed, carry them.
func TestR255_M2_AnErrorOfAFileIsNotToBeKept(t *testing.T) {
	r255FilesSite(t)
	base := startServer(t)
	cfg := selfSignedTLS(t)
	secure := &customNetHttp.Server{Handler: customNetHttp.HandlerFunc(serverHandlerFn(true)), TLSConfig: cfg, ConnState: connHandler}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	go secure.Serve(listener)
	t.Cleanup(func() { secure.Close() })
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true} // #nosec G402 -- self-signed test certificate
	defer transport.CloseIdleConnections()
	const past, future = "Mon, 01 Jan 2001 00:00:00 GMT", "Fri, 01 Jan 2100 00:00:00 GMT"
	for protocol, c := range map[string]struct {
		client *http.Client
		base   string
	}{
		"HTTP/1": {&http.Client{Timeout: 10 * time.Second}, base},
		"HTTP/2": {&http.Client{Transport: transport, Timeout: 10 * time.Second}, "https://" + listener.Addr().String()},
	} {
		for _, file := range []struct{ how, path, encoding, content string }{
			{"a file", "/a.css", "", "body { margin: 0 }"}, {"its precompressed copy", "/small.css", "br", "BR-OF-SMALL"},
			{"the index of a folder", "/folder/", "", "HOME"}, {"an index.html by its name", "/folder/index.html", "", "INDEX"},
		} {
			for _, asked := range []struct {
				method, name, value string
				status              int
			}{
				{"GET", "", "", 200}, {"HEAD", "", "", 200}, {"GET", "If-Match", "*", 200}, {"GET", "Range", "bytes=0-1", 206},
				{"GET", "If-None-Match", "*", 304}, {"GET", "If-Modified-Since", future, 304},
				{"GET", "If-Match", `"x"`, 412}, {"HEAD", "If-Match", `"x"`, 412}, {"GET", "If-Unmodified-Since", past, 412},
				{"GET", "Range", "bytes=9999-", 416}, {"HEAD", "Range", "bytes=9999-", 416}, {"GET", "Range", "lines=1", 416},
			} {
				what := protocol + ", " + file.how + ", " + asked.method + " " + asked.name + " " + asked.value
				request, _ := http.NewRequest(asked.method, c.base+file.path, nil)
				request.Host = "localhost"
				if file.encoding != "" {
					request.Header.Set("Accept-Encoding", file.encoding)
				}
				if asked.name != "" {
					request.Header.Set(asked.name, asked.value)
				}
				response, err := c.client.Do(request)
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				body, _ := io.ReadAll(response.Body)
				response.Body.Close()
				if response.StatusCode != asked.status || !strings.HasPrefix(response.Proto, protocol) {
					t.Errorf("%s: %s %d; expected %s and %d", what, response.Proto, response.StatusCode, protocol, asked.status)
					continue
				}
				r255CheckKeeping(t, what, response.Header, asked.status < 400)
				switch {
				case asked.status == 200 && asked.method == "GET" && string(body) != file.content:
					t.Errorf("%s: %q; expected %q", what, body, file.content)
				case asked.status == 412 && len(body) != 0:
					t.Errorf("%s: %q; expected no body", what, body)
				case asked.status == 416 && asked.method == "GET" && !isTemplate(string(body), "416"):
					t.Errorf("%s: %q; expected the template", what, body)
				case asked.status == 416 && asked.value == "bytes=9999-" && !strings.HasPrefix(response.Header.Get("Content-Range"), "bytes */"):
					t.Errorf("%s: Content-Range %q; expected the size of the file", what, response.Header.Get("Content-Range"))
				}
			}
		}
	}
}

// M2: neither is an error page of Turbo in the place of a script's answer: it did without those headers already, but not
// without those that name one CDN.
func TestR255_M2_AnErrorPageOfAScriptIsNotToBeKept(t *testing.T) {
	r255FilesSite(t)
	dir := sitesDir.Get()
	if err := os.WriteFile(dir+"localhost/@/page.php", []byte("<?php"), 0644); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { preprocessors["localhost"] = map[string]string{"php": "cgi>" + dir + "missing"} })
	recorder := &responseRecorder{}
	request := benchRequest("localhost", "/page.php", "203.0.113.9:40000")
	request.Body = customNetHttp.NoBody
	serverHandlerFn(false)(recorder, request)
	if recorder.code != 500 {
		t.Fatalf("a script whose program isn't there: %d; expected 500", recorder.code)
	}
	r255CheckKeeping(t, "a script whose program isn't there", http.Header(recorder.header), false)
}

// r255ReaderFrom is a response that takes files by itself, as the server's does (sendfile).
type r255ReaderFrom struct {
	responseRecorder
	taken int64
}

func (r *r255ReaderFrom) ReadFrom(source io.Reader) (int64, error) {
	n, err := io.Copy(&r.body, source)
	r.taken += n
	return n, err
}

// M2: a file is still handed over to the server whole, which copies it without bringing it into Turbo.
func TestR255_M2_AFileIsStillCopiedByTheServer(t *testing.T) {
	r255FilesSite(t)
	handler := serverHandlerFn(false)
	for path, content := range map[string]string{"/a.css": "body { margin: 0 }", "/small.css": "BR-OF-SMALL", "/folder/": "HOME", "/folder/index.html": "INDEX"} {
		recorder := &r255ReaderFrom{}
		request := benchRequest("localhost", path, "203.0.113.9:40000")
		request.Body = customNetHttp.NoBody
		request.Header.Set("Accept-Encoding", "br")
		handler(recorder, request)
		if recorder.code != 200 || recorder.body.String() != content || recorder.taken != int64(len(content)) {
			t.Errorf("%s: %d %q, %d bytes copied by the server; expected 200 and the %d of %q", path, recorder.code, recorder.body.String(), recorder.taken, len(content), content)
		}
	}
}
