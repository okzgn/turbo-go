package server

// The tests of I30 of the review of v2.5.5: a file that opened and then couldn't be read (a disk that fails, a part of it
// that another program keeps for itself, a file written again in its place) was a 200 cut halfway, with nothing in the log,
// and a whole one for whoever got no length of it.

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255FileServers are three servers with the handler that handler gives, by the protocol that their clients speak, and how
// each of their answers ends: true if it is cut.
func r255FileServers(t *testing.T, handler func(overTLS bool) func(customNetHttp.ResponseWriter, *customNetHttp.Request)) (map[string]r255Server, chan bool) {
	t.Helper()
	ends := make(chan bool, 100)
	told := func(overTLS bool) customNetHttp.HandlerFunc {
		serve := handler(overTLS)
		return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
			defer func() {
				failure := recover()
				ends <- failure == customNetHttp.ErrAbortHandler
				if failure != nil {
					panic(failure)
				}
			}()
			serve(w, r)
		}
	}
	config := selfSignedTLS(t)
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	secure, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	plainServer, secureServer := &customNetHttp.Server{Handler: told(false), ConnState: connHandler}, newHTTPSServer(config)
	secureServer.Handler = told(true)
	var serving sync.WaitGroup
	serving.Go(func() { plainServer.Serve(plain) })
	serving.Go(func() { secureServer.Serve(secure) })
	t.Cleanup(func() { plainServer.Close(); secureServer.Close(); serving.Wait() })
	client := func(transport *http.Transport) *http.Client {
		transport.TLSClientConfig, transport.DisableCompression = &tls.Config{InsecureSkipVerify: true}, true // #nosec G402 -- self-signed test certificate
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: time.Minute}
	}
	return map[string]r255Server{
		"HTTP/1":          {"http://" + plain.Addr().String(), client(&http.Transport{})},
		"HTTP/1 with TLS": {"https://" + secure.Addr().String(), client(&http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}})},
		"HTTP/2":          {"https://" + secure.Addr().String(), client(&http.Transport{ForceAttemptHTTP2: true})},
	}, ends
}

// r255FileAnswer is what a visitor gets of a file: cut is whether it sees that it isn't whole, and opened, whether its
// connection is a new one.
type r255FileAnswer struct {
	status      int
	header      http.Header
	body        []byte
	cut, opened bool
}

// r255AskFile asks a server for a path of localhost. With midway, it calls it once some of the answer has arrived.
func r255AskFile(t *testing.T, server r255Server, method, path string, midway func(), headers ...string) (answer r255FileAnswer) {
	t.Helper()
	request, err := http.NewRequest(method, server.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(got httptrace.GotConnInfo) { answer.opened = !got.Reused }}))
	request.Host = "localhost"
	for i := 0; i < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}
	response, err := server.client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer response.Body.Close()
	answer.status, answer.header = response.StatusCode, response.Header
	var body bytes.Buffer
	if midway != nil {
		if _, err := io.CopyN(&body, response.Body, 100000); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		midway()
	}
	_, err = io.Copy(&body, response.Body)
	answer.body, answer.cut = body.Bytes(), err != nil
	return answer
}

// r255Noise is a content in which every piece differs from the others.
func r255Noise(size int) []byte {
	content := make([]byte, size)
	rand.New(rand.NewSource(int64(size))).Read(content)
	return content
}

// r255NewSite is the name of a site of which the log has said nothing yet.
func r255NewSite() string { return "site-" + strconv.FormatInt(time.Now().UnixNano(), 36) }

// r255PartlyRead is a file of a disk that fails in a part of it: with once, only the first time.
type r255PartlyRead struct {
	content  *bytes.Reader
	from, to int64
	once     bool
	why      error // syscall.EIO, without one
	taken    int   // How much of it has been read
}

func (file *r255PartlyRead) Seek(offset int64, whence int) (int64, error) {
	return file.content.Seek(offset, whence)
}

func (file *r255PartlyRead) Read(p []byte) (int, error) {
	at := file.content.Size() - int64(file.content.Len())
	if at < file.from {
		p = p[:min(int64(len(p)), file.from-at)]
	} else if at < file.to {
		if file.once {
			file.to = 0
		}
		if file.why != nil {
			return 0, file.why
		}
		return 0, &fs.PathError{Op: "read", Path: "the name of the file", Err: syscall.EIO}
	}
	size, err := file.content.Read(p)
	file.taken += size
	return size, err
}

// I30: a file whose first piece can't be read gets the 503 of one that doesn't open, whatever is asked for of it, and one that
// fails later is cut, which its visitor sees with any protocol, also when the answer declares no length. The log says it,
// without the name that the error has. For a HEAD, the same answer as for a GET.
func TestR255_I30_AFileThatFails(t *testing.T) {
	initForTest(t)
	logs, clock := captureLog(t), r255Clock(t)
	site, content, modified := r255NewSite(), r255Noise(100000), time.Now().Add(-time.Hour)
	var file *r255PartlyRead
	var encoding string
	servers, ends := r255FileServers(t, func(bool) func(customNetHttp.ResponseWriter, *customNetHttp.Request) {
		return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
			for name, value := range map[string]string{"Cache-Control": "max-age=3600", "CDN-Cache-Control": "max-age=3600", "Etag": `"x"`, "X-Frame-Options": "DENY"} {
				w.Header().Set(name, value)
			}
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			answer, asked := newFileResponse(w, r) // As serve does
			customNetHttp.ServeContent(answer, asked, "page.html", modified, file)
			answer.end(site, "/page.html")
		}
	})
	const piece = 32 << 10
	for _, test := range []struct {
		what     string
		from, to int64
		asked    string
		status   int
		cut      bool
	}{
		{"all of it", 0, 0, "", 200, false},
		{"nothing of it", 0, 100000, "", 503, false},
		{"not its first byte", 0, 1, "", 503, false},
		{"not the last byte of its first piece", piece - 1, piece, "", 503, false},
		{"nothing after its first piece", piece, 100000, "", 200, true},
		{"not a byte in the middle", 50000, 50001, "", 200, true},
		{"not its last byte", 99999, 100000, "", 200, true},
		{"a range of what can", 50000, 50001, "bytes=100-40099", 206, false},
		{"a range of what can, after it", 50000, 50001, "bytes=50001-", 206, false},
		{"a range of what can't", 50000, 50001, "bytes=50000-50009", 503, false},
		{"a range that ends in it", 50000, 50001, "bytes=10-50000", 206, true},
		{"ranges of what can", 50000, 50001, "bytes=0-9,60000-60009", 206, false},
		{"ranges, and one of them can't", 50000, 50001, "bytes=0-9,50000-50009", 503, false},
		{"ranges, and one of them can't, after the first piece", 50000, 50001, "bytes=0-39999,50000-50009", 206, true},
		{"what it isn't asked for", 0, 100000, "bytes=100000-", 416, false},
	} {
		for _, encoding = range []string{"", "x-test"} {
			for protocol, server := range servers {
				for _, method := range []string{"GET", "HEAD"} {
					what := fmt.Sprintf("%s, %s, %q, %s", test.what, protocol, encoding, method)
					atomic.AddInt64(clock, int64(time.Minute))
					logs.Reset()
					file = &r255PartlyRead{content: bytes.NewReader(content), from: test.from, to: test.to}
					var headers []string
					if test.asked != "" {
						headers = []string{"Range", test.asked}
					}
					answer, cut := r255AskFile(t, server, method, "/page.html", nil, headers...), test.cut && method == "GET"
					if ended := <-ends; answer.status != test.status || answer.cut != cut || ended != cut {
						t.Errorf("%s: %d, cut %v (for the server, %v); expected %d, cut %v", what, answer.status, answer.cut, ended, test.status, cut)
						continue
					}
					if answer.header.Get("X-Frame-Options") != "DENY" {
						t.Errorf("%s: without the site's own header", what)
					}
					var lines []string
					switch {
					case test.status == 503:
						lines = r255Lines(logs, "can't be read: 503", "site="+site+" ", "path=/page.html", syscall.EIO.Error())
						if answer.header.Get("Retry-After") != "2" || method == "GET" && !isTemplate(string(answer.body), "503") {
							t.Errorf("%s: Retry-After %q, %.40q", what, answer.header.Get("Retry-After"), answer.body)
						}
						for _, name := range []string{"Cache-Control", "Cdn-Cache-Control", "Etag", "Last-Modified", "Content-Encoding", "Accept-Ranges", "Content-Range"} {
							if value := answer.header.Get(name); value != "" {
								t.Errorf("%s: a 503 with %s: %s", what, name, value)
							}
						}
					case test.status == 416:
					default:
						if cut {
							lines = r255Lines(logs, "couldn't be read to its end: its answer was cut", "site="+site+" ", "path=/page.html", syscall.EIO.Error())
						}
						if answer.header.Get("Cache-Control") != "max-age=3600" || answer.header.Get("Content-Encoding") != encoding || answer.header.Get("Accept-Ranges") != "bytes" {
							t.Errorf("%s: its headers aren't those of the file: %v", what, answer.header)
						}
						if start, one := map[string]int{"": 0, "bytes=100-40099": 100, "bytes=50001-": 50001, "bytes=10-50000": 10}[test.asked]; one && method == "GET" {
							end := map[string]int{"": len(content), "bytes=100-40099": 40100, "bytes=50001-": len(content)}[test.asked]
							if cut {
								end = int(test.from)
							}
							if !bytes.Equal(answer.body, content[start:end]) {
								t.Errorf("%s: %d bytes, which aren't the %d that can be read", what, len(answer.body), end-start)
							}
						}
					}
					if all := strings.Count(logs.String(), "\n"); all != len(lines) || all > 1 || (test.status == 503 || cut) != (all == 1) || strings.Contains(logs.String(), "the name of") {
						t.Errorf("%s: the log: %q", what, logs)
					}
					if method == "HEAD" && (len(answer.body) != 0 || file.taken > piece) {
						t.Errorf("%s: %d bytes of body, and %d read", what, len(answer.body), file.taken)
					}
				}
			}
		}
	}
}

// I30: also a failure that doesn't come again is seen, and the log says it once a minute for each site and reason.
func TestR255_I30_AFailureThatPasses(t *testing.T) {
	initForTest(t)
	logs, clock := captureLog(t), r255Clock(t)
	site, content := r255NewSite(), r255Noise(100000)
	var file *r255PartlyRead
	servers, ends := r255FileServers(t, func(bool) func(customNetHttp.ResponseWriter, *customNetHttp.Request) {
		return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
			answer, asked := newFileResponse(w, r)
			customNetHttp.ServeContent(answer, asked, "file.bin", time.Time{}, file)
			answer.end(site, "/file.bin")
		}
	})
	for protocol, server := range servers {
		atomic.AddInt64(clock, int64(time.Minute))
		logs.Reset()
		for _, why := range []error{nil, nil, errors.New("another reason"), nil} {
			file = &r255PartlyRead{content: bytes.NewReader(content), from: 70000, to: 70001, once: true, why: why}
			if answer := r255AskFile(t, server, "GET", "/file.bin", nil); !answer.cut || !<-ends || !bytes.HasPrefix(content, answer.body) {
				t.Errorf("%s: cut %v, %d bytes; expected it cut", protocol, answer.cut, len(answer.body))
			}
			file.content.Seek(0, io.SeekStart)
			if answer := r255AskFile(t, server, "GET", "/file.bin", nil); answer.cut || <-ends || !bytes.Equal(content, answer.body) || answer.opened != (protocol != "HTTP/2") {
				t.Errorf("%s, again: cut %v, %d bytes, a new connection %v", protocol, answer.cut, len(answer.body), answer.opened)
			}
		}
		if lines := r255Lines(logs, "its answer was cut"); len(lines) != 2 || !strings.Contains(lines[1], "another reason") {
			t.Errorf("%s: the log: %q; expected a line for each reason", protocol, lines)
		}
	}
}

// r255LongFiles is a site with a long file, long.bin, which is also what /moved/index.html leads to, and the compressed copy of
// one, long.js.br. They are longer than all that the system keeps of what a visitor hasn't read.
func r255LongFiles(t *testing.T) (c *r255Contents, names map[string]string) {
	t.Helper()
	c = r255ContentsSite(t)
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	addSiteRewrites(t, map[string]string{"/moved/index.html": "/long.bin"})
	names = map[string]string{"/long.bin": "long.bin", "/moved/index.html": "long.bin", "/long.js": "long.js.br"}
	for _, name := range []string{"long.bin", "long.js", "long.js.br"} {
		c.write(name, "")
		r255Resize(t, c.root+name, r255Long)
	}
	return c, names
}

const r255Long = 64 << 20

func r255Resize(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
}

// I30: a file written again in its place while it is being sent, now shorter: its answer is cut, which also shows without a
// length, whoever copies it (the system does by itself the compressed copy and the file of a rewrite, over HTTP/1), and the
// log says which file it was.
func TestR255_I30_AFileThatGetsShorter(t *testing.T) {
	c, names := r255LongFiles(t)
	clock := r255Clock(t)
	servers, ends := r255FileServers(t, serverHandlerFn)
	for _, encoded := range []bool{false, true} {
		if encoded {
			addSiteHeaders(t, map[string]string{"Content-Encoding": "x-test"})
			delete(names, "/long.js") // Its copy isn't served then
		}
		for path, name := range names {
			for protocol, server := range servers {
				atomic.AddInt64(clock, int64(time.Minute))
				c.logs.Reset()
				answer := r255AskFile(t, server, "GET", path, func() { r255Resize(t, c.root+name, 1<<20) }, "Accept-Encoding", "br")
				r255Resize(t, c.root+name, r255Long)
				if ended := <-ends; answer.status != 200 || !answer.cut || !ended {
					t.Errorf("%s, %s: %d, cut %v (for the server, %v), %d bytes; expected it cut", path, protocol, answer.status, answer.cut, ended, len(answer.body))
				}
				if declared := answer.header.Get("Content-Length"); (declared == "") != encoded {
					t.Errorf("%s, %s: Content-Length %q", path, protocol, declared)
				}
				if lines := r255Lines(c.logs, "its answer was cut", "path=/"+name, "shorter"); len(lines) != 1 || strings.Count(c.logs.String(), "\n") != 1 {
					t.Errorf("%s, %s: the log: %q; expected a line with /%s", path, protocol, c.logs, name)
				}
			}
		}
	}
}

// I30: a visitor that goes away, or that doesn't read what it asked for in the time that there is for it, isn't a failure of
// the file: nothing goes to the log.
func TestR255_I30_AVisitorThatGoesAway(t *testing.T) {
	c, names := r255LongFiles(t)
	servers, ends := r255FileServers(t, serverHandlerFn)
	previous := fileWriteTimeout.Load()
	t.Cleanup(func() { fileWriteTimeout.Store(previous) })
	const limit = 200 * time.Millisecond
	for _, slow := range []bool{false, true} {
		fileWriteTimeout.Store(0)
		if slow {
			fileWriteTimeout.Store(int64(limit))
		}
		var bodies []io.Closer
		asked := 0
		for path := range names {
			for protocol, server := range servers {
				request, err := http.NewRequest("GET", server.base+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				request.Host = "localhost"
				request.Header.Set("Accept-Encoding", "br")
				asked++
				response, err := server.client.Do(request)
				if err == nil {
					bodies = append(bodies, response.Body)
					_, err = io.CopyN(io.Discard, response.Body, 100000)
				}
				if err != nil && !slow { // In a busy machine, its time may be over by now
					t.Fatalf("%s, %s: %v", path, protocol, err)
				}
			}
		}
		if slow {
			time.Sleep(2 * limit) // They all ran out of time; then they go away, which Go waits for with TLS (5 s)
		}
		for _, body := range bodies {
			body.Close()
		}
		for range asked {
			select {
			case cut := <-ends:
				if cut {
					t.Errorf("slow %v: the server cut one", slow)
				}
			case <-time.After(20 * time.Second):
				t.Fatalf("slow %v: one is still being sent", slow)
			}
		}
	}
	if c.logs.String() != "" {
		t.Errorf("the log: %q; expected nothing", c.logs)
	}
}

// I30: what can be read goes whole, to the byte, with its length and whatever its size is around the pieces in which it is
// sent: as it is, compressed already and by a rewrite; all of it, a range and several; and with the same headers for a HEAD.
func TestR255_I30_AFileThatIsWhole(t *testing.T) {
	c := r255ContentsSite(t)
	serverRequestLimits.CII.Store(1 << 40) // Not the limit of requests per IP
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	contents, encoded := map[string][]byte{}, map[string]string{}
	for _, size := range []int{0, 1, 511, 512, 513, 4096, 32767, 32768, 32769, 65536, 100001, 1<<20 + 7} {
		name, text := "f"+strconv.Itoa(size), r255Noise(size)
		c.write(name+".bin", string(text))
		addSiteRewrites(t, map[string]string{"/moved/" + name + "/index.html": "/" + name + ".bin"})
		contents["/"+name+".bin"], contents["/moved/"+name+"/index.html"] = text, text
		if size > 0 {
			c.write(name+".js", "AS IT IS")
			c.write(name+".js.br", string(text))
			contents["/"+name+".js"], encoded["/"+name+".js"] = text, "br"
		}
	}
	servers, ends := r255FileServers(t, serverHandlerFn)
	for path, content := range contents {
		for protocol, server := range servers {
			answers := map[string]r255FileAnswer{}
			for _, method := range []string{"GET", "HEAD"} {
				answer := r255AskFile(t, server, method, path, nil, "Accept-Encoding", "br")
				answers[method] = answer
				if ended := <-ends; ended || answer.cut || answer.status != 200 || answer.header.Get("Content-Length") != strconv.Itoa(len(content)) || answer.header.Get("Content-Encoding") != encoded[path] || method == "GET" && !bytes.Equal(answer.body, content) {
					t.Errorf("%s %s, %s: %d, cut %v, %d bytes, %v", method, path, protocol, answer.status, answer.cut, len(answer.body), answer.header)
				}
			}
			answers["GET"].header.Del("Date")
			answers["HEAD"].header.Del("Date")
			if get, head := fmt.Sprint(answers["GET"].header), fmt.Sprint(answers["HEAD"].header); get != head {
				t.Errorf("%s, %s: a HEAD has %s, and a GET %s", path, protocol, head, get)
			}
			if encoded[path] != "" {
				continue // Its ranges are of the file as it is
			}
			for _, asked := range [][2]int{{0, 0}, {1, 40000}, {32767, 32768}, {100, 1 << 30}} {
				from, to := asked[0], min(asked[1]+1, len(content))
				if from >= len(content) {
					continue
				}
				answer := r255AskFile(t, server, "GET", path, nil, "Range", fmt.Sprintf("bytes=%d-%d", from, asked[1]))
				if ended := <-ends; ended || answer.cut || answer.status != 206 || !bytes.Equal(answer.body, content[from:to]) || answer.header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from, to-1, len(content)) {
					t.Errorf("%s, %s, from %d to %d: %d, cut %v, %d bytes, %v", path, protocol, from, asked[1], answer.status, answer.cut, len(answer.body), answer.header)
				}
			}
			if len(content) < 100000 {
				continue
			}
			answer := r255AskFile(t, server, "GET", path, nil, "Range", "bytes=5-40004,32760-32779,-7")
			_, parameters, _ := mime.ParseMediaType(answer.header.Get("Content-Type"))
			parts := multipart.NewReader(bytes.NewReader(answer.body), parameters["boundary"])
			for _, expected := range [][]byte{content[5:40005], content[32760:32780], content[len(content)-7:]} {
				part, err := parts.NextPart()
				if err != nil {
					t.Fatalf("%s, %s, several ranges: %d, %v", path, protocol, answer.status, err)
				}
				if text, err := io.ReadAll(part); err != nil || !bytes.Equal(text, expected) {
					t.Errorf("%s, %s, several ranges: %d bytes, %v; expected %d", path, protocol, len(text), err, len(expected))
				}
			}
			if ended := <-ends; ended || answer.cut || answer.header.Get("Content-Length") != strconv.Itoa(len(answer.body)) {
				t.Errorf("%s, %s, several ranges: cut %v, %d bytes of %s", path, protocol, answer.cut, len(answer.body), answer.header.Get("Content-Length"))
			}
		}
	}
	if c.logs.String() != "" {
		t.Errorf("the log: %q; expected nothing", c.logs)
	}
}

// r255Copying is the response of a server that tells how much of it was copied from a reader (sendfile, where there is).
type r255Copying struct {
	customNetHttp.ResponseWriter
	copied *atomic.Int64
}

func (response r255Copying) ReadFrom(content io.Reader) (int64, error) {
	size, err := response.ResponseWriter.(io.ReaderFrom).ReadFrom(content)
	response.copied.Add(size)
	return size, err
}

func (response r255Copying) Unwrap() customNetHttp.ResponseWriter { return response.ResponseWriter }

// I30: the system still copies by itself what it did, but the first piece: over HTTP/1 without TLS, a compressed copy and the
// file of a rewrite of "/index.html", where what stops it can be told (not on Windows) and the answer declares a length.
// M2 asked it of all of the file, and the headers wait for that piece now.
func TestR255_I30_TheSystemStillCopies(t *testing.T) {
	c := r255ContentsSite(t)
	if applied, answer := lockedCheck(func() (bool, string) { return siteSSLSettingCheckers["Z"](false, "1", "localhost", "") }); !applied {
		t.Fatalf("cfgZ: %s", answer)
	}
	addSiteRewrites(t, map[string]string{"/moved/index.html": "/big.js"})
	const size = 300000
	c.write("big.js", string(r255Noise(size)))
	c.write("big.js.br", string(r255Noise(size)))
	var copied atomic.Int64
	servers, ends := r255FileServers(t, func(overTLS bool) func(customNetHttp.ResponseWriter, *customNetHttp.Request) {
		serve := serverHandlerFn(overTLS)
		return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
			if _, can := w.(io.ReaderFrom); can {
				w = r255Copying{w, &copied}
			}
			serve(w, r)
		}
	})
	check := func(path string, copies bool, headers ...string) {
		t.Helper()
		for protocol, server := range servers {
			copied.Store(0)
			answer := r255AskFile(t, server, "GET", path, nil, headers...)
			<-ends
			expected := int64(0)
			if copies && protocol == "HTTP/1" && runtime.GOOS != "windows" {
				expected = size - 32<<10
			}
			if got := copied.Load(); got != expected || answer.cut || len(answer.body) != size {
				t.Errorf("%s %q, %s: %d bytes copied of %d, cut %v; expected %d", path, headers, protocol, got, len(answer.body), answer.cut, expected)
			}
		}
	}
	check("/big.js", true, "Accept-Encoding", "br")
	check("/big.js", false)
	check("/moved/index.html", true)
	addSiteHeaders(t, map[string]string{"Content-Encoding": "x-test"})
	check("/moved/index.html", false)
}

// I30: what Go's code would write in another way goes after the headers that wait too.
func TestR255_I30_WhatIsWrittenOtherwise(t *testing.T) {
	for what, write := range map[string]func(*fileResponse) error{
		"a piece":              func(file *fileResponse) error { _, err := file.Write([]byte("PAGE")); return err },
		"without a limit":      func(file *fileResponse) error { _, err := file.ReadFrom(strings.NewReader("PAGE")); return err },
		"a copy of its reader": func(file *fileResponse) error { _, err := io.Copy(file, strings.NewReader("PAGE")); return err },
	} {
		answer := &responseRecorder{}
		file, _ := newFileResponse(answer, benchRequest("localhost", "/", "203.0.113.9:40000"))
		file.WriteHeader(206)
		if answer.code != 0 {
			t.Errorf("%s: the headers didn't wait", what)
		}
		if err := write(file); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		file.end("the site", "/")
		if answer.code != 206 || answer.body.String() != "PAGE" {
			t.Errorf("%s: %d %q", what, answer.code, answer.body.String())
		}
	}
}

// r255Challenge asks the panel for the challenge of its certificate that token names, while take keeps it from being read
// (what says why), and once it is free, if there is something in it.
func r255Challenge(t *testing.T, c *r255Contents, token string, take func() func(), why error, content string) {
	t.Helper()
	ask := func() *responseRecorder {
		answer := &responseRecorder{}
		serverHandlerFn(false)(answer, benchRequest("panel.r255.test", acmeChallengePath+token, "203.0.113.9:40000"))
		return answer
	}
	release := take()
	if answer := ask(); answer.code != 503 || answer.header.Get("Retry-After") != "2" || !isTemplate(answer.body.String(), "503") {
		t.Errorf("%d, Retry-After %q, %q; expected 503", answer.code, answer.header.Get("Retry-After"), answer.body.String())
	}
	release()
	if lines := c.reported(); len(lines) != 1 || !strings.Contains(lines[0], "path=/"+token+" ") || !strings.Contains(lines[0], why.Error()) {
		t.Errorf("the log: %q; expected a line with the file and %q", lines, why)
	}
	if answer := ask(); content != "" && (answer.code != 200 || answer.body.String() != content || answer.header.Get("Content-Type") != "text/plain") {
		t.Errorf("once it is free: %d %q, %v", answer.code, answer.body.String(), answer.header)
	}
}
