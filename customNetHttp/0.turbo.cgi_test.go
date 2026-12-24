package customNetHttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

// N106 (a): the group of a CGI can be killed until whoever reads its output
// stops reading (stop), also if the CGI has already ended and its output was
// closed: it is what P12 does when the response can't be used. On Windows, the
// Job Object was closed as soon as the output ended, and killing it afterwards
// no longer reached what the CGI left running.
func TestN106_GroupKilledAfterOutputEnds(t *testing.T) {
	switch os.Getenv("TURBO_N106_HELPER") {
	case "cgi": // Leaves a child without its output, records it and ends
		child := exec.Command(os.Args[0], "-test.run=^TestN106_GroupKilledAfterOutputEnds$")
		child.Env = append(os.Environ(), "TURBO_N106_HELPER=child")
		if child.Start() == nil {
			os.WriteFile(os.Getenv("TURBO_N106_READY"), nil, 0o644)
		}
		os.Exit(0)
	case "child":
		time.Sleep(2 * time.Second)
		os.WriteFile(os.Getenv("TURBO_N106_MARK"), nil, 0o644)
		os.Exit(0)
	}
	dir := t.TempDir()
	mark, ready := filepath.Join(dir, "mark"), filepath.Join(dir, "ready")
	cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestN106_GroupKilledAfterOutputEnds$")
	cmd.Env = append(os.Environ(), "TURBO_N106_HELPER=cgi", "TURBO_N106_MARK="+mark, "TURBO_N106_READY="+ready)
	output, writeEnd, err := turboCGIOutputPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = writeEnd
	group := turboCGIPrepare(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	writeEnd.Close()
	group.started(cmd)
	finished := output.watch(context.Background(), cmd, group)
	io.Copy(io.Discard, output) // Until the output closes: the CGI has ended
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			break
		}
	}
	time.Sleep(200 * time.Millisecond) // watch has already seen the end of the CGI and of its output
	group.kill()                       // The response couldn't be used
	output.stop()
	<-finished
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(mark); err == nil {
		t.Error("the child the CGI left kept running: killing the group after its output ended didn't reach it")
	}
}

// answerNoted is a ResponseWriter that notes what is written to it.
type answerNoted struct {
	header Header
	status int
	body   bytes.Buffer
	began  chan struct{} // Closed with its headers
}

func (answer *answerNoted) Header() Header { return answer.header }
func (answer *answerNoted) WriteHeader(status int) {
	answer.status = status
	close(answer.began)
}
func (answer *answerNoted) Write(p []byte) (int, error) { return answer.body.Write(p) }

// P16: a CGI whose body can't be read whole ends, with what it started, before its input does: it never takes what it got
// for all of it. It is answered with a 500, or its answer is cut if it had started.
func TestP16_ABodyThatCantBeReadWhole(t *testing.T) {
	mark := os.Getenv("TURBO_P16_MARK")
	switch os.Getenv("TURBO_P16_HELPER") {
	case "cgi":
		if os.Getenv("TURBO_P16_CHILD") != "" {
			// Once it is in its group: on Windows a CGI goes in its Job Object when it has already started, and what it
			// started before isn't ended with it
			fileComes(filepath.Join(filepath.Dir(mark), strconv.Itoa(os.Getpid())))
			child := exec.Command(os.Args[0], "-test.run=^TestP16_ABodyThatCantBeReadWhole$")
			child.Env = append(os.Environ(), "TURBO_P16_HELPER=child")
			if child.Start() != nil {
				os.Exit(1)
			}
		}
		answer := "Content-Type: text/plain\r\n\r\nan answer"
		if os.Getenv("TURBO_P16_EARLY") != "" {
			io.WriteString(os.Stdout, answer)
		}
		io.Copy(io.Discard, os.Stdin)
		os.WriteFile(mark+".whole", nil, 0o644) // Its input ended
		if os.Getenv("TURBO_P16_EARLY") == "" {
			io.WriteString(os.Stdout, answer)
		}
		os.Exit(0)
	case "child":
		if fileComes(mark + ".over") {
			os.WriteFile(mark+".child", nil, 0o644)
		}
		os.Exit(0)
	}
	const some = "0123456789"
	fails := func() io.Reader { return iotest.ErrReader(errors.New("the disk fails")) }
	dir := t.TempDir()
	testHookStartProcess = func(cgi *os.Process) { // It is in its group
		os.WriteFile(filepath.Join(dir, strconv.Itoa(cgi.Pid)), nil, 0o644)
	}
	defer func() { testHookStartProcess = nil }()
	var group sync.WaitGroup
	for i, test := range []struct {
		what   string
		body   func() io.Reader
		length int64
		reason string // Why it can't be read whole; "", it can
	}{
		{"that fails at once", fails, 100, "the disk fails"},
		{"that fails at once, of no known length", fails, -1, "the disk fails"},
		{"that fails halfway", func() io.Reader { return io.MultiReader(strings.NewReader(some), fails()) }, 100, "the disk fails"},
		{"that fails with its last bytes", func() io.Reader { return iotest.DataErrReader(io.MultiReader(strings.NewReader(some), fails())) }, 100, "the disk fails"},
		{"that ends before its length", func() io.Reader { return strings.NewReader(some) }, 100, "unexpected EOF"},
		{"that is empty", func() io.Reader { return strings.NewReader("") }, 100, "unexpected EOF"},
		{"that ends with its length", func() io.Reader { return strings.NewReader(some) }, 10, ""},
		{"that ends with its last bytes", func() io.Reader { return iotest.DataErrReader(strings.NewReader(some)) }, 10, ""},
		{"of no known length", func() io.Reader { return strings.NewReader(some) }, -1, ""},
	} {
		for _, early := range []string{"", "1"} {
			group.Add(1)
			go func() {
				defer group.Done()
				what := "a body " + test.what
				if early != "" {
					what += ", after the headers"
				}
				mark := filepath.Join(dir, fmt.Sprintf("%d%s", i, early))
				var logged bytes.Buffer
				handler := &CgiHandler{Path: os.Args[0], Args: []string{"-test.run=^TestP16_ABodyThatCantBeReadWhole$"}, Logger: log.New(&logged, "", 0)}
				handler.Env = append(os.Environ(), "TURBO_P16_HELPER=cgi", "TURBO_P16_MARK="+mark, "TURBO_P16_EARLY="+early)
				child := early != "" && test.reason != "" // It starts another process before it writes its headers
				if child {
					handler.Env = append(handler.Env, "TURBO_P16_CHILD=1")
				}
				answer := &answerNoted{header: Header{}, began: make(chan struct{})}
				body := test.body()
				if early != "" { // Once the server has the headers of the CGI
					body = io.MultiReader(until(answer.began), body)
				}
				request, err := NewRequest("POST", "http://localhost/x.cgi", io.NopCloser(body))
				if err != nil {
					t.Error(err)
					return
				}
				request.ContentLength = test.length
				var cut any
				func() {
					defer func() { cut = recover() }()
					handler.ServeHTTP(answer, request)
				}()
				if child {
					os.WriteFile(mark+".over", nil, 0o644) // Nothing of the CGI goes on by now: what does, says so
					time.Sleep(time.Second)
				}
				_, notWhole := os.Stat(mark + ".whole")
				_, noChild := os.Stat(mark + ".child")
				if test.reason == "" {
					if cut != nil || answer.status != 200 || answer.body.String() != "an answer" || notWhole != nil || logged.Len() > 0 {
						t.Errorf("%s: %d %q, cut: %v, read whole: %v, the log: %q; expected its answer", what, answer.status, answer.body.String(), cut, notWhole == nil, logged.String())
					}
					return
				}
				if notWhole == nil {
					t.Errorf("%s: the CGI took what it got for all of it", what)
				}
				if noChild == nil {
					t.Errorf("%s: what the CGI started went on", what)
				}
				if early == "" && (cut != nil || answer.status != 500) || early != "" && cut != ErrAbortHandler {
					t.Errorf("%s: %d %q, cut: %v; expected a 500, or a cut once it had started", what, answer.status, answer.body.String(), cut)
				}
				if text := logged.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "the body of the request couldn't be read whole: "+test.reason) {
					t.Errorf("%s: the log: %q; expected its reason", what, text)
				}
			}()
		}
	}
	group.Wait()
}

// until is a reader that ends when a channel is closed, without a byte.
type until <-chan struct{}

func (closed until) Read([]byte) (int, error) {
	<-closed
	return 0, io.EOF
}

// fileComes waits for a file that another process creates, up to 10 s, and says whether it came.
func fileComes(path string) bool {
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	return false
}
