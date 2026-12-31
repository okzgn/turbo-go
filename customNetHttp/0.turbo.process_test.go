package customNetHttp

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A worker ends with what it started, whether it is killed or released once it has ended by itself. What a CGI left
// running goes on, unless the CGI is killed.
func TestTurboProcessEndsWithWhatItStarted(t *testing.T) {
	switch os.Getenv("TURBO_PROCESS_HELPER") {
	case "keeps", "leaves": // Starts a child, and then runs on (keeps) or ends (leaves)
		child := exec.Command(os.Args[0], "-test.run=^TestTurboProcessEndsWithWhatItStarted$")
		child.Env = append(os.Environ(), "TURBO_PROCESS_HELPER=child")
		if child.Start() == nil {
			os.WriteFile(os.Getenv("TURBO_PROCESS_READY"), nil, 0o644)
		}
		if os.Getenv("TURBO_PROCESS_HELPER") == "keeps" {
			time.Sleep(30 * time.Second)
		}
		os.Exit(0)
	case "child":
		time.Sleep(2 * time.Second)
		os.WriteFile(os.Getenv("TURBO_PROCESS_MARK"), nil, 0o644)
		os.Exit(0)
	}
	for _, test := range []struct {
		helper string
		worker bool
	}{{"keeps", true}, {"leaves", true}, {"keeps", false}, {"leaves", false}} {
		helper := test.helper
		t.Run(fmt.Sprintf("%s, a worker: %v", helper, test.worker), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			mark, ready := filepath.Join(dir, "mark"), filepath.Join(dir, "ready")
			cmd := exec.Command(os.Args[0], "-test.run=^TestTurboProcessEndsWithWhatItStarted$")
			cmd.Env = append(os.Environ(), "TURBO_PROCESS_HELPER="+helper, "TURBO_PROCESS_MARK="+mark, "TURBO_PROCESS_READY="+ready)
			process, err := turboStart(cmd, test.worker)
			if err != nil {
				t.Fatal(err)
			}
			for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) {
				if _, err := os.Stat(ready); err == nil {
					break
				}
			}
			if helper == "keeps" {
				process.Kill()
			}
			select {
			case <-process.Exited():
			case <-time.After(10 * time.Second):
				t.Fatal("the process didn't end")
			}
			process.Release()
			time.Sleep(2500 * time.Millisecond)
			if _, err := os.Stat(mark); (err == nil) != (helper == "leaves" && !test.worker) {
				t.Errorf("the child it left went on: %v", err == nil)
			}
			process.Kill() // Already released: no other process's group is reached
		})
	}
}

// TurboCombinedOutput gives what cmd.CombinedOutput gives. If the context ends first, whatever the program had started
// ends too, and its output isn't waited for; what it leaves running when it ends by itself goes on.
func TestTurboCombinedOutput(t *testing.T) {
	file := os.Getenv("TURBO_OUTPUT_FILE")
	switch helper := os.Getenv("TURBO_OUTPUT_HELPER"); helper {
	case "fails":
		fmt.Fprint(os.Stdout, "one ")
		fmt.Fprint(os.Stderr, "two ")
		fmt.Fprint(os.Stdout, "three")
		os.Exit(3)
	case "cut", "leaves": // Starts a child, and then runs on, the child with its output (cut), or ends (leaves)
		fmt.Print("started")
		child := exec.Command(os.Args[0], "-test.run=^TestTurboCombinedOutput$")
		child.Env = append(os.Environ(), "TURBO_OUTPUT_HELPER=child")
		if helper == "cut" {
			child.Stdout = os.Stdout
		}
		child.Start()
		if helper == "cut" {
			time.Sleep(30 * time.Second)
		}
		os.Exit(0)
	case "child": // Adds to the file every 50 ms, until the test removes it, or for 30 s
		os.WriteFile(file, []byte("."), 0o644)
		for range 600 {
			time.Sleep(50 * time.Millisecond)
			f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				break
			}
			f.WriteString(".")
			f.Close()
		}
		os.Exit(0)
	}
	file = filepath.Join(t.TempDir(), "file")
	command := func(ctx context.Context, helper string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTurboCombinedOutput$")
		cmd.Env = append(os.Environ(), "TURBO_OUTPUT_HELPER="+helper, "TURBO_OUTPUT_FILE="+file)
		cmd.WaitDelay = 20 * time.Second
		return cmd
	}
	// runs reports whether the child runs: whether the file grows within wait
	runs := func(wait time.Duration) bool {
		size := func() int64 {
			if info, err := os.Stat(file); err == nil {
				return info.Size()
			}
			return 0
		}
		before := size()
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if size() > before {
				return true
			}
		}
		return false
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	expected, expectedErr := command(ctx, "fails").CombinedOutput()
	if output, err := TurboCombinedOutput(command(ctx, "fails")); err == nil || err.Error() != expectedErr.Error() || string(output) != string(expected) || string(output) != "one two three" {
		t.Errorf("a program that fails: %q, %v; expected %q, %v", output, err, expected, expectedErr)
	}
	if output, err := TurboCombinedOutput(exec.CommandContext(ctx, "a-program-that-isnt-there")); !errors.Is(err, exec.ErrNotFound) || len(output) != 0 {
		t.Errorf("a program that isn't there: %q, %v", output, err)
	}

	if output, err := TurboCombinedOutput(command(ctx, "leaves")); err != nil || string(output) != "started" {
		t.Errorf("a program that leaves another one running: %q, %v", output, err)
	}
	if !runs(10 * time.Second) {
		t.Error("what a program that ended by itself had left ended too")
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) {
		if err := os.Remove(file); err == nil || errors.Is(err, os.ErrNotExist) { // Not while it writes, on Windows
			break
		}
	}
	time.Sleep(200 * time.Millisecond)

	var cancelled time.Time
	go func() {
		runs(20 * time.Second)
		cancelled = time.Now()
		cancel()
	}()
	output, err := TurboCombinedOutput(command(ctx, "cut"))
	if took := time.Since(cancelled); err == nil || string(output) != "started" || took > 10*time.Second {
		t.Errorf("a program whose context ended: %q, %v, after %v", output, err, took)
	}
	time.Sleep(100 * time.Millisecond) // What was killed is gone
	if _, err := os.Stat(file); err != nil {
		t.Error("the child never ran: the test proves nothing")
	}
	if runs(500 * time.Millisecond) {
		t.Error("what a program whose context ended had started goes on")
	}
}

// A program gets the files and the environment that it is given, and nothing of Turbo's when it is given none.
func TestTurboProgramGetsOnlyWhatItIsGiven(t *testing.T) {
	if slices.Contains(flag.Args(), "says") {
		input, err := io.ReadAll(os.Stdin)
		fmt.Printf("input: %q %v\nenvironment: %q\n", input, err, os.Environ())
		os.Exit(0)
	}
	t.Setenv("TURBO_PASSWORD", "a secret")
	for _, test := range []struct {
		environment []string
		input       string
	}{{nil, ""}, {[]string{"A_VARIABLE=its value"}, "some input"}} {
		output, theirs, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		program := TurboProgram{Path: os.Args[0], Args: []string{os.Args[0], "-test.run=^TestTurboProgramGetsOnlyWhatItIsGiven$", "says"}, Env: test.environment, Stdout: theirs}
		if test.input != "" {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(write, test.input)
			write.Close()
			defer read.Close()
			program.Stdin = read
		}
		process, err := TurboStartProgram(program)
		theirs.Close()
		if err != nil {
			t.Fatal(err)
		}
		said, _ := io.ReadAll(output)
		output.Close()
		process.Release()
		text := string(said)
		if !strings.Contains(text, fmt.Sprintf("input: %q <nil>", test.input)) {
			t.Errorf("given the input %q, it says %q", test.input, text)
		}
		if strings.Contains(text, "TURBO_PASSWORD") || strings.Contains(text, "A_VARIABLE=its value") != (test.environment != nil) {
			t.Errorf("given the environment %q, it says %q", test.environment, text)
		}
	}
}

// What a CGI leaves running with its input and its standard error open holds neither the answer nor the end of the
// request, though the body isn't read whole and the standard error isn't a file.
func TestP17_WhatACGILeavesDoesntHoldItsRequest(t *testing.T) {
	const run = "-test.run=^TestP17_WhatACGILeavesDoesntHoldItsRequest$"
	switch os.Getenv("TURBO_P17_HELPER") {
	case "cgi":
		child := exec.Command(os.Args[0], run)
		child.Env = append(os.Environ(), "TURBO_P17_HELPER=child")
		child.Stdin, child.Stderr = os.Stdin, os.Stderr
		if child.Start() != nil {
			os.Exit(1)
		}
		fmt.Fprint(os.Stderr, "a message")
		fmt.Print("Content-Type: text/plain\r\n\r\nan answer")
		os.Exit(0)
	case "child":
		fileComes(os.Getenv("TURBO_P17_OVER"))
		os.Exit(0)
	}
	over := filepath.Join(t.TempDir(), "over")
	defer func() {
		os.WriteFile(over, nil, 0o644)
		time.Sleep(200 * time.Millisecond) // The child ends before its folder goes
	}()
	var stderr bytes.Buffer
	handler := &CgiHandler{Path: os.Args[0], Args: []string{run}, Stderr: &stderr}
	handler.Env = append(os.Environ(), "TURBO_P17_HELPER=cgi", "TURBO_P17_OVER="+over)
	body := strings.Repeat("0", 1<<20) // More than a pipe holds
	request, err := NewRequest("POST", "http://localhost/x.cgi", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	answer := &answerNoted{header: Header{}, began: make(chan struct{})}
	start := time.Now()
	handler.ServeHTTP(answer, request)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the request ended after %v: it waited for what the CGI left", elapsed)
	}
	if answer.status != 200 || answer.body.String() != "an answer" || stderr.String() != "a message" {
		t.Errorf("%d %q, its standard error: %q", answer.status, answer.body.String(), stderr.String())
	}
}

// A CGI is started by Start, if there is one, which gets all that the program needs; its error is that of a CGI that
// can't be started.
func TestP17_StartOfTheHandler(t *testing.T) {
	const run = "-test.run=^TestP17_StartOfTheHandler$"
	if os.Getenv("TURBO_P17_HELPER") == "started" {
		body, _ := io.ReadAll(os.Stdin)
		fmt.Printf("Content-Type: text/plain\r\n\r\n%s of %s", os.Getenv("TURBO_P17_ADDED"), body)
		os.Exit(0)
	}
	serve := func(start func(TurboProgram) (TurboProcess, error)) *answerNoted {
		handler := &CgiHandler{Path: os.Args[0], Args: []string{run}, Start: start, Stderr: io.Discard}
		request, err := NewRequest("POST", "http://localhost/x.cgi", strings.NewReader("the body"))
		if err != nil {
			t.Fatal(err)
		}
		answer := &answerNoted{header: Header{}, began: make(chan struct{})}
		handler.ServeHTTP(answer, request)
		return answer
	}
	var given TurboProgram
	answer := serve(func(program TurboProgram) (TurboProcess, error) {
		given = program
		program.Env = append(slices.Clone(program.Env), "TURBO_P17_HELPER=started", "TURBO_P17_ADDED=the answer")
		return TurboStartProgram(program)
	})
	if answer.status != 200 || answer.body.String() != "the answer of the body" {
		t.Errorf("%d %q", answer.status, answer.body.String())
	}
	if path := filepath.Join(given.Dir, given.Path); path != filepath.Clean(os.Args[0]) || !slices.Equal(given.Args, []string{os.Args[0], run}) || !slices.Contains(given.Env, "REQUEST_METHOD=POST") || given.Stdin == nil || given.Stdout == nil || given.Worker {
		t.Errorf("given %q in %q, with the arguments %q", given.Path, given.Dir, given.Args)
	}
	if answer := serve(func(TurboProgram) (TurboProcess, error) { return nil, errors.New("not now") }); answer.status != 500 {
		t.Errorf("a program that isn't started: %d %q", answer.status, answer.body.String())
	}
}
