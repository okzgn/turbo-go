package customNetHttp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A process that Turbo keeps (TurboStartProcess) ends with what it started: killed while it runs, or released once
// it has ended by itself, the child it left running never gets to write its mark.
func TestTurboProcessEndsWithWhatItStarted(t *testing.T) {
	switch os.Getenv("TURBO_PROCESS_HELPER") {
	case "keeps", "leaves": // Starts a child, records it, and then runs on (keeps) or ends (leaves)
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
	for _, helper := range []string{"keeps", "leaves"} {
		t.Run(helper, func(t *testing.T) {
			dir := t.TempDir()
			mark, ready := filepath.Join(dir, "mark"), filepath.Join(dir, "ready")
			cmd := exec.Command(os.Args[0], "-test.run=^TestTurboProcessEndsWithWhatItStarted$")
			cmd.Env = append(os.Environ(), "TURBO_PROCESS_HELPER="+helper, "TURBO_PROCESS_MARK="+mark, "TURBO_PROCESS_READY="+ready)
			process, err := TurboStartProcess(cmd)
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
			if _, err := os.Stat(mark); err == nil {
				t.Error("the child it left kept running")
			}
			process.Kill() // Already released: nothing to reach, and no other process's group
		})
	}
}

// TurboCombinedOutput gives what cmd.CombinedOutput gives. When the context of the program ends first, whatever it had
// started ends with it, and its output isn't waited for; what it leaves running when it ends by itself goes on.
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

	// It ends by itself
	if output, err := TurboCombinedOutput(command(ctx, "leaves")); err != nil || string(output) != "started" {
		t.Errorf("a program that leaves another one running: %q, %v", output, err)
	}
	if !runs(10 * time.Second) {
		t.Error("what a program that ended by itself had left ended too")
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) { // The child ends
		if err := os.Remove(file); err == nil || errors.Is(err, os.ErrNotExist) { // Not while it writes, on Windows
			break
		}
	}
	time.Sleep(200 * time.Millisecond)

	// Its context ends first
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
