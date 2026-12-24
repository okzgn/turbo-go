//go:build windows

package customNetHttp

// The Job Object of a program on Windows (0.turbo.cgi_windows.go): the program is in it before it runs, and ends with
// Turbo also while Turbo starts it.

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// r255As is this test's program as another one, what, which writes in file the ID of a process.
func r255As(ctx context.Context, what, file string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestR255_B29_AProgramIsInItsJobObjectBeforeItRuns$")
	cmd.Env = append(os.Environ(), "TURBO_B29_AS="+what, "TURBO_B29_FILE="+file)
	return cmd
}

// r255Helper is what this test's program does as another one (r255As), which ends by itself after 30 s at the latest.
func r255Helper(what, file string) {
	switch what {
	case "a launcher", "a launcher that ends": // Starts another program first of all
		started := r255As(context.Background(), "what it starts", "")
		if started.Start() != nil {
			os.Exit(1)
		}
		os.WriteFile(file, []byte(strconv.Itoa(started.Process.Pid)), 0o644)
		if what == "a launcher that ends" {
			os.Exit(0)
		}
	case "Turbo, starting a program":
		turboStarting(1) // It has started another one before
		turboStarting(-1)
		launcher := r255As(context.Background(), "a launcher", file+".launcher")
		turboCGIJob = func(uintptr) (syscall.Handle, string, error) { // Started, suspended still
			turboStarting(1) // Another program is started meanwhile
			turboStarting(-1)
			os.WriteFile(file, []byte(strconv.Itoa(launcher.Process.Pid)), 0o644)
			time.Sleep(30 * time.Second)
			return 0, "", errors.New("Turbo wasn't killed")
		}
		turboCGIPrepare(launcher).start(launcher)
	case "Turbo, once a program has ended":
		missing := exec.CommandContext(context.Background(), file+".missing.exe")
		if turboCGIPrepare(missing).start(missing) == nil {
			os.Exit(1)
		}
		launcher := r255As(context.Background(), "a launcher that ends", file+".launcher")
		group := turboCGIPrepare(launcher)
		if group.start(launcher) != nil || launcher.Wait() != nil {
			os.Exit(1)
		}
		group.release(launcher)
		os.Rename(file+".launcher", file) // Now Turbo can be killed
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

// r255Launcher is a program that starts another one first of all, whose ID it writes in a file, and goes on.
func r255Launcher(t *testing.T, ctx context.Context) (cmd *exec.Cmd, file string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "started")
	cmd = r255As(ctx, "a launcher", file)
	t.Cleanup(func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
	})
	return cmd, file
}

// r255Process waits for the process whose ID is written in a file, which ends with the test at the latest.
func r255Process(t *testing.T, file string) syscall.Handle {
	t.Helper()
	for start := time.Now(); time.Since(start) < 20*time.Second; time.Sleep(20 * time.Millisecond) {
		text, _ := os.ReadFile(file)
		pid, err := strconv.Atoi(string(text))
		if err != nil {
			continue
		}
		process, err := syscall.OpenProcess(syscall.SYNCHRONIZE|syscall.PROCESS_TERMINATE, false, uint32(pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			syscall.TerminateProcess(process, 1)
			syscall.CloseHandle(process)
		})
		return process
	}
	t.Fatal("no process is started")
	return 0
}

// r255Ends reports whether a process ends within a time.
func r255Ends(process syscall.Handle, within time.Duration) bool {
	state, _ := syscall.WaitForSingleObject(process, uint32(within.Milliseconds()))
	return state == syscall.WAIT_OBJECT_0
}

// r255Log is what is logged until the end of the test.
func r255Log(t *testing.T) *bytes.Buffer {
	lines, before := new(bytes.Buffer), slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lines, nil)))
	turboJobWarned.Store(0)
	t.Cleanup(func() {
		slog.SetDefault(before)
		turboJobWarned.Store(0)
	})
	return lines
}

// r255Job puts job in the place of what puts a program in its Job Object, until the end of the test, and returns it.
func r255Job(t *testing.T, job func(process uintptr) (syscall.Handle, string, error)) (before func(process uintptr) (syscall.Handle, string, error)) {
	before, turboCGIJob = turboCGIJob, job
	t.Cleanup(func() { turboCGIJob = before })
	return before
}

// B29: a program is in its Job Object before it runs, however long that takes: what it starts first of all ends with it.
// It ran from Start, and with the processor busy it had time to start others before it was in its Job Object.
func TestR255_B29_AProgramIsInItsJobObjectBeforeItRuns(t *testing.T) {
	if what := os.Getenv("TURBO_B29_AS"); what != "" {
		r255Helper(what, os.Getenv("TURBO_B29_FILE"))
	}
	cmd, file := r255Launcher(t, context.Background())
	group := turboCGIPrepare(cmd)
	var inJob func(process uintptr) (syscall.Handle, string, error)
	inJob = r255Job(t, func(process uintptr) (syscall.Handle, string, error) {
		time.Sleep(time.Second) // As with the processor busy
		if _, err := os.Stat(file); err == nil {
			t.Error("the program ran before it was in its Job Object")
		}
		return inJob(process)
	})
	resume, inIt := turboResume, int32(0)
	turboResume = func(process uintptr) error {
		if group.job != 0 { // Without one, Windows says whether it is in any
			turboKernel32.NewProc("IsProcessInJob").Call(process, uintptr(group.job), uintptr(unsafe.Pointer(&inIt)))
		}
		return resume(process)
	}
	err := group.start(cmd)
	turboResume = resume
	if err != nil {
		t.Fatal(err)
	}
	if inIt == 0 {
		t.Error("the program was let run before it was in its Job Object")
	}
	started := r255Process(t, file)
	group.kill()
	cmd.Process.WithHandle(func(process uintptr) {
		if !r255Ends(syscall.Handle(process), 5*time.Second) {
			t.Error("the program goes on")
			cmd.Process.Kill()
		}
	})
	if !r255Ends(started, 5*time.Second) {
		t.Error("what the program started first of all went on when it was ended")
	}
	cmd.Wait()
	group.release(cmd)
}

// B29: nothing is left of a program that is ended before it is let run, whoever ends it: its context (its client went away,
// or its time ran out), as soon as Start returned or while it goes in its Job Object, or someone else.
func TestR255_B29_AProgramEndedBeforeItRuns(t *testing.T) {
	r255Log(t)
	for _, when := range []string{"its context ended", "its context ends meanwhile", "someone else ended it"} {
		ctx, cancel := context.WithCancel(context.Background())
		cmd, file := r255Launcher(t, ctx)
		group := turboCGIPrepare(cmd)
		var ending sync.WaitGroup
		inJob := turboCGIJob
		turboCGIJob = func(process uintptr) (syscall.Handle, string, error) {
			switch when {
			case "its context ended":
				t.Errorf("%s: it goes in a Job Object all the same", when)
			case "its context ends meanwhile": // What it is ended with waits for the Job Object, instead of finding none
				ending.Go(group.kill)
				time.Sleep(200 * time.Millisecond)
			case "someone else ended it":
				cmd.Process.Kill()
				r255Ends(syscall.Handle(process), 5*time.Second)
			}
			return inJob(process)
		}
		if when == "its context ended" {
			group.kill() // The first thing that cmd.Cancel does
		}
		err := group.start(cmd)
		turboCGIJob = inJob
		if err != nil {
			t.Fatal(err)
		}
		ending.Wait()
		cmd.Process.WithHandle(func(process uintptr) {
			if !r255Ends(syscall.Handle(process), 5*time.Second) {
				t.Errorf("%s: it was let run, or left suspended", when)
				cmd.Process.Kill()
			}
		})
		cmd.Wait()
		group.release(cmd)
		cancel()
		if _, err := os.Stat(file); err == nil && when != "its context ends meanwhile" { // That one runs for an instant
			t.Errorf("%s: it ran", when)
		}
	}
	if turboCantResume.Load() {
		t.Error("a program that had ended was taken for one that can't be resumed")
	}
}

// B29: a program that can't go in a Job Object runs all the same, and that is logged; also if Turbo couldn't either.
func TestR255_B29_AProgramWithoutAJobObjectRuns(t *testing.T) {
	lines := r255Log(t)
	r255Job(t, func(uintptr) (syscall.Handle, string, error) {
		return 0, "AssignProcessToJobObject", syscall.ERROR_ACCESS_DENIED
	})
	turboStarting(1) // Turbo's own is made with the first program
	turboStarting(-1)
	own := turboOwnJob.job
	turboOwnJob.job = 0
	defer func() { turboOwnJob.job = own }()
	cmd, file := r255Launcher(t, context.Background())
	process, err := TurboStartProcess(cmd)
	if err != nil {
		t.Fatal(err)
	}
	r255Process(t, file)
	process.Kill()
	process.Release()
	if text := lines.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "couldn't go in a Job Object") || !strings.Contains(text, "step=AssignProcessToJobObject") {
		t.Errorf("the log: %q; expected why it isn't in a Job Object", text)
	}
}

// B29: a program that can't be resumed is ended, instead of being left suspended, and the next ones don't wait for their
// Job Object: they run from Start.
func TestR255_B29_AProgramThatCantBeResumedIsEnded(t *testing.T) {
	lines, resume := r255Log(t), turboResume
	turboResume = func(uintptr) error { return errors.New("the system refuses") }
	defer func() {
		turboResume = resume
		turboCantResume.Store(false)
	}()
	for _, runs := range []bool{false, true} {
		cmd, file := r255Launcher(t, context.Background())
		process, err := TurboStartProcess(cmd)
		if err != nil {
			t.Fatal(err)
		}
		if runs {
			r255Process(t, file)
			process.Kill()
		}
		select {
		case <-process.Exited():
		case <-time.After(5 * time.Second):
			t.Error("it was left suspended")
			process.Kill()
		}
		process.Release()
		if _, err := os.Stat(file); err == nil && !runs {
			t.Error("a program that can't be resumed ran")
		}
	}
	if text := lines.String(); strings.Count(text, "\n") != 1 || !strings.Contains(text, "couldn't be resumed") || !strings.Contains(text, "the system refuses") {
		t.Errorf("the log: %q; expected why the first one was ended", text)
	}
}

// B29: a program that Turbo is starting when it is killed ends with it, instead of being left suspended for good; and what
// a program that had ended left running goes on, as without a kill.
func TestR255_B29_TurboKilled(t *testing.T) {
	for as, goesOn := range map[string]bool{"Turbo, starting a program": false, "Turbo, once a program has ended": true} {
		file := filepath.Join(t.TempDir(), "process")
		turbo := r255As(context.Background(), as, file)
		if err := turbo.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { turbo.Process.Kill() })
		process := r255Process(t, file)
		turbo.Process.Kill()
		turbo.Wait()
		switch {
		case goesOn && r255Ends(process, time.Second):
			t.Errorf("%s: what the program had left running ended with Turbo", as)
		case !goesOn && !r255Ends(process, 5*time.Second):
			t.Errorf("%s: the program is left, suspended", as)
		}
	}
}
