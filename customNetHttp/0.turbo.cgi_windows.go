//go:build windows

/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

package customNetHttp

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var (
	turboKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	turboCreateJobObject          = turboKernel32.NewProc("CreateJobObjectW")
	turboSetInformationJobObject  = turboKernel32.NewProc("SetInformationJobObject")
	turboAssignProcessToJobObject = turboKernel32.NewProc("AssignProcessToJobObject")
	turboTerminateJobObject       = turboKernel32.NewProc("TerminateJobObject")
	turboNtResumeProcess          = syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")
)

const (
	turboJobObjectExtendedLimitInformation = 9          // JOBOBJECTINFOCLASS
	turboJobObjectLimitKillOnJobClose      = 0x2000     // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	turboCreateSuspended                   = 0x4        // CREATE_SUSPENDED
	turboStatusProcessIsTerminating        = 0xC000010A // STATUS_PROCESS_IS_TERMINATING
)

// turboJobLimits must have the 144 bytes that 64-bit Windows expects. A 32-bit build, where Go aligns IoCounters
// otherwise, fails here to compile.
var (
	_ [144 - unsafe.Sizeof(turboJobLimits{})]byte
	_ [unsafe.Sizeof(turboJobLimits{}) - 144]byte
)

// turboJobLimits is JOBOBJECT_EXTENDED_LIMIT_INFORMATION.
type turboJobLimits struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
	IoCounters              [6]uint64
	ProcessMemoryLimit      uintptr
	JobMemoryLimit          uintptr
	PeakProcessMemoryUsed   uintptr
	PeakJobMemoryUsed       uintptr
}

// turboCGIGroup is the Job Object of a CGI (turbo:P12): the process joins it before it runs, and what it starts
// inherits it. Closing it kills them all (KILL_ON_JOB_CLOSE), also when Turbo exits.
type turboCGIGroup struct {
	mutex  sync.Mutex
	job    syscall.Handle
	killed bool // Before it had its Job Object: it never runs
}

// turboCGIPrepare prepares cmd for a Job Object of its own, which cmd.Cancel kills whole.
func turboCGIPrepare(cmd *exec.Cmd) *turboCGIGroup {
	group := &turboCGIGroup{}
	// With a process group of its own, the Ctrl+C of Turbo's console doesn't reach it while Turbo lets the requests in
	// progress finish.
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
	cmd.Cancel = func() error {
		group.kill()
		return cmd.Process.Kill()
	}
	return group
}

// turboJobWarned is when turboJobFailed last logged (Unix seconds), and turboJobWarningInterval its minimum interval.
var turboJobWarned atomic.Int64

const turboJobWarningInterval = 600

// turboJobFailed logs that a program couldn't go in a Job Object: when it is ended, what it started goes on.
func turboJobFailed(program, step string, err error) {
	now := time.Now().Unix()
	if last := turboJobWarned.Load(); now-last < turboJobWarningInterval || !turboJobWarned.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("A program couldn't go in a Job Object (or had already ended): when it is ended, the processes it started go on (logged every 10 minutes at most)", "program", program, "step", step, "error", err)
}

// turboLimitJob makes a Job Object kill its processes when it is closed (turboJobObjectLimitKillOnJobClose), or not
// (0).
func turboLimitJob(job syscall.Handle, flags uint32) error {
	limits := turboJobLimits{LimitFlags: flags}
	if ok, _, err := turboSetInformationJobObject.Call(uintptr(job), turboJobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); ok == 0 {
		return err
	}
	return nil
}

// turboNewJob creates a Job Object that kills its processes when it is closed, and puts a process in it. On error, step
// says what failed.
func turboNewJob(process uintptr) (job syscall.Handle, step string, err error) {
	created, _, callErr := turboCreateJobObject.Call(0, 0)
	if created == 0 {
		return 0, "CreateJobObject", callErr
	}
	job = syscall.Handle(created)
	if err := turboLimitJob(job, turboJobObjectLimitKillOnJobClose); err != nil {
		syscall.CloseHandle(job)
		return 0, "SetInformationJobObject", err
	}
	if ok, _, callErr := turboAssignProcessToJobObject.Call(created, process); ok == 0 {
		syscall.CloseHandle(job)
		return 0, "AssignProcessToJobObject", callErr
	}
	return job, "", nil
}

// turboCGIJob is turboNewJob for a CGI, a variable for the tests.
var turboCGIJob = turboNewJob

// turboOwnJob is a Job Object with Turbo itself in it, and so with whatever it starts. It kills them all at the end of
// Turbo only while a program is being started: Windows creates the process some milliseconds before Start returns, and
// without this one whose Turbo was killed meanwhile would stay suspended for good. The rest of the time, what the CGIs
// left running outlives Turbo.
var turboOwnJob struct {
	mutex    sync.Mutex
	tried    bool // Its creation, once
	job      syscall.Handle
	starting int // Programs being started
}

// turboStarting adds 1 or -1 to the programs that are being started.
func turboStarting(more int) {
	own := &turboOwnJob
	own.mutex.Lock()
	defer own.mutex.Unlock()
	if !own.tried {
		own.tried = true
		self, _ := syscall.GetCurrentProcess()
		job, step, err := turboNewJob(uintptr(self))
		if err != nil {
			turboJobFailed(os.Args[0], step, err)
		}
		own.job = job
	}
	own.starting += more
	switch {
	case own.job == 0:
	case own.starting == 0:
		turboLimitJob(own.job, 0)
	case own.starting == 1 && more == 1:
		turboLimitJob(own.job, turboJobObjectLimitKillOnJobClose)
	}
}

// turboResume lets a process that Start left suspended run, unless someone is ending it. ResumeThread, the documented
// way, needs its thread, which exec doesn't give: finding it among those of the whole system is slow.
var turboResume = func(process uintptr) error {
	if err := turboNtResumeProcess.Find(); err != nil {
		return err
	}
	status, _, _ := turboNtResumeProcess.Call(process)
	if code := uint32(status); int32(code) < 0 && code != turboStatusProcessIsTerminating {
		return fmt.Errorf("NtResumeProcess: status 0x%08X", code)
	}
	return nil
}

// turboCantResume is whether turboResume failed once: the next programs aren't started suspended.
var turboCantResume atomic.Bool

// start starts cmd suspended, puts it in its Job Object and lets it run: otherwise what it started first could stay out
// of the Job Object. If it can't have one it runs without it, and that is logged. If it is killed first (cmd.Cancel),
// it never runs.
func (g *turboCGIGroup) start(cmd *exec.Cmd) error {
	suspended := !turboCantResume.Load()
	if suspended {
		cmd.SysProcAttr.CreationFlags |= turboCreateSuspended
	}
	turboStarting(1)
	defer turboStarting(-1)
	if err := cmd.Start(); err != nil {
		return err
	}
	g.mutex.Lock() // A kill meanwhile waits for the Job Object
	defer g.mutex.Unlock()
	if g.killed {
		cmd.Process.Kill()
		return nil
	}
	var resumeErr error
	handleErr := cmd.Process.WithHandle(func(process uintptr) {
		job, step, err := turboCGIJob(process)
		if err != nil {
			turboJobFailed(cmd.Path, step, err)
		}
		g.job = job
		if suspended {
			resumeErr = turboResume(process)
		}
	})
	if err := errors.Join(handleErr, resumeErr); err != nil {
		turboCantResume.Store(true)
		slog.Error("A program that waited to be in its Job Object couldn't be resumed, and was ended. The next ones won't wait: what one starts at once may go on when it is ended", "program", cmd.Path, "error", err)
		cmd.Process.Kill() // Whoever started it sees a program that fails
	}
	return nil
}

func (g *turboCGIGroup) kill() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.killed = true
	if g.job != 0 {
		turboTerminateJobObject.Call(uintptr(g.job), 1)
	}
}

func (g *turboCGIGroup) wait(cmd *exec.Cmd) {
	cmd.Wait()
}

// exited does nothing on Windows: a Job Object is a handle, which no other process can get.
func (g *turboCGIGroup) exited() {}

// release closes the Job Object without killing what the CGI left running.
func (g *turboCGIGroup) release(cmd *exec.Cmd) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.job == 0 {
		return
	}
	if err := turboLimitJob(g.job, 0); err != nil {
		// The limit stays, and closing the Job Object kills what the CGI left
		turboJobFailed(cmd.Path, "SetInformationJobObject (release)", err)
	}
	syscall.CloseHandle(g.job)
	g.job = 0
}

// turboTakenProcess is a TurboProcess that something else than TurboStartProgram started.
type turboTakenProcess struct {
	path    string
	process syscall.Handle
	group   turboCGIGroup
	worker  bool
	exited  chan struct{}
}

// TurboTakeProcess is TurboStartProgram for a process that was started suspended, as one with another account, which Go
// can't start: it puts it in its Job Object and lets it run. The handle is its own from then on. Without a Job Object the
// process is ended: this one doesn't have it as a child, and couldn't end what it starts. turbo:P17
func TurboTakeProcess(process syscall.Handle, path string, worker bool) (TurboProcess, error) {
	job, step, err := turboNewJob(uintptr(process))
	if err == nil {
		if err = turboResume(uintptr(process)); err != nil {
			step = "NtResumeProcess"
			syscall.CloseHandle(job)
		}
	}
	if err != nil {
		syscall.TerminateProcess(process, 1)
		syscall.CloseHandle(process)
		return nil, fmt.Errorf("a program was ended before it ran, as it couldn't go in a Job Object (%s): %w", step, err)
	}
	taken := &turboTakenProcess{path: path, process: process, worker: worker, exited: make(chan struct{})}
	taken.group.job = job
	go func() {
		syscall.WaitForSingleObject(process, syscall.INFINITE)
		close(taken.exited)
	}()
	return taken, nil
}

func (p *turboTakenProcess) Exited() <-chan struct{} { return p.exited }

func (p *turboTakenProcess) Kill() { p.group.kill() }

func (p *turboTakenProcess) Release() {
	<-p.exited
	if p.worker {
		p.group.kill()
	}
	p.group.release(&exec.Cmd{Path: p.path})
	syscall.CloseHandle(p.process)
}
