//go:build windows

/*
Turbo - A cross-platform, high-performance HTTP web server with a real-time, visual management interface. Manage unlimited domains and multi-level wildcard subdomains, SSL certificates, URI rewrites, request preprocessing, fine-grained request rate and size limiting, as well as custom aliases, headers, MIMEs, and indexes.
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

// The Job Object of a CGI on Windows (turbo:P12, see 0.turbo.cgi.go), with
// kernel32 and ntdll directly: without new dependencies.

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

// The layout of JOBOBJECT_EXTENDED_LIMIT_INFORMATION is that of 64-bit Windows
// (amd64, arm64, the systems Turbo is built for), 144 bytes, which
// SetInformationJobObject takes by its size. On a 32-bit one Go aligns
// IoCounters to 4 bytes where Windows aligns it to 8: this doesn't build
// there, instead of handing the Job Object a structure it would refuse.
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

// turboCGIGroup is the Job Object of a CGI: the process joins it before it
// runs, and the ones it starts inherit it. While it is open, closing it kills
// them all (KILL_ON_JOB_CLOSE), also if Turbo exits.
type turboCGIGroup struct {
	mutex  sync.Mutex
	job    syscall.Handle
	killed bool // Before the process had its Job Object: it never runs
}

// turboCGIPrepare prepares cmd to go in a Job Object of its own, which
// cmd.Cancel (when the context expires) kills whole.
func turboCGIPrepare(cmd *exec.Cmd) *turboCGIGroup {
	group := &turboCGIGroup{}
	// A process group of its own, as on Unix (Setpgid): the Ctrl+C of Turbo's console doesn't end it while Turbo
	// stops in order, and lets the requests in progress finish.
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

// turboJobWarned is when the failure to put a CGI in a Job Object was last
// logged (Unix seconds), and turboJobWarningInterval how often it is, at most.
// Logged only once, a CGI that had ended before it could go in its Job Object,
// which is no problem, spent the warning of a later failure that was one.
var turboJobWarned atomic.Int64

const turboJobWarningInterval = 600

// turboJobFailed logs, at most every turboJobWarningInterval seconds, that a
// program (a CGI, a worker, Certbot, or Turbo itself) couldn't go in a Job
// Object: ended, only it is killed, not the processes it started.
func turboJobFailed(program, step string, err error) {
	now := time.Now().Unix()
	if last := turboJobWarned.Load(); now-last < turboJobWarningInterval || !turboJobWarned.CompareAndSwap(last, now) {
		return
	}
	slog.Warn("A program couldn't go in a Job Object (or had already ended): when it is ended, the processes it started go on (logged every 10 minutes at most)", "program", program, "step", step, "error", err)
}

// turboLimitJob makes a Job Object kill its processes when it is closed
// (turboJobObjectLimitKillOnJobClose), or not (0).
func turboLimitJob(job syscall.Handle, flags uint32) error {
	limits := turboJobLimits{LimitFlags: flags}
	if ok, _, err := turboSetInformationJobObject.Call(uintptr(job), turboJobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits)); ok == 0 {
		return err
	}
	return nil
}

// turboNewJob creates a Job Object that kills its processes when it is closed,
// and puts a process in it. If something fails, step says what.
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

// turboCGIJob is turboNewJob for a CGI. A variable, for the tests.
var turboCGIJob = turboNewJob

// turboOwnJob is a Job Object with Turbo itself in it, and so with whatever it
// starts, from its creation on. Only while a program is being started does the
// end of Turbo, which closes it, end them all: Windows creates the process
// some 6 ms before Start returns (80 ms with 32 at once), and one whose Turbo
// was killed meanwhile stayed suspended for good, with its files open. That
// ends too what the CGIs that had ended left running, which goes on without
// Turbo the rest of the time.
var turboOwnJob struct {
	mutex    sync.Mutex
	tried    bool // To create it, only once
	job      syscall.Handle
	starting int // How many programs are being started
}

// turboStarting adds one to the programs that are being started (1), or takes
// it off them (-1).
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

// turboResume lets a process that Start left suspended run, unless someone is
// ending it. The documented way, ResumeThread, needs its thread, which exec
// doesn't give and has to be looked up among those of the whole system: 90 ms
// for each CGI with 4,000 threads. NtResumeProcess takes the process, and its
// cost can't be told from none.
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

// turboCantResume is whether turboResume failed, which nothing known does: the
// next programs aren't started suspended, instead of all of them being ended.
var turboCantResume atomic.Bool

// start starts cmd in its Job Object. Its process is created suspended, and
// runs once it is in it: running since its creation, it could start others
// before that (0.1 ms nearly always, up to 0.3 s with the processor busy),
// which were left outside, and went on when it was ended. If it can't go in a
// Job Object, it runs without one, and the failure is logged. If it is killed
// first (cmd.Cancel), it never runs.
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
	g.mutex.Lock() // A kill meanwhile waits for the Job Object, and ends it whole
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
		cmd.Process.Kill() // It ends as a program that fails: whoever started it answers so
	}
	return nil
}

// kill kills all the processes of the Job Object.
func (g *turboCGIGroup) kill() {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	g.killed = true
	if g.job != 0 {
		turboTerminateJobObject.Call(uintptr(g.job), 1)
	}
}

// wait waits for the CGI's process to end, and reaps it: on Windows the Job
// Object, not the process's ID, is what release lets go.
func (g *turboCGIGroup) wait(cmd *exec.Cmd) {
	cmd.Wait()
}

// exited follows the end of a process kept running (TurboProcess): nothing to do
// on Windows, where the Job Object is a handle, which no other process can get.
func (g *turboCGIGroup) exited() {}

// release closes the Job Object without killing anyone: the processes left by
// a CGI that ended normally go on.
func (g *turboCGIGroup) release(cmd *exec.Cmd) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.job == 0 {
		return
	}
	if err := turboLimitJob(g.job, 0); err != nil {
		// The limit stays: closing the Job Object ends the processes that the CGI left, which were to go on
		turboJobFailed(cmd.Path, "SetInformationJobObject (release)", err)
	}
	syscall.CloseHandle(g.job)
	g.job = 0
}
