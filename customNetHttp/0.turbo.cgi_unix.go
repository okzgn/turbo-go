//go:build unix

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
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
)

// turboCGIGroup is the process group of a CGI (turbo:P12): the process leads it, and what it starts inherits it.
type turboCGIGroup struct {
	pid    atomic.Int64
	mutex  sync.Mutex
	reaped bool // Never killed again: its ID may be another group's
}

// turboTerminal is whether Turbo was started from a terminal.
var turboTerminal = sync.OnceValue(func() bool {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = terminal.Close()
	return true
})

// TurboApart has the program that starts with attributes lead a process group of its own. If Turbo was started from a
// terminal, also a session: in that of Turbo, the program could write orders in the terminal as if they were typed
// (TIOCSTI), for the shell that is waiting there.
func TurboApart(attributes *syscall.SysProcAttr) {
	if turboTerminal() {
		attributes.Setsid = true
	} else {
		attributes.Setpgid = true
	}
}

// turboCGIPrepare gives cmd a process group of its own, which cmd.Cancel kills whole.
func turboCGIPrepare(cmd *exec.Cmd) *turboCGIGroup {
	group := &turboCGIGroup{}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	TurboApart(cmd.SysProcAttr)
	cmd.Cancel = func() error {
		return group.signal(cmd.Process.Pid)
	}
	return group
}

// start starts cmd, which makes its group before it runs the program.
func (g *turboCGIGroup) start(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	g.pid.Store(int64(cmd.Process.Pid))
	return nil
}

// signal kills the group led by pid, unless its ID may already name another group.
func (g *turboCGIGroup) signal(pid int) error {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if g.reaped {
		return os.ErrProcessDone
	}
	return syscall.Kill(-pid, syscall.SIGKILL)
}

func (g *turboCGIGroup) kill() {
	if pid := int(g.pid.Load()); pid > 0 {
		_ = g.signal(pid)
	}
}

func (g *turboCGIGroup) wait(cmd *exec.Cmd) {
	turboCGIWaitExit(cmd)
}

// exited follows the end, seen by wait, of the leader of a group kept running (turboOwnProcess). Outside Linux wait reaped
// it, and its ID may soon be another group's: what it left is killed now, and the group never again.
func (g *turboCGIGroup) exited() {
	if turboCGIKeepsLeader {
		return
	}
	g.kill()
	g.mutex.Lock()
	g.reaped = true
	g.mutex.Unlock()
}

// release ends the use of the group, which is never killed again; on Linux, it reaps the leader.
func (g *turboCGIGroup) release(cmd *exec.Cmd) {
	if !turboCGIKeepsLeader {
		return
	}
	g.mutex.Lock()
	g.reaped = true // Before reaping: a kill after it would reach whoever gets the ID
	g.mutex.Unlock()
	cmd.Wait()
}
