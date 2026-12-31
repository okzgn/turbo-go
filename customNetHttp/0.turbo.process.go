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

// How Turbo starts programs, each in a group of its own (0.turbo.cgi_unix.go, 0.turbo.cgi_windows.go). Those that run
// the scripts of the sites, a CGI or a worker of the preprocessors, all go through TurboStartProgram. Certbot, which runs
// to its end and isn't a script, through TurboCombinedOutput.

import (
	"bytes"
	"os"
	"os/exec"
	"syscall"
)

// TurboProgram is a program that runs scripts. It has nothing that only this process could give it: its input and its
// output are files. turbo:P17
type TurboProgram struct {
	Path   string   // From Dir, if it is relative
	Args   []string // The name of the program first
	Dir    string
	Env    []string // All its environment: without one it gets none, and never Turbo's
	Stdin  *os.File // Without one, there is nothing to read
	Stdout *os.File // Without one, as Stderr, what it writes is lost
	Stderr *os.File
	Worker bool // Kept running for many requests: what it started ends with it. What a CGI leaves goes on
	// SysProcAttr is that of exec.Cmd, as the user that runs it. Its group is set by TurboStartProgram.
	SysProcAttr *syscall.SysProcAttr
}

// TurboProcess is a TurboProgram that runs, in its own group, whoever started it: this process (TurboStartProgram) or
// another one that did it for this. turbo:P17
type TurboProcess interface {
	// Exited is closed once the process has ended. What it started may still run, until Release.
	Exited() <-chan struct{}
	// Kill kills the process, which may already have ended, and whatever it started.
	Kill()
	// Release waits for the end of the process and lets its group go, which nothing kills afterwards. What a worker
	// left running is killed.
	Release()
}

// turboOwnProcess is a TurboProcess that this process started. On Windows, the end of Turbo ends it too.
type turboOwnProcess struct {
	cmd    *exec.Cmd
	group  *turboCGIGroup
	worker bool
	exited chan struct{}
}

// TurboStartProgram starts a program that runs scripts: nothing else does. Whoever calls it closes its own copies of the
// program's files, and calls Release in the end.
func TurboStartProgram(program TurboProgram) (TurboProcess, error) {
	cmd := &exec.Cmd{Path: program.Path, Args: program.Args, Dir: program.Dir, Env: program.Env, SysProcAttr: program.SysProcAttr}
	if cmd.Env == nil {
		cmd.Env = []string{} // With nil, exec would give it Turbo's whole environment, TURBO_PASSWORD with it
	}
	// One by one: a nil *os.File in these fields isn't nil for exec
	if program.Stdin != nil {
		cmd.Stdin = program.Stdin
	}
	if program.Stdout != nil {
		cmd.Stdout = program.Stdout
	}
	if program.Stderr != nil {
		cmd.Stderr = program.Stderr
	}
	process, err := turboStart(cmd, program.Worker)
	if err != nil {
		return nil, err // And not a process that is nil
	}
	return process, nil
}

// turboStart starts cmd, whose input and output are files: with something else, exec makes goroutines that Exited may
// wait for.
func turboStart(cmd *exec.Cmd, worker bool) (*turboOwnProcess, error) {
	group := turboCGIPrepare(cmd)
	cmd.Cancel = nil // Kill ends it, and Go only allows it in a command of CommandContext
	if err := group.start(cmd); err != nil {
		return nil, err
	}
	process := &turboOwnProcess{cmd: cmd, group: group, worker: worker, exited: make(chan struct{})}
	go func() {
		group.wait(cmd) // On Linux the leader stays a zombie until Release
		if worker {
			group.exited()
		}
		close(process.exited)
	}()
	return process, nil
}

// TurboInheritedEnvironment names the variables of Turbo's environment that a CGI gets besides the PATH and those of
// InheritEnv: what the system needs to run a program. A worker gets the same.
func TurboInheritedEnvironment() []string { return append([]string(nil), osDefaultInheritEnv...) }

func (p *turboOwnProcess) Exited() <-chan struct{} { return p.exited }

func (p *turboOwnProcess) Kill() {
	p.group.kill()
	p.cmd.Process.Kill() // On Windows it may have no Job Object
}

func (p *turboOwnProcess) Release() {
	<-p.exited
	if p.worker {
		p.group.kill()
	}
	p.group.release(p.cmd)
}

// TurboCombinedOutput is cmd.CombinedOutput in a group of its own: when the context of cmd, one of exec.CommandContext,
// ends first, whatever cmd started is killed with it. exec alone kills only cmd, and what it started could hold its
// output for all of cmd.WaitDelay. What cmd leaves running when it ends by itself goes on.
func TurboCombinedOutput(cmd *exec.Cmd) ([]byte, error) {
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	group := turboCGIPrepare(cmd)
	if err := group.start(cmd); err != nil {
		return nil, err
	}
	err := cmd.Wait()  // Until cmd ends, exec calls cmd.Cancel, which kills the group
	group.release(cmd) // Without ending what cmd left
	return output.Bytes(), err
}
