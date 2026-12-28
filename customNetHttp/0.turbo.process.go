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

// Programs other than CGIs that run in a group of their own too (0.turbo.cgi_unix.go, 0.turbo.cgi_windows.go): the
// workers of the preprocessors, which are kept running, and Certbot, which runs to its end.

import (
	"bytes"
	"os/exec"
)

// TurboProcess is a process that Turbo keeps running in its own group. Killing it ends whatever it started, and on
// Windows so does the end of Turbo.
type TurboProcess struct {
	cmd    *exec.Cmd
	group  *turboCGIGroup
	exited chan struct{}
}

// TurboStartProcess starts cmd, which isn't one of exec.CommandContext: Kill ends it. Its input and output are best
// *os.File, which exec hands over without goroutines of its own.
func TurboStartProcess(cmd *exec.Cmd) (*TurboProcess, error) {
	group := turboCGIPrepare(cmd)
	cmd.Cancel = nil // Go only allows it in a command of CommandContext
	if err := group.start(cmd); err != nil {
		return nil, err
	}
	process := &TurboProcess{cmd: cmd, group: group, exited: make(chan struct{})}
	go func() {
		group.wait(cmd)
		group.exited()
		close(process.exited)
	}()
	return process, nil
}

// TurboInheritedEnvironment names the variables of Turbo's environment that a CGI gets besides the PATH and those of
// InheritEnv: what the system needs to run a program. A worker gets the same.
func TurboInheritedEnvironment() []string { return append([]string(nil), osDefaultInheritEnv...) }

// Exited is closed once the process has ended. What it started may still run, until Release.
func (p *TurboProcess) Exited() <-chan struct{} { return p.exited }

// Kill kills the process, which may already have ended, and whatever it started.
func (p *TurboProcess) Kill() {
	p.group.kill()
	p.cmd.Process.Kill() // On Windows it may have no Job Object
}

// Release waits for the end of the process, kills what it left running and lets its group go.
func (p *TurboProcess) Release() {
	<-p.exited
	p.group.kill()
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
