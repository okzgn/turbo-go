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

// The input of a CGI, its output and the end of its processes (turbo:P12, turbo:P16). A process that the CGI leaves
// running inherits its output: the request doesn't wait for it to close it. The process group, or the Job Object on
// Windows, is in 0.turbo.cgi_unix.go and 0.turbo.cgi_windows.go.

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
)

// turboCGIOutputGrace is how long the output of a CGI that has ended is still read without new data.
var turboCGIOutputGrace = time.Second

const turboCGIReadBuffer = 32 << 10

var turboCGIClockStart = time.Now()

// turboCGINow is the time in nanoseconds on the monotonic clock, which a change of the system time doesn't affect.
func turboCGINow() int64 { return int64(time.Since(turboCGIClockStart)) }

// turboCGIInput is the body of a request on its way to a CGI (turbo:P16). exec closes the input of the CGI when the
// body ends, also if it ends in an error, and the CGI would take a part for the whole: on an error, Read ends the CGI
// first.
type turboCGIInput struct {
	body    io.Reader
	missing int64         // What is left of the declared length, or -1 if it isn't known
	running chan struct{} // Closed once end can be used
	end     func()        // Ends the CGI and what it started
	failure atomic.Pointer[error]
}

// newTurboCGIInput is the input of a CGI that doesn't run yet, for a body of a length (-1: not known).
func newTurboCGIInput(body io.Reader, length int64) *turboCGIInput {
	return &turboCGIInput{body: body, missing: length, running: make(chan struct{})}
}

// started says how to end the CGI, which runs. Read may be waiting for it: exec reads the body from before Start
// returns.
func (in *turboCGIInput) started(end func()) {
	if in != nil {
		in.end = end
		close(in.running)
	}
}

func (in *turboCGIInput) Read(p []byte) (int, error) {
	n, err := in.body.Read(p)
	if in.missing > 0 {
		in.missing = max(in.missing-int64(n), 0)
	}
	if err == io.EOF && in.missing > 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil && err != io.EOF {
		<-in.running
		in.failure.Store(&err) // Before the CGI ends, so that what it leaves of an answer isn't taken for one
		in.end()
	}
	return n, err
}

// failed is why the CGI was ended without the whole body, or nil. A request without a body has no input (nil).
func (in *turboCGIInput) failed() error {
	if in == nil {
		return nil
	}
	if failure := in.failure.Load(); failure != nil {
		return *failure
	}
	return nil
}

// turboCGIOutput is the output of a CGI. A goroutine reads the pipe, so that reading can stop while the pipe is still
// open.
type turboCGIOutput struct {
	file     *os.File // Read end of the pipe
	chunks   chan []byte
	pending  []byte
	stopped  chan struct{}
	ended    chan struct{} // Closed when the goroutine ends
	stopOnce sync.Once
	reading  atomic.Bool  // The goroutine is in Read
	lastData atomic.Int64 // When data last came or was handed over (turboCGINow)
}

// turboCGIOutputPipe creates the pipe of a CGI's output: what reads it, and the end for the process, which the caller
// closes after Start.
func turboCGIOutputPipe() (*turboCGIOutput, *os.File, error) {
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	o := &turboCGIOutput{file: readEnd, chunks: make(chan []byte, 16), stopped: make(chan struct{}), ended: make(chan struct{})}
	o.lastData.Store(turboCGINow())
	go func() {
		defer close(o.ended)
		defer close(o.chunks)
		// A short read hands over a copy of its size, and keeps the buffer: a CGI that writes line by line doesn't take
		// a whole buffer for each line.
		buffer := make([]byte, turboCGIReadBuffer)
		for {
			o.lastData.Store(turboCGINow()) // Also after a slow client took the previous data
			o.reading.Store(true)
			n, err := readEnd.Read(buffer)
			o.reading.Store(false)
			if n > 0 {
				o.lastData.Store(turboCGINow())
				chunk := buffer[:n]
				if n < turboCGIReadBuffer/4 {
					chunk = append([]byte(nil), chunk...)
				} else {
					buffer = make([]byte, turboCGIReadBuffer)
				}
				select {
				case o.chunks <- chunk:
				case <-o.stopped:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return o, writeEnd, nil
}

// Read returns what the CGI wrote; after stop, only what was already received.
func (o *turboCGIOutput) Read(p []byte) (int, error) {
	if len(o.pending) == 0 {
		select {
		case chunk, open := <-o.chunks:
			if !open {
				return 0, io.EOF
			}
			o.pending = chunk
		case <-o.stopped:
			select {
			case chunk, open := <-o.chunks:
				if !open {
					return 0, io.EOF
				}
				o.pending = chunk
			default:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, o.pending)
	o.pending = o.pending[n:]
	return n, nil
}

// stop closes the read end, which unblocks the goroutine (on Windows too, where Close cancels the read).
func (o *turboCGIOutput) stop() {
	o.stopOnce.Do(func() {
		close(o.stopped)
		o.file.Close()
	})
}

// watch follows the process of a CGI, already started, and returns a channel that is closed when everything is settled.
//
// When the process ends, the output is read until turboCGIOutputGrace passes without new data, and what the process
// left running goes on. When ctx ends, reading stops at once and the group is killed: by exec (cmd.Cancel) if the
// process still ran, and here if it had ended.
//
// The reader must call stop before waiting for the channel. Until then the group isn't released, and can still be
// killed: P12 does it if the answer can't be used.
func (o *turboCGIOutput) watch(ctx context.Context, cmd *exec.Cmd, group *turboCGIGroup) <-chan struct{} {
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		group.wait(cmd) // On Linux the leader stays a zombie until release
		close(exited)
	}()
	go func() {
		defer close(done)
		defer func() {
			<-o.stopped
			group.release(cmd)
		}()
		select {
		case <-exited:
		case <-ctx.Done():
			o.stop()
			<-exited
			group.kill() // exec kills no one if the process had already ended
			return
		}
		exitedAt := turboCGINow()
		for {
			// First whether it waits, and then since when: the other way round, a wait that has just begun would count
			// from the previous data.
			waiting := o.reading.Load()
			idle := time.Duration(turboCGINow() - max(o.lastData.Load(), exitedAt))
			if idle >= turboCGIOutputGrace && waiting {
				o.stop()
				return
			}
			select {
			case <-o.stopped:
				if ctx.Err() != nil { // What it left doesn't go on
					group.kill()
				}
				return
			case <-o.ended: // All the output is read
				if ctx.Err() != nil {
					group.kill()
				}
				return
			case <-ctx.Done():
				group.kill()
				o.stop()
				return
			case <-time.After(max(turboCGIOutputGrace-idle, 50*time.Millisecond)):
			}
		}
	}()
	return done
}
