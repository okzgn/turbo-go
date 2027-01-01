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

package server

import (
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procCancelSynchronousIo   = lazySystemProc("kernel32.dll", "CancelSynchronousIo")
	procQueryThreadCycleTime  = lazySystemProc("kernel32.dll", "QueryThreadCycleTime")
	threadTerminateQueryLimit = uint32(0x0001 | 0x0800) // THREAD_TERMINATE, to cancel what it waits for, and THREAD_QUERY_LIMITED_INFORMATION
)

// unlessHeldUp runs work, which moves, opens, changes or deletes things that a script of a site may hold up. On Windows,
// who has something open, also only to read it, can have whoever does that wait until it lets go of it (an oplock), for
// ever, and a folder can't be moved while something in it is held so. What waits for longer than limit is cancelled: it
// ends with an error (heldOpen), and work goes on. The next ones aren't waited for so long.
func unlessHeldUp(limit time.Duration, work func() error) error {
	runtime.LockOSThread() // It is a thread that is cancelled
	defer runtime.UnlockOSThread()
	self, _ := syscall.GetCurrentProcess()
	const thisThread = ^syscall.Handle(1) // -2, as GetCurrentThread says it
	var thread syscall.Handle
	if err := syscall.DuplicateHandle(self, thisThread, self, &thread, threadTerminateQueryLimit, false, 0); err != nil {
		return work()
	}
	defer syscall.CloseHandle(thread)
	cycles := func() (used uint64) { // Of the processor: something that waits uses none
		_, _, _ = procQueryThreadCycleTime.Call(uintptr(thread), uintptr(unsafe.Pointer(&used))) // #nosec G103 -- it writes there, by address
		return used
	}
	const looks = 4
	var mutex sync.Mutex // Held to cancel: never something that comes after work
	var timer *time.Timer
	ended, used, still, patience := false, cycles(), 0, looks
	mutex.Lock()
	timer = time.AfterFunc(limit/looks, func() {
		mutex.Lock()
		defer mutex.Unlock()
		if ended {
			return
		}
		if now := cycles(); now != used {
			used, still = now, 0
		} else if still++; still >= patience {
			_, _, _ = procCancelSynchronousIo.Call(uintptr(thread)) // It waits for something else if there is nothing to cancel
			patience = 1
		}
		timer.Reset(limit / looks)
	})
	mutex.Unlock()
	defer func() {
		mutex.Lock()
		defer mutex.Unlock()
		ended = true
		timer.Stop()
	}()
	return work()
}
