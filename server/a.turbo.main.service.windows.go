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

// Turbo as a service of Windows, which starts with the machine: the service is the administrator process
// (a.turbo.main.root.windows.go), as SYSTEM, and what both processes would write in a console goes to the event log.
// Nothing has to be said to Turbo: Windows is asked whether it started it as one.

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	procStartServiceCtrlDispatcher   = lazySystemProc("advapi32.dll", "StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerEx = lazySystemProc("advapi32.dll", "RegisterServiceCtrlHandlerExW")
	procSetServiceStatus             = lazySystemProc("advapi32.dll", "SetServiceStatus")
	procOpenSCManager                = lazySystemProc("advapi32.dll", "OpenSCManagerW")
	procOpenService                  = lazySystemProc("advapi32.dll", "OpenServiceW")
	procCloseServiceHandle           = lazySystemProc("advapi32.dll", "CloseServiceHandle")
	procQueryServiceConfig2          = lazySystemProc("advapi32.dll", "QueryServiceConfig2W")
	procChangeServiceConfig2         = lazySystemProc("advapi32.dll", "ChangeServiceConfig2W")
	procRegisterEventSource          = lazySystemProc("advapi32.dll", "RegisterEventSourceW")
	procReportEvent                  = lazySystemProc("advapi32.dll", "ReportEventW")
	procProcessIDToSessionID         = lazySystemProc("kernel32.dll", "ProcessIdToSessionId")
)

// Of a service (winsvc.h)
const (
	serviceStopped      = 1
	serviceStartPending = 2
	serviceStopPending  = 3
	serviceRunning      = 4

	serviceControlStop     = 1
	serviceControlShutdown = 5
)

// serviceStatus is SERVICE_STATUS.
type serviceStatus struct {
	kind, state, accepts, code, ownCode, checkpoint, wait uint32
}

// windowsService is the service that this process is.
type windowsService struct {
	run    func(stop chan os.Signal, started func()) int
	stop   chan os.Signal
	code   int
	handle uintptr

	mutex  sync.Mutex
	status serviceStatus
}

var thisService atomic.Pointer[windowsService] // The functions that Windows calls are given no other thing

// rootOutputs are where what the web process writes goes: its output and its standard error.
var rootOutputs = [2]io.Writer{os.Stdout, os.Stderr}

// asServiceOrNot runs the administrator process, as a service if Windows started it as one, and returns its exit code.
func asServiceOrNot(run func(stop chan os.Signal, started func()) int) int {
	service := &windowsService{run: run, stop: make(chan os.Signal, 2)}
	var session uint32
	// #nosec G103 G115 -- the number of this process, and where the function writes, by address
	if ok, _, _ := procProcessIDToSessionID.Call(uintptr(os.Getpid()), uintptr(unsafe.Pointer(&session))); ok == 0 || session != 0 {
		return run(service.stop, func() {}) // The services are in the session 0
	}
	thisService.Store(service)
	table := [2]struct { // SERVICE_TABLE_ENTRY. The name isn't looked at in a process with one service
		name *uint16
		main uintptr
	}{{name: utf16Text(serverName), main: syscall.NewCallback(serviceMain)}}
	ok, _, err := procStartServiceCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0]))) // #nosec G103 -- the table goes by address. It returns once the service has stopped
	const notAService = syscall.Errno(1063)
	switch {
	case errors.Is(err, notAService) && ok == 0: // A scheduled task, or another program that makes services
		return run(service.stop, func() {})
	case ok == 0:
		slog.Error("Turbo can't be a service: it does not start", "error", err)
		return 1
	}
	return service.code
}

// serviceMain is what Windows calls, in a thread of its own, to run the service.
func serviceMain(count uint32, arguments **uint16) uintptr {
	service := thisService.Load()
	name := serverName
	if count > 0 && arguments != nil {
		name = textAt(*arguments)
	}
	handle, _, err := procRegisterServiceCtrlHandlerEx.Call(uintptr(unsafe.Pointer(utf16Text(name))), syscall.NewCallback(serviceControl), 0) // #nosec G103 -- the name goes by address
	if handle == 0 {
		service.code = 1
		slog.Error("Turbo can't be a service: it does not start", "error", err)
		return 0
	}
	service.handle = handle
	service.set(serviceStartPending, 0)
	log := openEventLog()
	rootOutputs = [2]io.Writer{log, log}
	slog.SetDefault(slog.New(slog.NewTextHandler(log, nil)))
	restartIfItFails(name)
	ended := make(chan struct{})
	go service.stillGoing(ended)
	service.code = service.run(service.stop, func() { service.set(serviceRunning, 0) })
	close(ended)
	service.set(serviceStopped, service.code)
	return 0
}

// serviceControl is what Windows calls to say something to the service.
func serviceControl(control uint32, _ uint32, _ uintptr, _ uintptr) uintptr {
	const notImplemented = 120
	service := thisService.Load()
	switch control {
	case serviceControlStop, serviceControlShutdown:
		service.set(serviceStopPending, 0)
		select {
		case service.stop <- syscall.SIGTERM:
		default: // It was already asked for
		}
		return 0
	case 4: // SERVICE_CONTROL_INTERROGATE
		return 0
	}
	return notImplemented
}

// set tells Windows what the service is doing. A service that is stopping doesn't start any more.
func (service *windowsService) set(state uint32, code int) {
	const ownProcess, acceptStop, acceptShutdown, ownError = 0x10, 1, 4, 1066
	service.mutex.Lock()
	defer service.mutex.Unlock()
	if service.status.state == serviceStopPending && state != serviceStopped && state != serviceStopPending {
		return
	}
	status := serviceStatus{kind: ownProcess, state: state}
	switch state {
	case serviceRunning:
		status.accepts = acceptStop | acceptShutdown
	case serviceStopped:
		if code != 0 {
			status.code, status.ownCode = ownError, uint32(code) // #nosec G115 -- an exit code
		}
	default:
		status.checkpoint, status.wait = service.status.checkpoint+1, 10_000 // Milliseconds until the next time
	}
	service.status = status
	_, _, _ = procSetServiceStatus.Call(service.handle, uintptr(unsafe.Pointer(&status))) // #nosec G103 -- the status goes by address
}

// stillGoing says again every 3 seconds that the service is starting or stopping: Windows takes for hung one that doesn't.
func (service *windowsService) stillGoing(ended <-chan struct{}) {
	for {
		select {
		case <-ended:
			return
		case <-time.After(3 * time.Second):
		}
		service.mutex.Lock()
		state := service.status.state
		service.mutex.Unlock()
		if state == serviceStartPending || state == serviceStopPending {
			service.set(state, 0)
		}
	}
}

// restartIfItFails has Windows start the service again if it ends by itself, unless whoever installed it said something
// else.
func restartIfItFails(name string) {
	const connect, query, change, start = 0x1, 0x1, 0x2, 0x10
	const failureActions, onOwnErrorsToo, restart = 2, 4, 1
	manager, _, err := procOpenSCManager.Call(0, 0, connect)
	if manager == 0 {
		slog.Warn("Windows won't start the service again if it fails", "error", err)
		return
	}
	defer procCloseServiceHandle.Call(manager)                                                                     // #nosec G104 -- just opened
	service, _, err := procOpenService.Call(manager, uintptr(unsafe.Pointer(utf16Text(name))), query|change|start) // #nosec G103 -- the name goes by address
	if service == 0 {
		slog.Warn("Windows won't start the service again if it fails", "error", err)
		return
	}
	defer procCloseServiceHandle.Call(service) // #nosec G104 -- just opened
	type action struct{ kind, delay uint32 }
	type actions struct { // SERVICE_FAILURE_ACTIONS
		reset            uint32
		message, command *uint16
		count            uint32
		list             *action
	}
	buffer := make([]uint64, 1024) // Up to 8 KiB, says its documentation
	var needed uint32
	// #nosec G103 -- the functions of the system take their arguments by address
	if ok, _, _ := procQueryServiceConfig2.Call(service, failureActions, uintptr(unsafe.Pointer(&buffer[0])), uintptr(8*len(buffer)), uintptr(unsafe.Pointer(&needed))); ok == 0 || (*actions)(unsafe.Pointer(&buffer[0])).count > 0 {
		return
	}
	list := []action{{restart, 5_000}, {restart, 30_000}, {restart, 60_000}}         // Milliseconds. The last one is repeated
	wanted := actions{reset: 24 * 60 * 60, count: uint32(len(list)), list: &list[0]} // #nosec G115 -- three
	too := uint32(1)
	// #nosec G103 -- as above
	ok, _, err := procChangeServiceConfig2.Call(service, failureActions, uintptr(unsafe.Pointer(&wanted)))
	if ok != 0 {
		// #nosec G103 -- as above
		ok, _, err = procChangeServiceConfig2.Call(service, onOwnErrorsToo, uintptr(unsafe.Pointer(&too)))
	}
	if ok == 0 {
		slog.Warn("Windows won't start the service again if it fails", "error", err)
	}
}

// eventLog writes each line to the event log of Windows, "Application".
type eventLog struct {
	mutex  sync.Mutex
	source uintptr
	rest   []byte // The beginning of a line
}

const eventSourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\` + serverName

// openEventLog registers Turbo in the event log, with the messages of a program of Windows that only has what it is
// given.
func openEventLog() *eventLog {
	log := &eventLog{}
	log.source, _, _ = procRegisterEventSource.Call(0, uintptr(unsafe.Pointer(utf16Text(serverName)))) // #nosec G103 -- the name goes by address
	kinds := uint32(1 | 2 | 4)                                                                         // Errors, warnings and information
	if err := errors.Join(setMachineText(eventSourceKey, "EventMessageFile", `%SystemRoot%\System32\EventCreate.exe`), setMachineValue(eventSourceKey, "TypesSupported", kinds, false)); err != nil {
		log.report("The event log can't be told what Turbo's messages are: "+err.Error(), slog.LevelWarn)
	}
	return log
}

func (log *eventLog) Write(content []byte) (int, error) {
	log.mutex.Lock()
	defer log.mutex.Unlock()
	log.rest = append(log.rest, content...)
	for {
		line, rest, whole := bytes.Cut(log.rest, []byte("\n"))
		if !whole && len(line) < 1<<16 {
			return len(content), nil
		}
		text := strings.TrimSpace(string(line))
		log.rest = append([]byte(nil), rest...)
		if !whole {
			log.rest = nil
		}
		if text != "" {
			log.report(text, levelOfLine(text))
		}
	}
}

// levelOfLine is that of a line of slog. Another line, as those of a program that fails, is an error.
func levelOfLine(line string) slog.Level {
	if strings.HasPrefix(line, "time=") {
		for _, level := range []slog.Level{slog.LevelInfo, slog.LevelWarn, slog.LevelDebug} {
			if strings.Contains(line[:min(len(line), 60)], " level="+level.String()+" ") {
				return level
			}
		}
	}
	return slog.LevelError
}

func (log *eventLog) report(text string, level slog.Level) {
	const longest = 31_839 // Characters of an event
	kind := uintptr(4)
	switch level {
	case slog.LevelError:
		kind = 1
	case slog.LevelWarn:
		kind = 2
	}
	encoded := utf16.Encode([]rune(strings.ReplaceAll(text, "\x00", " ")))
	encoded = append(encoded[:min(len(encoded), longest)], 0)
	list := [1]*uint16{&encoded[0]}
	// #nosec G103 -- ReportEvent takes its arguments by address
	_, _, _ = procReportEvent.Call(log.source, kind, 0, 1, 0, 1, 0, uintptr(unsafe.Pointer(&list[0])), 0)
}
