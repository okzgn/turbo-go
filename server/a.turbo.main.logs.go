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

// The logs: turbo.visits and turbo.denials, written while their files are there, and the error lines of the
// connections and of the CGIs, which are grouped by kind.

import (
	"bytes"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"turbo/customNetHttp"
)

// serverErrorLog is the ErrorLog of both servers (Go's errors of the connections), and cgiErrorLog that of the CGIs.
var (
	serverErrorLog = log.New(errorLines, "", 0)
	cgiErrorLog    = log.New(errorLines, "", 0)
)

var errorLines = &aggregatedLog{}

// scriptLines is where the standard error of the CGIs and of the dx workers goes, grouped too: a PHP with log_errors on
// writes a line for each request.
var scriptLines = &aggregatedLog{kindOf: scriptLineKind}

// scriptLineKind is the kind of a line of a script's standard error: its first four words, the program among them, with
// their digits as "0". Stopping at a digit, as aggregatedLogKind, all the scripts of a site with one in its name would
// be one kind.
func scriptLineKind(line string) string {
	words := strings.Fields(line)
	if len(words) > 4 {
		words = words[:4]
	}
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return '0'
		}
		return r
	}, strings.Join(words, " "))
}

// maxScriptLine is the most of a line of a script's standard error that is logged.
const maxScriptLine = 4 << 10

// scriptStderr is the standard error of a program (a CGI, a worker): it writes each line, cut at maxScriptLine bytes,
// to scriptLines after the name of the program in brackets, one word.
type scriptStderr struct {
	mutex    sync.Mutex
	prefix   string
	ownName  string // The prefix without ".exe", as a program names itself
	pending  []byte
	dropping bool // The rest of a line longer than maxScriptLine
}

func newScriptStderr(program string) *scriptStderr {
	name := strings.ReplaceAll(filepath.Base(filepath.FromSlash(program)), " ", "_")
	ownName := name
	if len(name) > 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		ownName = name[:len(name)-4]
	}
	return &scriptStderr{prefix: "[" + name + "] ", ownName: "[" + ownName + "] "}
}

func (w *scriptStderr) Write(p []byte) (int, error) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	for rest := p; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n')
		piece := rest
		if end != -1 {
			piece = rest[:end]
		}
		if !w.dropping {
			if room := maxScriptLine - len(w.pending); len(piece) > room {
				w.pending = append(w.pending, piece[:room]...)
				w.writeLocked(true)
				w.dropping = true
			} else {
				w.pending = append(w.pending, piece...)
			}
		}
		if end == -1 {
			break
		}
		if !w.dropping {
			w.writeLocked(false)
		}
		w.dropping = false
		rest = rest[end+1:]
	}
	return len(p), nil
}

// writeLocked writes the line pending, cut or not. Callers hold w.mutex.
func (w *scriptStderr) writeLocked(cut bool) {
	line := strings.TrimRight(string(w.pending), "\r")
	w.pending = w.pending[:0]
	if strings.TrimSpace(line) == "" {
		return
	}
	if cut {
		line += " (cut)"
	}
	prefix := w.prefix
	// The program names itself already
	if strings.HasPrefix(line, prefix) || strings.HasPrefix(line, w.ownName) {
		prefix = ""
	}
	_, _ = scriptLines.Write([]byte(prefix + strings.ToValidUTF8(line, "\uFFFD")))
}

func (w *scriptStderr) flush() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if len(w.pending) > 0 && !w.dropping {
		w.writeLocked(false)
	}
	w.pending, w.dropping = w.pending[:0], false
}

// logLine is what a program wrote in several lines as one, for an attribute of the log. Beyond maxScriptLine its middle
// is left out: the reason of a failure is at the start (Certbot) or at the end (Python).
func logLine(text string) string {
	line := strings.Join(strings.Fields(strings.ToValidUTF8(text, "\uFFFD")), " ")
	if len(line) <= maxScriptLine {
		return line
	}
	start, end := line[:maxScriptLine/2], line[len(line)-maxScriptLine/2:]
	return strings.ToValidUTF8(start, "") + " [...] " + strings.ToValidUTF8(end, "")
}

// aggregatedLog writes, as warnings, lines that anyone can make the server write: the first of each kind at once, and
// those that follow within aggregatedLogInterval counted, and written when it ends with the count and the last one. One
// line each would fill the log, and journald, past its rate limit, would drop Turbo's other messages. At most
// aggregatedLogKinds are kept apart; the rest share one.
type aggregatedLog struct {
	kindOf func(line string) string // The kind of a line, if not aggregatedLogKind's
	mutex  sync.Mutex
	kinds  map[string]*aggregatedKind
	timer  *time.Timer // The next write of the lines counted, while there are any
	closed bool        // Since close: each line is written at once
}

type aggregatedKind struct {
	count  int // Lines counted and not written yet
	last   string
	logged time.Time // When a line of this kind was last written
}

const (
	aggregatedLogInterval = time.Minute
	aggregatedLogKinds    = 64
)

// aggregatedLogKind is the kind of a line: its first four words, up to one with a digit (an address, a port) after the
// first, which may be "http2:"; or that of panicLogKind.
func aggregatedLogKind(line string) string {
	if kind, isPanic := panicLogKind(line); isPanic {
		return kind
	}
	words := strings.Fields(line)
	kept := words[:0]
	for index, word := range words {
		if len(kept) == 4 || (index > 0 && strings.ContainsAny(word, "0123456789")) {
			break
		}
		kept = append(kept, word)
	}
	return strings.Join(kept, " ")
}

// panicLogKind is the kind of the line of a handler's panic, "http: panic serving <address>: <value>" with its stack:
// the value up to its first digit and the function that panicked, so that the stack of each different panic is written.
func panicLogKind(line string) (string, bool) {
	first, stack, _ := strings.Cut(line, "\n")
	for _, prefix := range []string{"http: panic serving ", "http2: panic serving "} {
		after, found := strings.CutPrefix(first, prefix)
		if !found {
			continue
		}
		_, value, _ := strings.Cut(after, ": ")
		if digit := strings.IndexAny(value, "0123456789"); digit != -1 {
			value = value[:digit]
		}
		function, panicked := "", false
		for _, frame := range strings.Split(stack, "\n") {
			switch {
			case strings.HasPrefix(frame, "panic("):
				panicked = true
			case panicked && frame != "" && !strings.HasPrefix(frame, "\t"): // The function, not its file
				function, _, _ = strings.Cut(frame, "(")
			}
			if function != "" {
				break
			}
		}
		kind := strings.TrimSpace(prefix) + " " + strings.TrimSpace(value)
		if function != "" {
			kind += " in " + function
		}
		return kind, true
	}
	return "", false
}

func (l *aggregatedLog) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	kindOf := aggregatedLogKind
	if l.kindOf != nil {
		kindOf = l.kindOf
	}
	kind := kindOf(line)
	now := time.Now()
	l.mutex.Lock()
	if l.closed {
		l.mutex.Unlock()
		slog.Warn(line)
		return len(p), nil
	}
	if l.kinds == nil {
		l.kinds = make(map[string]*aggregatedKind)
	}
	entry := l.kinds[kind]
	if entry == nil && len(l.kinds) >= aggregatedLogKinds-1 {
		// The kinds idle for an interval are forgotten: part of a line is what a client sends, which could take every
		// place for good.
		for known, old := range l.kinds {
			if old.count == 0 && now.Sub(old.logged) >= aggregatedLogInterval {
				delete(l.kinds, known)
			}
		}
	}
	if entry == nil {
		if len(l.kinds) >= aggregatedLogKinds-1 { // The last place is for all the others
			kind = "(other)"
			entry = l.kinds[kind]
		}
		if entry == nil {
			entry = &aggregatedKind{}
			l.kinds[kind] = entry
		}
	}
	if entry.count == 0 && now.Sub(entry.logged) >= aggregatedLogInterval { // The first in a while: at once
		entry.logged = now
		l.mutex.Unlock()
		slog.Warn(line)
		return len(p), nil
	}
	entry.count++
	entry.last = line
	if l.timer == nil {
		l.timer = time.AfterFunc(aggregatedLogInterval, l.flush)
	}
	l.mutex.Unlock()
	return len(p), nil
}

// close writes the lines counted and, from then on, each line at once: the shutdown calls it last.
func (l *aggregatedLog) close() {
	l.mutex.Lock()
	l.closed = true
	l.mutex.Unlock()
	l.flush()
}

// flush writes the lines counted, one per kind, with the count and the last one.
func (l *aggregatedLog) flush() {
	type counted struct {
		kind, last string
		count      int
	}
	var lines []counted
	now := time.Now()
	l.mutex.Lock()
	for kind, entry := range l.kinds {
		if entry.count > 0 {
			lines = append(lines, counted{kind, entry.last, entry.count})
			entry.count, entry.last, entry.logged = 0, "", now
		}
	}
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.mutex.Unlock()
	sort.Slice(lines, func(i, j int) bool { return lines[i].kind < lines[j].kind })
	for _, line := range lines {
		slog.Warn("Repeated errors (logged once a minute at most)", "kind", line.kind, "count", line.count, "last", line.last)
	}
}

// visitsLogOpen and denialsLogOpen say whether each log is open without taking logMutex: most servers have no
// turbo.visits.
var visitsLogOpen, denialsLogOpen atomic.Bool

func logsOpenLocked() {
	visitsLogOpen.Store(visitsLogFile != nil)
	denialsLogOpen.Store(denialsLogFile != nil)
}

func serverSetLogState(logType string, logFile *os.File) {
	logMutex.Lock()
	defer logMutex.Unlock()
	defer logsOpenLocked()

	switch logType {
	case visitsLogName:
		if visitsLogFile == logFile {
			return
		}
		if visitsLogFile != nil {
			closeLog(visitsLogFile)
		}
		visitsLogFile = logFile
	case denialsLogName:
		if denialsLogFile == logFile {
			return
		}
		if denialsLogFile != nil {
			closeLog(denialsLogFile)
		}
		denialsLogFile = logFile
	}
}

// closeLog closes a log file, saying so if it fails (the last lines may be lost).
func closeLog(logFile *os.File) {
	if err := logFile.Close(); err != nil {
		slog.Warn("Can't close the log", "file", logFile.Name(), "error", err)
	}
}

func serverGetLogState(logType string) *os.File {
	logMutex.Lock()
	defer logMutex.Unlock()

	switch logType {
	case visitsLogName:
		return visitsLogFile
	case denialsLogName:
		return denialsLogFile
	}
	return nil
}

// refreshLogFiles opens or closes each log as its file exists in baseDir or not, and opens it again when the file there
// is another one (rotated by renaming it). It runs with the periodic settings check: requests never stat the files.
func refreshLogFiles(baseDir string) {
	for _, logType := range []string{visitsLogName, denialsLogName} {
		pathInfo, statErr := os.Stat(baseDir + logType)
		openFile := serverGetLogState(logType)
		if openFile != nil && statErr == nil {
			if openInfo, err := openFile.Stat(); err == nil && os.SameFile(openInfo, pathInfo) {
				continue
			}
		}
		if statErr == nil && !pathInfo.Mode().IsRegular() { // A FIFO would wait for a reader, with settingsUpdateMutex held
			if previous, _ := logOpenProblems.Swap(baseDir+logType, "not a regular file"); previous != "not a regular file" {
				slog.Warn("Can't open the log: it isn't a regular file", "file", baseDir+logType)
			}
			if openFile != nil {
				serverSetLogState(logType, nil)
			}
			continue
		}
		if statErr == nil {
			logFile, openErr := os.OpenFile(baseDir+logType, os.O_APPEND|os.O_CREATE|os.O_WRONLY|logOpenFlags, 0600) // #nosec G304 -- fixed log name in the sites directory
			if openErr == nil {
				serverSetLogState(logType, logFile)
				logOpenProblems.Delete(baseDir + logType)
			} else if previous, _ := logOpenProblems.Swap(baseDir+logType, openErr.Error()); previous != openErr.Error() {
				// Once while the error is the same; the file that was open, if any, keeps getting the lines
				slog.Warn("Can't open the log", "file", baseDir+logType, "error", openErr)
			}
		} else if openFile != nil {
			serverSetLogState(logType, nil)
		}
	}
}

// logOpenProblems is, per log path, the last error of opening it, to warn about it once.
var logOpenProblems sync.Map

// logField writes a field of a log line as it is, or quoted and escaped if it has spaces, quotes, characters that don't
// print or invalid UTF-8: a client can't forge fields or lines, nor send sequences to a terminal.
func logField(field string) string {
	if field == "" {
		return `""`
	}
	for _, r := range field {
		if r <= ' ' || r == '"' || r == utf8.RuneError || !strconv.IsPrint(r) {
			return strconv.Quote(field)
		}
	}
	return field
}

func serverWriteLogs(logType string, request *customNetHttp.Request, timestamp int64, prefix string) {
	open := &visitsLogOpen
	if logType == denialsLogName {
		open = &denialsLogOpen
	}
	if !open.Load() {
		return
	}
	line := ""
	if request == nil { // A line of turbo.denials: who (the first word of prefix), when (Unix seconds) and what
		who, what, _ := strings.Cut(prefix, " ")
		line = who + " " + strconv.FormatInt(time.Now().Unix(), 10) + " " + what + "\n"
	} else {
		line = prefix + " " + request.RemoteAddr + " " + strconv.FormatInt(timestamp, 10) + " " + logField(request.Method) + " " + logField(request.Host) + " " + logField(request.RequestURI) + " " + "\n"
	}

	logMutex.Lock()
	defer logMutex.Unlock()
	logFile := visitsLogFile
	if logType == denialsLogName {
		logFile = denialsLogFile
	}
	if logFile != nil {
		_, _ = logFile.WriteString(line) // A log that can't be written has nowhere to report it per request
	}
}
