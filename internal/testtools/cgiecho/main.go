// Echo CGI: it answers the relevant environment variables and the size of the body it read. Its query changes that:
//
//	sleep=<ms>          waits before responding; with mark=<path>, creates that file after the wait
//	header=<line>       writes that header line before Content-Type (repeatable)
//	bigheader=<bytes>   writes a header line of that size
//	after=<ms>          keeps running that long after writing, with its output open
//	raw=1               only writes the content of the requested script (SCRIPT_FILENAME): any CGI response;
//	                    with again=<n>, n lines more, every=<ms> (20) apart, and with done=<path>, that file at its end
//	big=<bytes>         responds with that many bytes, in chunks
//	child=<ms>          leaves a child that inherits its output, waits that long and creates the file childmark=<path>
//	childstdin=<ms>     the same, with a child that inherits its input instead
//	childstderr=<ms>    the same, with one that inherits its standard error, and writes a line to it before the file
//	procstatus=1        writes the Uid and Cap* lines of /proc/self/status (Linux)
//	env=<NAME,NAME…>    also writes those variables
//	stderr=<n>          writes n lines to its standard error, as a PHP with log_errors
//	early=1             writes its headers and a line before it reads its body
//	whole=<path>        creates that file when its input ends, taking what it read for the whole body
//	try=<what>|<path>   also writes whether it can do something with a file (repeatable), and why not: tries
//	run=<text>          also runs a program, which with its arguments is what every run says, and writes its output
package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// try does something with a file, "<what>|<path>", or with two.
func try(what string) error {
	what, path, _ := strings.Cut(what, "|")
	path, other, _ := strings.Cut(path, "|")
	switch what {
	case "read":
		_, err := os.ReadFile(path)
		return err
	case "write":
		file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return err
		}
		defer file.Close()
		_, err = file.WriteString("x")
		return err
	case "list":
		_, err := os.ReadDir(path)
		return err
	case "folder":
		return os.Mkdir(path, 0755)
	case "remove":
		return os.Remove(path)
	case "rename":
		return os.Rename(path, other)
	case "hardlink":
		return os.Link(path, other)
	case "junction": // Windows. path is a link to other
		return exec.Command("cmd", "/c", "mklink", "/J", path, other).Run()
	case "permissions": // Windows. For everyone
		return exec.Command("icacls", path, "/grant", "*S-1-1-0:F").Run()
	case "close": // Windows. To everyone else
		return exec.Command("icacls", path, "/inheritance:r").Run()
	case "kill":
		pid, err := strconv.Atoi(path)
		if err != nil {
			return err
		}
		process, err := os.FindProcess(pid)
		if err != nil {
			return err
		}
		return process.Kill()
	}
	return errors.New("not something that this can do")
}

func main() {
	if ms, err := strconv.Atoi(os.Getenv("CGIECHO_CHILD")); err == nil { // The child of child=, childstdin= or childstderr=
		time.Sleep(time.Duration(ms) * time.Millisecond)
		if os.Getenv("CGIECHO_CHILDSTDERR") != "" { // On a pipe closed meanwhile, the line ends the process (SIGPIPE)
			fmt.Fprintln(os.Stderr, "cgiecho: a line of the process that the CGI left")
		}
		if mark := os.Getenv("CGIECHO_CHILDMARK"); mark != "" {
			os.WriteFile(mark, nil, 0644)
		}
		return
	}
	q, _ := url.ParseQuery(os.Getenv("QUERY_STRING"))
	if q.Get("raw") != "" {
		if script, err := os.Open(os.Getenv("SCRIPT_FILENAME")); err == nil {
			io.Copy(os.Stdout, script)
			script.Close()
		}
		again, _ := strconv.Atoi(q.Get("again"))
		every, err := strconv.Atoi(q.Get("every"))
		if err != nil {
			every = 20
		}
		for ; again > 0; again-- {
			time.Sleep(time.Duration(every) * time.Millisecond)
			if _, err := io.WriteString(os.Stdout, "again\n"); err != nil {
				return // No one takes it
			}
		}
		if ms, err := strconv.Atoi(q.Get("after")); err == nil {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		if done := q.Get("done"); done != "" {
			os.WriteFile(done, nil, 0644)
		}
		return
	}
	if size, err := strconv.Atoi(q.Get("big")); err == nil {
		io.Copy(io.Discard, os.Stdin)
		fmt.Print("Content-Type: application/octet-stream\r\n\r\n")
		chunk := []byte(strings.Repeat("x", 32<<10))
		for left := size; left > 0; left -= len(chunk) {
			if _, err := os.Stdout.Write(chunk[:min(left, len(chunk))]); err != nil {
				return // The client went away
			}
		}
		if ms, err := strconv.Atoi(q.Get("after")); err == nil {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
		return
	}
	if ms := q.Get("child"); ms != "" {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "CGIECHO_CHILD="+ms, "CGIECHO_CHILDMARK="+q.Get("childmark"))
		child.Stdout = os.Stdout
		child.Start()
	}
	if ms := q.Get("childstderr"); ms != "" {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "CGIECHO_CHILD="+ms, "CGIECHO_CHILDMARK="+q.Get("childmark"), "CGIECHO_CHILDSTDERR=1")
		child.Stderr = os.Stderr
		child.Start()
	}
	if ms := q.Get("childstdin"); ms != "" {
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "CGIECHO_CHILD="+ms, "CGIECHO_CHILDMARK="+q.Get("childmark"))
		child.Stdin = os.Stdin
		child.Start()
	}
	early := q.Get("early") != ""
	if early {
		fmt.Print("Content-Type: text/plain\r\n\r\nearly\n")
	}
	if ms, err := strconv.Atoi(q.Get("sleep")); err == nil {
		time.Sleep(time.Duration(ms) * time.Millisecond)
		if mark := q.Get("mark"); mark != "" {
			os.WriteFile(mark, nil, 0644)
		}
	}
	n, _ := io.Copy(io.Discard, os.Stdin)
	if whole := q.Get("whole"); whole != "" {
		os.WriteFile(whole, nil, 0644)
	}
	if early {
		fmt.Printf("BODY_BYTES=%d\n", n)
		return
	}
	for _, line := range q["header"] {
		fmt.Print(line + "\r\n")
	}
	if size, err := strconv.Atoi(q.Get("bigheader")); err == nil {
		fmt.Print("X-Big: " + strings.Repeat("a", max(size-len("X-Big: "), 0)) + "\r\n")
	}
	fmt.Print("Content-Type: text/plain\r\n\r\n")
	if q.Get("procstatus") != "" {
		status, _ := os.ReadFile("/proc/self/status")
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Cap") || strings.HasPrefix(line, "Uid:") {
				fmt.Println(line)
			}
		}
	}
	if n, err := strconv.Atoi(q.Get("stderr")); err == nil {
		for i := 0; i < n; i++ {
			fmt.Fprintf(os.Stderr, "PHP Warning:  Undefined variable $x%d in /site/x.php on line %d\n", i, i)
		}
	}
	keys := []string{"QUERY_STRING", "REDIRECT_STATUS", "SCRIPT_FILENAME", "SCRIPT_NAME", "DOCUMENT_ROOT", "REQUEST_URI", "CONTENT_LENGTH", "HTTP_HOST", "PATH_INFO", "HTTP_COOKIE"}
	for _, k := range keys {
		fmt.Printf("%s=%s\n", k, os.Getenv(k))
	}
	for _, k := range strings.Split(q.Get("env"), ",") {
		if k != "" {
			fmt.Printf("%s=%s\n", k, os.Getenv(k))
		}
	}
	for _, what := range q["try"] {
		result := "ok"
		if err := try(what); err != nil {
			result = strings.Join(strings.Fields(err.Error()), " ")
		}
		fmt.Printf("TRY %s: %s\n", what, result)
	}
	if order := q["run"]; len(order) > 0 {
		output, err := exec.Command(order[0], order[1:]...).CombinedOutput()
		fmt.Printf("RUN %v: %s\n", err, output)
	}
	env := os.Environ()
	sort.Strings(env)
	var names []string
	for _, e := range env {
		names = append(names, strings.SplitN(e, "=", 2)[0])
	}
	fmt.Printf("ENV_NAMES=%s\n", strings.Join(names, ","))
	fmt.Printf("BODY_BYTES=%d\n", n)
	if ms, err := strconv.Atoi(q.Get("after")); err == nil {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
}
