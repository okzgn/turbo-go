//go:build linux

package customNetHttp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// processState is the state of pid in /proc ("Z" for a zombie), or "" if it is gone.
func processState(pid int) string {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// The leader of a CGI's group stays a zombie until the group is released, so that no other process gets its PID, the
// group's ID, while the group can be killed. After that, the group is never killed.
func TestS14_LeaderKeptUntilGroupCannotBeKilled(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	output, writeEnd, err := turboCGIOutputPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = writeEnd
	process, err := turboStart(cmd, false)
	if err != nil {
		t.Fatal(err)
	}
	writeEnd.Close()
	pid := cmd.Process.Pid
	done := output.watch(context.Background(), process)
	deadline := time.Now().Add(5 * time.Second)
	for processState(pid) != "Z" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if state := processState(pid); state != "Z" {
		t.Fatalf("the leader, ended, while its group may still be killed: state %q; expected a zombie, which keeps its PID", state)
	}
	time.Sleep(200 * time.Millisecond)
	if state := processState(pid); state != "Z" {
		t.Errorf("the leader was reaped before the group was released: state %q", state)
	}
	output.stop()
	<-done
	for processState(pid) != "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if state := processState(pid); state != "" {
		t.Errorf("the group released: the leader is still there (state %q); expected it reaped", state)
	}
	if err := process.group.signal(pid); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("killing a released group: %v; expected nothing sent", err)
	}
}

// What Turbo starts can't reach the terminal from which Turbo was started.
func TestTurboApartFromTheTerminal(t *testing.T) {
	const helper = "TURBO_TERMINAL_HELPER"
	if os.Getenv(helper) != "" { // As Turbo: whether it has a terminal, and what a program that it starts finds
		found, err := TurboCombinedOutput(exec.CommandContext(context.Background(), "/bin/sh", "-c", "(: </dev/tty) 2>/dev/null && echo reached || echo apart"))
		fmt.Printf("%v %s%v", turboTerminal(), found, err)
		os.Exit(0)
	}
	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip("there are no terminals here:", err)
	}
	defer terminal.Close()
	var unlocked, number int32
	for request, value := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlocked, syscall.TIOCGPTN: &number} {
		if _, _, code := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), request, uintptr(unsafe.Pointer(value))); code != 0 {
			t.Fatal(code)
		}
	}
	screen, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(number)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer screen.Close()
	for _, from := range []bool{true, false} {
		command := exec.Command(os.Args[0], "-test.run=^TestTurboApartFromTheTerminal$")
		command.Env = append(os.Environ(), helper+"=1")
		command.Stdin = screen
		command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: from}
		if output, err := command.CombinedOutput(); err != nil || string(output) != fmt.Sprintf("%v apart\n<nil>", from) {
			t.Errorf("started from a terminal %v: %q %v", from, output, err)
		}
	}
}
