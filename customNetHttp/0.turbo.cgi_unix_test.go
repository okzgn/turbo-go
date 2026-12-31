//go:build unix

package customNetHttp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// CGIs that end at once leave a process in their group, without their output. If the client leaves then, that process must die before writing its mark.
func TestN81_GroupKilledWhenClientLeavesAfterCGIEnds(t *testing.T) {
	switch os.Getenv("TURBO_N81_HELPER") {
	case "cgi":
		child := exec.Command(os.Args[0], "-test.run=^TestN81_GroupKilledWhenClientLeavesAfterCGIEnds$")
		child.Env = append(os.Environ(), "TURBO_N81_HELPER=child")
		if child.Start() == nil {
			os.WriteFile(os.Getenv("TURBO_N81_READY"), nil, 0o644)
		}
		os.Exit(0)
	case "child":
		time.Sleep(2 * time.Second)
		os.WriteFile(os.Getenv("TURBO_N81_MARK"), nil, 0o644)
		os.Exit(0)
	}
	const total = 40
	dir := t.TempDir()
	marks, ready := filepath.Join(dir, "marks"), filepath.Join(dir, "ready")
	os.MkdirAll(marks, 0o755)
	os.MkdirAll(ready, 0o755)
	type cgi struct {
		process *TurboProcess
		output  *turboCGIOutput
	}
	var cgis []cgi
	for i := 0; i < total; i++ {
		// As in P12, but nobody watches them yet: the CGI ends by itself.
		cmd := exec.Command(os.Args[0], "-test.run=^TestN81_GroupKilledWhenClientLeavesAfterCGIEnds$")
		cmd.Env = append(os.Environ(), "TURBO_N81_HELPER=cgi", "TURBO_N81_MARK="+filepath.Join(marks, fmt.Sprint(i)), "TURBO_N81_READY="+filepath.Join(ready, fmt.Sprint(i)))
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
		cgis = append(cgis, cgi{process, output})
	}
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(20 * time.Millisecond) { // Every CGI left its child
		if entries, _ := os.ReadDir(ready); len(entries) == total {
			break
		}
	}
	time.Sleep(100 * time.Millisecond) // And has ended
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	var wg sync.WaitGroup
	for _, c := range cgis {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-c.output.watch(gone, c.process)
			c.output.stop()
		}()
	}
	wg.Wait()
	time.Sleep(2500 * time.Millisecond)
	if left, _ := os.ReadDir(marks); len(left) > 0 {
		t.Errorf("%d of %d CGIs that had already ended when the client went away left a process that kept running", len(left), total)
	}
}
