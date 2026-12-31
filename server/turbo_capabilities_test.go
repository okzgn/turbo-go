//go:build linux

package server

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// With User=turbo and AmbientCapabilities=CAP_NET_BIND_SERVICE in the systemd unit, Turbo isn't root and opens the
// ports below 1024. Its CGIs don't get that capability: Turbo clears its ambient and inheritable sets at the start.
// With the second one, a program that a CGI runs whose file marks the capability as inheritable would get it back.
func TestN14_CGIWithoutInheritedCapabilities(t *testing.T) {
	needsRoot(t) // To give Turbo the capability
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("no setpriv")
	}
	dir, cgiecho := rootSites(t)
	giveSites(t, dir, cgiecho)
	program, err := os.ReadFile(builtTurbo(t))
	if err != nil {
		t.Fatal(err)
	}
	turbo := strings.TrimSuffix(cgiecho, "cgiecho") + "turbo" // Where rootTestUser can run it
	if err := os.WriteFile(turbo, program, 0755); err != nil {
		t.Fatal(err)
	}
	const user = "54321" // rootTestUser
	p := startRootCommand(t, exec.Command(setpriv, "--reuid="+user, "--regid="+user, "--clear-groups", "--inh-caps=+net_bind_service", "--ambient-caps=+net_bind_service", turbo), dir)
	if got, expected := processStatus(t, p.cmd.Process.Pid, "CapEff", "CapInh", "CapAmb"), "0000000000000400 | 0000000000000000 | 0000000000000000"; got != expected {
		t.Errorf("Turbo: %s; expected %s", got, expected)
	}
	_, body, err := rawGet(p.base, "localhost", "/x.cgi?procstatus=1")
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		if !strings.Contains(body, set+":\t0000000000000000") {
			t.Errorf("a CGI, whose %s isn't empty:\n%s", set, body)
		}
	}
	if log := p.out.String(); !strings.Contains(log, "Turbo isn't running as root") {
		t.Errorf("the log doesn't say that there is no isolation:\n%s", log)
	}
}
