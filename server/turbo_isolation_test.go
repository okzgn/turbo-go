package server

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// While the sites have no users of their own, scripts answer 500, never their source, unless they are allowed to run;
// the panel gets the notice either way, and turbo.config doesn't.
func TestScriptsRunWithoutIsolationOnlyIfAllowed(t *testing.T) {
	dir := initForTest(t)
	for extension, program := range map[string]string{"cgi": toolPath("cgiecho"), "dx": "dx>" + toolPath("dxecho")} {
		if ok, message := lockedCheck(func() (bool, string) {
			return subdomainContentCheckers["?"](true, map[string]interface{}{extension: program}, false, "localhost", "")
		}); !ok {
			t.Fatal(message)
		}
		os.WriteFile(dir+"localhost/@/x."+extension, []byte("the source"), 0644)
	}
	t.Cleanup(func() { stopPreprocessorModes(time.Second) })
	base := startServer(t)
	token := login(t, base)
	for _, allowed := range []bool{false, true} {
		state := withoutIsolation("A reason", "someone", allowed)
		isolationInUse.Store(&state)
		for _, path := range []string{"/x.cgi", "/x.dx"} {
			response, body, err := rawGet(base, "localhost", path)
			if err != nil {
				t.Fatal(err)
			}
			if expected := map[bool]int{false: 500, true: 200}[allowed]; response.StatusCode != expected || strings.Contains(body, "the source") {
				t.Errorf("%s, scripts allowed: %v: %d %q; expected %d", path, allowed, response.StatusCode, body, expected)
			}
		}
		if response, body, err := rawGet(base, "localhost", "/"); err != nil || response.StatusCode != 200 || body != "hello" {
			t.Errorf("a page, scripts allowed: %v: %v %q; expected it as always", allowed, err, body)
		}
		if _, sites, _ := post(base, "/admin:inside:sites", token); !strings.Contains(sites, `"ISO":`+jsonString(state.notice)) {
			t.Errorf("the panel doesn't get the notice %q: %s", state.notice, sites)
		}
	}
	withReadLock(func() {
		if config := createDefaultConfig(true, false, true); strings.Contains(config, `"ISO"`) {
			t.Error("turbo.config has the notice")
		}
	})
}

// What each notice says, and that nothing makes a script run as root.
func TestIsolationNotices(t *testing.T) {
	const middle = ": per-user isolation of sites and subdomains is disabled. "
	for _, test := range []struct {
		account string
		allowed bool
		runs    bool
		ending  string
	}{
		{"the user that started Turbo", false, false, "Scripts aren't run."},
		{"the user that started Turbo", true, true, "Scripts run as the user that started Turbo."},
		{"", false, false, "Scripts aren't run."},
		{"", true, false, "Scripts aren't run."},
	} {
		state := withoutIsolation("Turbo isn't running as root", test.account, test.allowed)
		if state.scripts != test.runs || state.notice != "Turbo isn't running as root"+middle+test.ending {
			t.Errorf("account %q, allowed %v: %+v", test.account, test.allowed, state)
		}
	}
}

// Turbo without root says at the start that there is no isolation, and runs scripts only with the variable at 1.
func TestStartWithoutIsolation(t *testing.T) {
	turboBinary(t)
	for value, runs := range map[string]bool{"": false, "0": false, "yes": false, "1": true} {
		dir := t.TempDir()
		os.MkdirAll(dir+"/localhost/@", 0755)
		os.WriteFile(dir+"/localhost/@/x.cgi", []byte("the source"), 0644)
		os.WriteFile(dir+"/turbo.config", []byte(`{"^":{"v":"2"},"localhost":{"":{"?":{"cgi":"`+toolPath("cgiecho")+`"}}}}`), 0600)
		p := startTurbo(t, dir, withoutIsolationVariable+"="+value)
		response, body, err := rawGet(p.base, "localhost", "/x.cgi")
		if err != nil {
			t.Fatal(err)
		}
		if ran := response.StatusCode == http.StatusOK; ran != runs || !runs && (response.StatusCode != 500 || strings.Contains(body, "the source")) {
			t.Errorf("with the variable at %q: %d %q; expected it to run: %v", value, response.StatusCode, body, runs)
		}
		p.stop()
		log := p.out.String()
		if !strings.Contains(log, "per-user isolation of sites and subdomains is disabled") || strings.Contains(log, "Scripts run as") != runs {
			t.Errorf("with the variable at %q, the log doesn't say what is done:\n%s", value, log)
		}
		if strings.Contains(log, "is only read as 1") != (value == "yes") {
			t.Errorf("with the variable at %q, the log about its value:\n%s", value, log)
		}
	}
}

// The panel knows whether its password is still the default one, and turbo.config doesn't have it.
func TestDefaultPasswordNotice(t *testing.T) {
	initForTest(t)
	base := startServer(t)
	token := login(t, base)
	noticed := func() string {
		t.Helper()
		_, sites, err := post(base, "/admin:inside:sites", token)
		if err != nil {
			t.Fatal(err)
		}
		_, notice, _ := strings.Cut(sites, `"DEF":"`)
		return notice[:min(1, len(notice))]
	}
	if got := noticed(); got != "1" {
		t.Errorf("with the default password: %q", got)
	}
	code, _, err := post(base, "/admin:inside:setP?a=Another-password&b=Admin", token)
	if err != nil || code != 200 {
		t.Fatalf("setP: %d %v", code, err)
	}
	token, _, _ = signIn("Turbo", "Another-password", "127.0.0.1", true)
	if got := noticed(); got != "0" {
		t.Errorf("with another one: %q", got)
	}
	withReadLock(func() {
		if config := createDefaultConfig(true, false, true); strings.Contains(config, `"DEF"`) {
			t.Error("turbo.config has it")
		}
	})
}
