package server

// The tests of B6 of the review of v2.5.5, a login that is being checked while the panel's credentials change: each
// failed before its fix.

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// r255SessionsOf counts the sessions that ip has open.
func r255SessionsOf(ip string) (open int) {
	withReadLock(func() {
		for key := range signedInTokens {
			if strings.HasPrefix(key, sessionKey(ip, "")) {
				open++
			}
		}
	})
	return open
}

// B6: a change of the credentials closes every session, and a login with the old ones, whose password had already been
// checked, opened its own right after: whoever knew the old password went on in the panel. Here each change comes while
// the login derives the key of its password. The login is checked again with the credentials that the change left: it
// gets what one that comes later gets.
func TestR255_B6_ALoginWhileTheCredentialsChange(t *testing.T) {
	const client, admin, another = "198.51.100.90", "198.51.100.91", "Another-password-12"
	type panel struct {
		dir, password string
		ask           func(action string, parameters url.Values) // From the administrator's session
		configured    func(dir, user, password string)           // Writes a turbo.config with those credentials
	}
	for _, c := range []struct {
		name           string
		change         func(t *testing.T, p panel)
		user, password string // Those of the panel after the change (password "": the one before)
		code           int    // What the login with the ones before gets
	}{
		{"setP", func(t *testing.T, p panel) {
			p.ask("setP", url.Values{"a": {another}, "b": {p.password}})
		}, "Turbo", another, 403},
		{"setU", func(t *testing.T, p panel) {
			p.ask("setU", url.Values{"a": {"Operator"}, "b": {p.password}})
		}, "Operator", "", 403},
		{"setM to a directory with others", func(t *testing.T, p panel) {
			other := filepath.ToSlash(t.TempDir()) + "/"
			p.configured(other, "Turbo", another)
			p.ask("setM", url.Values{"a": {other}, "b": {p.password}})
		}, "Turbo", another, 403},
		{"a reload with another password", func(t *testing.T, p panel) {
			p.configured(p.dir, "Turbo", another)
			updateSettings(false)
		}, "Turbo", another, 403},
		{"a reload with another username", func(t *testing.T, p panel) {
			p.configured(p.dir, "Operator", p.password)
			updateSettings(false)
		}, "Operator", "", 403},
		{"a reload with the same ones, hashed again", func(t *testing.T, p panel) {
			p.configured(p.dir, "Turbo", p.password)
			updateSettings(false)
		}, "Turbo", "", 200},
		{"closeSessions, which changes none", func(t *testing.T, p panel) {
			p.ask("closeSessions", url.Values{"b": {p.password}})
		}, "Turbo", "", 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			r255QuickPasswords(t)
			dir := initForTest(t)
			password := useTestPassword(t)
			handler := serverHandlerFn(false)
			token := newSession(t, admin)
			first := sessionKey(admin, token)
			p := panel{dir: dir, password: password}
			p.ask = func(action string, parameters url.Values) {
				rec := apiFrom(handler, admin, token, "/admin:inside:"+action+"?"+parameters.Encode())
				if token = rec.Header().Get(sessionHeaderName); rec.code != 200 || token == "" {
					t.Fatalf("%s: %d %q, with the new token %q", action, rec.code, rec.body.String(), token)
				}
			}
			p.configured = func(dir, user, password string) {
				hash, err := hashPassword(password)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dir+configFileName, []byte(`{"^":{"v":"2"},".":{"U":"`+user+`","PH":"`+hash+`"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, changed, derive := panelUser.Get()+panelPasswordHash.Get(), false, derivePasswordKey
			derivePasswordKey = func(password string, salt []byte, iterations int, keyLength int) ([]byte, error) {
				key, err := derive(password, salt, iterations, keyLength)
				if !changed {
					changed = true
					c.change(t, p)
				}
				return key, err
			}
			verifiedLogin.Store(nil) // The first key derived is that of this login
			rec := loginFrom(handler, client, "Turbo", password)
			if !changed || (panelUser.Get()+panelPasswordHash.Get() != before) == (c.name == "closeSessions, which changes none") {
				t.Fatalf("the change didn't come during the login, or didn't do what it says: the test proves nothing")
			}

			if sessionStillOpen(first) {
				t.Error("the session of before the change is still open")
			}
			opened := 0
			if c.code == 200 {
				opened = 1
			}
			if got := r255SessionsOf(client); rec.code != c.code || got != opened {
				t.Errorf("a login with the credentials of before: %d, and it has %d sessions; expected %d, and %d", rec.code, got, c.code, opened)
			}
			if gives := rec.Header().Get("Set-Cookie") != "" || strings.HasPrefix(rec.body.String(), sessionHeaderName); gives != (opened == 1) {
				t.Errorf("the answer gives a session: %v (cookie %q, body %.8q)", gives, rec.Header().Get("Set-Cookie"), rec.body.String())
			}
			loginFailuresMutex.Lock()
			var failures loginFailures
			if entry := loginFailuresByIP[limiterKey(client)]; entry != nil {
				failures = *entry
			}
			loginFailuresMutex.Unlock()
			if failures.inFlight != 0 || failures.count != 1-opened || trustedClient(client) != (opened == 1) {
				t.Errorf("after it: %d attempts in flight, %d failures, trusted %v; expected 0, %d and %v", failures.inFlight, failures.count, trustedClient(client), 1-opened, opened == 1)
			}

			if c.password == "" {
				c.password = password
			}
			if rec := loginFrom(handler, client, c.user, c.password); rec.code != 200 || r255SessionsOf(client) != opened+1 {
				t.Errorf("a login with the credentials in use: %d, and %d sessions; expected 200, and %d", rec.code, r255SessionsOf(client), opened+1)
			}
		})
	}
}

// B6, with the password already checked before, as it usually is: then nothing is derived, and what is left between the
// check and the opening is very short, but whoever signs in without a pause got a session in some of the changes.
func TestR255_B6_LoginsWithoutAPauseWhileThePasswordChanges(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	limits(1000, 1<<40) // The clients send all they can
	password := useTestPassword(t)
	handler := serverHandlerFn(false)
	const admin, clients = "198.51.100.92", 4
	token := newSession(t, admin)
	changes, left := 0, 0
	for end := time.Now().Add(time.Second); changes < 100 || changes < 2000 && time.Now().Before(end); changes++ {
		ip := func(i int) string { return "198.18." + strconv.Itoa(changes%250) + "." + strconv.Itoa(1+i) }
		var signedIn, ended sync.WaitGroup
		var stop, wrong atomic.Int64
		for i := range clients {
			signedIn.Add(1)
			ended.Add(1)
			go func() {
				defer ended.Done()
				for first := true; stop.Load() == 0; first = false {
					code := loginFrom(handler, ip(i), "Turbo", password).code
					if first {
						signedIn.Done()
					}
					if code != 200 {
						if code != 403 || first {
							wrong.Store(int64(code))
						}
						return
					}
				}
			}()
		}
		signedIn.Wait()
		next := "Password-number-" + strconv.Itoa(changes)
		rec := apiFrom(handler, admin, token, "/admin:inside:setP?"+url.Values{"a": {next}, "b": {password}}.Encode())
		if rec.code != 200 {
			stop.Store(1)
		}
		ended.Wait() // Each one, until its login is refused
		if token = rec.Header().Get(sessionHeaderName); rec.code != 200 || wrong.Load() != 0 {
			t.Fatalf("change %d: setP %d %q, and a login got %d", changes, rec.code, rec.body.String(), wrong.Load())
		}
		for i := range clients {
			left += r255SessionsOf(ip(i))
		}
		password = next
	}
	if left != 0 {
		t.Errorf("after %d changes of the password, %d sessions opened with the one before were left", changes, left)
	}
}

// The default password, which signs in only from this machine, opens nothing from elsewhere: not a session that nobody
// is told of either.
func TestR255_B6_TheDefaultPasswordFromElsewhereOpensNothing(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	handler := serverHandlerFn(false)
	const elsewhere = "198.51.100.93"
	if rec := loginFrom(handler, elsewhere, "Turbo", defaultPanelPassword); rec.code != 403 || rec.Header().Get("X-Turbo-Login") != "local-only" || r255SessionsOf(elsewhere) != 0 {
		t.Errorf("from elsewhere: %d %q, and %d sessions; expected 403, local-only and none", rec.code, rec.Header().Get("X-Turbo-Login"), r255SessionsOf(elsewhere))
	}
	if rec := loginFrom(handler, "127.0.0.1", "Turbo", defaultPanelPassword); rec.code != 200 || r255SessionsOf("127.0.0.1") != 1 {
		t.Errorf("from this machine: %d, and %d sessions; expected 200, and 1", rec.code, r255SessionsOf("127.0.0.1"))
	}
}

// B6: a login is compared with the credentials it is given, both of them, whatever the panel's are by then; and what is
// remembered of it, which spares the next one its PBKDF2, is the pair that matched.
func TestR255_B6_ALoginIsComparedWithTheCredentialsGiven(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	password := useTestPassword(t)
	before := credentialsInUse()
	if err := setPanelPassword("Another-password-12"); err != nil {
		t.Fatal(err)
	}
	panelUser.Set("Operator")
	after := credentialsInUse()
	for _, c := range []struct {
		user, password string
		with           panelCredentials
		matches        bool
	}{
		{"Turbo", password, before, true}, {"Operator", "Another-password-12", after, true},
		{"Turbo", "Another-password-12", before, false}, {"Operator", password, before, false}, {"Operator", "Another-password-12", before, false},
		{"Operator", password, after, false}, {"Turbo", "Another-password-12", after, false}, {"Turbo", password, after, false},
	} {
		for _, known := range []bool{false, true} { // Then with the pair that matched last remembered
			if !known {
				verifiedLogin.Store(nil)
			}
			if matches, busy := checkLogin(c.user, c.password, c.with, passwordSlotWait, false); matches != c.matches || busy {
				t.Errorf("%s with %q against those of %s (remembered: %v): %v, busy %v; expected %v", c.user, c.password, c.with.user, known, matches, busy, c.matches)
			}
			if last := verifiedLogin.Load(); (last != nil) != c.matches || last != nil && last.hash != c.with.hash {
				t.Errorf("%s with %q against those of %s: remembered %v", c.user, c.password, c.with.user, last)
			}
		}
	}
}
