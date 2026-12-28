package server

// The tests of B7 of the review of v2.5.5, an action of the panel whose session is closed before it is applied. Each
// failed before its fix, but that of an upload that keeps its session, which is about the fix itself.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime/multipart"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255Panel is a panel with an entry of each kind, with an administrator's session and one of a client that asks for
// the actions.
type r255Panel struct {
	t             *testing.T
	dir, password string
	directory     string // Another sites directory, whose turbo.config has other credentials
	leading       string // One whose turbo.config leads to it
	admin         string // The token of the administrator's session, whose requests renew it
}

const (
	r255Asker = "198.51.100.94"
	r255Admin = "198.51.100.95"
	r255Other = "Another-password-12"
)

func r255PanelWithAll(t *testing.T) *r255Panel {
	t.Helper()
	r255QuickPasswords(t)
	p := &r255Panel{t: t, dir: initForTest(t), directory: filepath.ToSlash(t.TempDir()) + "/", leading: filepath.ToSlash(t.TempDir()) + "/"}
	p.password = useTestPassword(t)
	if err := os.MkdirAll(p.dir+panelCertDirName, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, p.dir+"localhost/", 90*24*time.Hour, "localhost")
	writeTestCertificate(t, p.dir+panelCertDirName+"/", 90*24*time.Hour, "panel.test")
	updateSettings(true)
	p.configured(p.directory, "Turbo", r255Other)
	if err := os.WriteFile(p.leading+configFileName, []byte(`{"^":{"v":"2"},".":{"M":`+jsonString(p.directory)+`}}`), 0600); err != nil {
		t.Fatal(err)
	}
	token := newSession(t, r255Asker)
	password := "=" + url.QueryEscape(p.password)
	for _, entry := range []string{
		"addSubdomain?s=localhost&d=old", "addRewrite?s=localhost&d=&a=/old&b=/index.html", "addIndex?s=localhost&d=&a=old.html", "addAlias?s=localhost&d=&a=old-alias.test",
		"addMIME?s=localhost&d=&a=old&b=text/plain&c" + password, "addHeader?s=localhost&d=&a=X-Old&b=1&c" + password, "addPreprocessor?s=localhost&d=&a=old&b=" + url.QueryEscape(toolPath("cgiecho")) + "&c" + password,
		"addDenied?s=203.0.113.8&d=4102444800&b" + password, "addHttpCodeResponse?s=405&d=none&b" + password, "addCharsReplace?s=%7C&d=-pipe-&b" + password,
	} {
		if rec := apiFrom(serverHandlerFn(false), r255Asker, token, "/admin:inside:"+entry); rec.code != 200 {
			t.Fatalf("%s: %d %q", entry, rec.code, rec.body.String())
		}
	}
	withGlobalLock(closeSessionsLocked)
	p.admin = newSession(t, r255Admin)
	return p
}

// configured leaves in dir a turbo.config with those credentials.
func (p *r255Panel) configured(dir, user, password string) {
	hash, err := hashPassword(password)
	if err == nil {
		err = os.WriteFile(dir+configFileName, []byte(`{"^":{"v":"2"},".":{"U":"`+user+`","PH":"`+hash+`"}}`), 0600)
	}
	if err != nil {
		p.t.Fatal(err)
	}
}

// ask sends an action that closes every session, from the administrator's, which goes on with its new token.
func (p *r255Panel) ask(action string, form url.Values) {
	form.Set("b", p.password)
	rec := apiFrom(serverHandlerFn(false), r255Admin, p.admin, "/admin:inside:"+action+"?"+form.Encode())
	if p.admin = rec.Header().Get(sessionHeaderName); rec.code != 200 || p.admin == "" {
		p.t.Errorf("%s of the administrator: %d %q, with the new token %q", action, rec.code, rec.body.String(), p.admin)
	}
}

// state is what an action can change: the configuration, as it is saved, the credentials, the sites directory in use and
// what is on the disk.
func (p *r255Panel) state() string {
	var state, config string
	withReadLock(func() { config = createDefaultConfig(true, false, true) })
	var parsed any
	if err := json.Unmarshal([]byte(config), &parsed); err != nil {
		p.t.Fatal(err)
	}
	sorted, _ := json.Marshal(parsed) // Its order is that of the maps
	state = fmt.Sprintf("%s\n%+v %s\n", sorted, credentialsInUse(), sitesDir.Get())
	for _, dir := range []string{p.dir, p.directory, p.leading} {
		filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			state += path + "\n"
			if err != nil {
				p.t.Fatal(err)
			}
			if info, err := entry.Info(); err == nil && !entry.IsDir() { // Written again, its date changes
				state += fmt.Sprintf("  %d bytes, of %s\n", info.Size(), info.ModTime())
			}
			return nil
		})
	}
	return state
}

// r255PanelAction is an action of the panel, with what applies it on an r255Panel.
type r255PanelAction struct {
	name, form string
	password   string // The parameter of its current password, if it needs one
	onDisk     bool   // It waits for the reloads, and is applied on the disk: no hook runs right before it
}

var r255PanelActions = []r255PanelAction{
	{name: "setP", form: "a=" + r255Other, password: "b"}, {name: "setU", form: "a=Operator", password: "b"},
	{name: "setM", form: "a={directory}", password: "b"}, {name: "setM", form: "a={leading}", password: "b"}, {name: "setC", form: "a=", password: "b", onDisk: true},
	{name: "setPA", form: "a=198.51.100.0/24", password: "b"}, {name: "setMUB", form: "a=3000", password: "b"}, {name: "setMHB", form: "a=20000", password: "b"},
	{name: "setMBB", form: "a=5000000", password: "b"}, {name: "setCIL", form: "a=20000", password: "b"}, {name: "setCIS", form: "a=2000", password: "b"},
	{name: "setCII", form: "a=120", password: "b"}, {name: "setCGL", form: "a=33000", password: "b"}, {name: "setCGP", form: "a=8", password: "b"},
	{name: "setRT", form: "a=31s", password: "b"}, {name: "setRHT", form: "a=2s", password: "b"}, {name: "setWT", form: "a=32s", password: "b"},
	{name: "setWFT", form: "a=33s", password: "b"}, {name: "setIT", form: "a=34s", password: "b"},
	{name: "addSite", form: "s=new.test"}, {name: "addSubdomain", form: "s=localhost&d=new"},
	{name: "addRewrite", form: "s=localhost&d=&a=/new&b=/index.html"}, {name: "addRewrite", form: "s=localhost&d=&a=/new&b=https://other.test/", password: "c"},
	{name: "addMIME", form: "s=localhost&d=&a=new&b=text/plain", password: "c"}, {name: "addHeader", form: "s=localhost&d=&a=X-New&b=1", password: "c"},
	{name: "addPreprocessor", form: "s=localhost&d=&a=new&b={program}", password: "c"}, {name: "addIndex", form: "s=localhost&d=&a=new.html"},
	{name: "addAlias", form: "s=localhost&d=&a=new-alias.test"}, {name: "addDenied", form: "s=203.0.113.9&d=4102444800", password: "b"},
	{name: "addHttpCodeResponse", form: "s=404&d=none", password: "b"}, {name: "addCharsReplace", form: "s=%2B&d=-plus-", password: "b"},
	{name: "delSite", form: "s=localhost&d=", password: "b", onDisk: true}, {name: "delSite", form: "s=localhost&d=old", password: "b", onDisk: true},
	{name: "delRewrite", form: "s=localhost&d=&a=/old"}, {name: "delMIME", form: "s=localhost&d=&a=old", password: "b"}, {name: "delHeader", form: "s=localhost&d=&a=X-Old", password: "b"},
	{name: "delPreprocessor", form: "s=localhost&d=&a=old", password: "b"}, {name: "delIndex", form: "s=localhost&d=&a=old.html"}, {name: "delAlias", form: "s=localhost&d=&a=old-alias.test"},
	{name: "delDenied", form: "s=203.0.113.8"}, {name: "delHttpCodeResponse", form: "s=405", password: "b"}, {name: "delCharsReplace", form: "s=%7C", password: "b"},
	{name: "cfgS", form: "s=localhost&d=&a=1"}, {name: "cfgC", form: "s=localhost&d=&a=0", password: "b"}, {name: "cfgE", form: "s=localhost&d=&a=admin@example.test"},
	{name: "cfgA", form: "s=localhost&d=&a=dns-route53", password: "b"}, {name: "cfgR", form: "s=localhost&d=&a=1"}, {name: "cfgW", form: "s=localhost&d=&a=1"},
	{name: "cfgZ", form: "s=localhost&d=&a=1"}, {name: "cfgPC", form: "a=0", password: "b"},
	{name: "closeSessions", password: "b"}, {name: "hardUpload", form: "s=localhost&d=", password: "b"},
}

// send asks for the action from a new session of the client, with password as the current one.
func (action r255PanelAction) send(p *r255Panel, password string) *responseRecorder {
	program := url.QueryEscape(toolPath("cgiecho"))
	path := "/admin:inside:" + action.name + "?" + strings.NewReplacer("{directory}", url.QueryEscape(p.directory), "{leading}", url.QueryEscape(p.leading), "{program}", program).Replace(action.form)
	req := newPanelRequest(path, r255Asker+":40000")
	if action.name == "hardUpload" { // Its password goes in the body, before the files
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		form.WriteField("b", password)
		file, _ := form.CreateFormFile("f", "site/index.html")
		file.Write([]byte("uploaded"))
		form.Close()
		req.Body = io.NopCloser(&body)
		req.Header.Set("Content-Type", form.FormDataContentType())
	} else if action.password != "" {
		path += "&" + action.password + "=" + url.QueryEscape(password)
		req = newPanelRequest(path, r255Asker+":40000")
	}
	req.Header.Set(sessionHeaderName, newSession(p.t, r255Asker))
	rec := &responseRecorder{}
	serverHandlerFn(false)(rec, req)
	return rec
}

// meanwhile runs do once, right before the next action takes the lock to be applied or, with checking, while its
// password is checked (the key of the password is derived: none is remembered).
func (p *r255Panel) meanwhile(checking bool, do func()) (done func() bool) {
	ran := false
	run := func() {
		if !ran { // The administrator's own action comes here too
			ran = true
			do()
		}
	}
	applied, scan, swap, derive := beforeActionApplied, beforeSitesScan, beforeUploadSwap, derivePasswordKey
	restore := func() {
		beforeActionApplied, beforeSitesScan, beforeUploadSwap, derivePasswordKey = applied, scan, swap, derive
	}
	p.t.Cleanup(restore)
	if checking {
		verifiedPassword.Store(nil)
		derivePasswordKey = func(password string, salt []byte, iterations int, keyLength int) ([]byte, error) {
			key, err := derive(password, salt, iterations, keyLength)
			run()
			return key, err
		}
	} else {
		beforeActionApplied, beforeSitesScan, beforeUploadSwap = run, run, run
	}
	return func() bool { restore(); return ran }
}

// closeOnceItWaits closes the sessions that aren't the administrator's once the action that is about to be applied waits
// for the global lock (for meanwhile): from then on, only a look at its session with that lock can tell.
func (p *r255Panel) closeOnceItWaits() {
	globalMutex.RLock()
	go func() {
		defer globalMutex.RUnlock()
		for end := time.Now().Add(10 * time.Second); globalMutex.TryRLock() && time.Now().Before(end); time.Sleep(50 * time.Microsecond) {
			globalMutex.RUnlock() // None waits for it yet
		}
		for key := range signedInTokens { // Nobody else reads them: the action waits
			if key != sessionKey(r255Admin, p.admin) {
				delete(signedInTokens, key)
				delete(sessionDeadlines, key)
			}
		}
	}()
}

// r255SignInAgain says whether the answer is that of a request without a session, and gives none.
func r255SignInAgain(rec *responseRecorder) bool {
	return rec.Header().Get("X-Turbo-Login") == "required" && rec.Header().Get("Set-Cookie") == "" && rec.Header().Get(sessionHeaderName) == ""
}

// B7: the session of an action, and its password, were checked before the action was applied, and not then: one whose
// session was closed in between was applied all the same. Every action of the panel, with its session closed while it
// waits for the lock, its last moment, and by the administrator (closeSessions) while its password is checked: it applies
// nothing, and gets the answer of a request without a session.
func TestR255_B7_AnActionWhoseSessionClosesIsNotApplied(t *testing.T) {
	covered := make(map[string]bool)
	for _, action := range r255PanelActions {
		covered[action.name] = true
		for _, checking := range []bool{false, true} {
			if checking && action.password == "" || !checking && action.onDisk {
				continue
			}
			moment := map[bool]string{false: "while it waits", true: "while its password is checked"}[checking]
			t.Run(action.name+" "+action.form+" "+moment, func(t *testing.T) {
				p := r255PanelWithAll(t)
				closes := p.closeOnceItWaits
				if checking {
					closes = func() { p.ask("closeSessions", url.Values{}) }
				}
				before, log := p.state(), captureLog(t)
				closed := p.meanwhile(checking, closes)
				rec := action.send(p, p.password)
				if !closed() {
					t.Fatalf("the session wasn't closed: the test proves nothing (%d %q)", rec.code, rec.body.String())
				}
				if !r255SignInAgain(rec) {
					t.Errorf("%d %q, headers %v; expected the answer of a request without a session", rec.code, rec.body.String(), rec.Header())
				}
				if strings.Contains(log.String(), "level=ERROR") {
					t.Errorf("a session that ends is no error:\n%s", log.String())
				}
				if after := p.state(); after != before {
					t.Errorf("it was applied. Before:\n%s\nAfter:\n%s", before, after)
				}
				if !sessionStillOpen(sessionKey(r255Admin, p.admin)) || len(signedInTokens) != 1 {
					t.Errorf("the administrator's session open: %v, of %d; expected it open, and no other", sessionStillOpen(sessionKey(r255Admin, p.admin)), len(signedInTokens))
				}
				if checking && !action.onDisk {
					return
				}
				// From a session that stays open, it is applied: what was sent is right
				rec = action.send(p, p.password)
				if rec.code != 200 || rec.Header().Get("X-Turbo-Login") != "" {
					t.Errorf("from an open session: %d %q; expected it applied", rec.code, rec.body.String())
				}
				if action.name == "closeSessions" {
					if sessionStillOpen(sessionKey(r255Admin, p.admin)) || len(signedInTokens) != 1 {
						t.Errorf("closeSessions from an open session: %d sessions are left; expected only its own", len(signedInTokens))
					}
				} else if p.state() == before {
					t.Error("from an open session, it changed nothing: the test proves nothing")
				}
			})
		}
	}
	for key := range defaultSettingValidators["."] {
		if !covered["set"+key] {
			t.Errorf("set%s isn't in the table", key)
		}
	}
	for key := range siteSSLSettingCheckers {
		if !covered["cfg"+key] {
			t.Errorf("cfg%s isn't in the table", key)
		}
	}
	names := make(map[string]int)
	for name := range covered {
		names[name[:3]]++
	}
	if lists := len(subdomainContentDeleters); names["add"] != lists+len(adminAddHandlers)+2 || names["del"] != lists+len(adminDeleteHandlers)+1 { // And those of the sites and subdomains
		t.Errorf("the table has %d add… and %d del…; expected one for each list", names["add"], names["del"])
	}
}

// B7: a save and the deletion of a site wait for the reloads before anything else: with their session closed in that
// time, turbo.config isn't written, and the site stays with its files.
func TestR255_B7_AnActionWhoseSessionClosesWhileItWaitsForAReload(t *testing.T) {
	for _, action := range r255PanelActions {
		if !action.onDisk {
			continue
		}
		t.Run(action.name+" "+action.form, func(t *testing.T) {
			p := r255PanelWithAll(t)
			before := p.state()
			checked, answer := make(chan bool), make(chan *responseRecorder)
			p.meanwhile(true, func() { close(checked) })
			settingsUpdateMutex.Lock() // As a reload does
			go func() { answer <- action.send(p, p.password) }()
			select {
			case <-checked:
			case rec := <-answer:
				settingsUpdateMutex.Unlock()
				t.Fatalf("answered without waiting, nor checking its password: %d %q", rec.code, rec.body.String())
			}
			time.Sleep(20 * time.Millisecond) // It gets to where it waits: closed before that, it isn't applied either
			p.ask("closeSessions", url.Values{})
			settingsUpdateMutex.Unlock()
			if rec := <-answer; !r255SignInAgain(rec) || p.state() != before {
				t.Errorf("%d %q; expected to sign in again, and nothing applied:\n%s", rec.code, rec.body.String(), p.state())
			}
		})
	}
}

// B7, with the password: an action asked for with the one that the administrator is changing was applied after the
// change. With setP, setU or closeSessions, whoever knew the old one closed the administrator's new session, went on
// with one of its own and, with setP, the administrator's new password was no longer valid. The first change stays.
func TestR255_B7_AnActionWithThePasswordOfBeforeAChange(t *testing.T) {
	for _, change := range []struct {
		name  string
		apply func(p *r255Panel)
		user  string
	}{
		{"setP", func(p *r255Panel) { p.ask("setP", url.Values{"a": {r255Other}}) }, "Turbo"},
		{"setU", func(p *r255Panel) { p.ask("setU", url.Values{"a": {"Administrator"}}) }, "Administrator"},
		{"setM", func(p *r255Panel) { p.ask("setM", url.Values{"a": {p.directory}}) }, "Turbo"},
		{"a reload", func(p *r255Panel) { p.configured(p.dir, "Turbo", r255Other); updateSettings(false) }, "Turbo"},
	} {
		for _, action := range []r255PanelAction{
			{name: "setP", form: "a=The-password-of-the-other", password: "b"}, {name: "setU", form: "a=Other", password: "b"},
			{name: "closeSessions", password: "b"}, {name: "setM", form: "a={leading}", password: "b"}, {name: "setMBB", form: "a=5000000", password: "b"},
		} {
			t.Run(action.name+" during "+change.name, func(t *testing.T) {
				p := r255PanelWithAll(t)
				var before string
				var credentials panelCredentials
				changed := p.meanwhile(action.name == "setM", func() { // Its last moment holds the reloads, and the setM of the administrator
					change.apply(p)
					before, credentials = p.state(), credentialsInUse()
				})
				rec := action.send(p, p.password)
				if !changed() || credentials.user != change.user {
					t.Fatalf("the credentials didn't change meanwhile: the test proves nothing (%d %q)", rec.code, rec.body.String())
				}
				if !r255SignInAgain(rec) || credentialsInUse() != credentials || p.state() != before {
					t.Errorf("%d %q, and the credentials of %s are in use: %v; expected to sign in again, and only the change applied", rec.code, rec.body.String(), change.name, credentialsInUse() == credentials)
				}
				expected := 1
				if change.name == "a reload" { // It has no client
					expected = 0
				}
				if open := sessionStillOpen(sessionKey(r255Admin, p.admin)); open != (expected == 1) || len(signedInTokens) != expected {
					t.Errorf("the administrator's new session open: %v, of %d; expected %d in all", open, len(signedInTokens), expected)
				}
			})
		}
	}
}

// B7: of two changes of the password at once, from two sessions, both answered 200, and only the last one was valid.
func TestR255_B7_TwoChangesOfThePasswordAtOnce(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	limits(1000, 1<<40)
	password := useTestPassword(t)
	rounds := 0
	for end := time.Now().Add(time.Second); rounds < 50 || rounds < 2000 && time.Now().Before(end); rounds++ {
		var recs [2]*responseRecorder
		var asked sync.WaitGroup
		start := make(chan bool)
		next := func(i int) string { return "Password-" + strconv.Itoa(rounds) + "-of-" + strconv.Itoa(i) }
		for i := range recs {
			ip := "198.18." + strconv.Itoa(rounds%250) + "." + strconv.Itoa(1+i)
			token := newSession(t, ip)
			asked.Add(1)
			go func() {
				defer asked.Done()
				<-start
				recs[i] = apiFrom(serverHandlerFn(false), ip, token, "/admin:inside:setP?a="+next(i)+"&b="+password)
			}()
		}
		close(start)
		asked.Wait()
		first := 0
		if r255SignInAgain(recs[0]) {
			first = 1
		}
		if recs[first].code != 200 || recs[first].Header().Get(sessionHeaderName) == "" || !r255SignInAgain(recs[1-first]) || len(signedInTokens) != 1 {
			t.Fatalf("round %d: %d %q and %d %q, and %d sessions are left; expected one of them applied, and the other to sign in again", rounds,
				recs[0].code, recs[0].body.String(), recs[1].code, recs[1].body.String(), len(signedInTokens))
		}
		if password = next(first); !passwordMatches(password) {
			t.Fatalf("round %d: the password that was answered as changed isn't the one in use", rounds)
		}
		withGlobalLock(closeSessionsLocked)
	}
}

// r255LogLine is a log that gives each of its lines to a function.
type r255LogLine func(line string)

func (look r255LogLine) Write(line []byte) (int, error) {
	look(string(line))
	return len(line), nil
}

// B7: a setM whose directory has other credentials closes the session that asked for it, and opens the new one of its
// client, with the lock that puts them in use: kept until the answer, that session applied meanwhile actions asked for
// with the old password.
func TestR255_B7_SetMChangesTheSessionWithTheCredentials(t *testing.T) {
	p := r255PanelWithAll(t)
	before, old := credentialsInUse(), sessionKey(r255Admin, p.admin)
	looked, changed, oldOpen, sessions := false, false, false, 0
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(r255LogLine(func(line string) {
		if strings.Contains(line, `msg="Sites directory"`) { // Just put in use: the setM isn't answered yet
			withReadLock(func() {
				looked, changed, oldOpen, sessions = true, credentialsInUse() != before, sessionOpenLocked(old), len(signedInTokens)
			})
		}
	}), nil)))
	p.ask("setM", url.Values{"a": {p.directory}})
	if !looked || !changed {
		t.Fatalf("the sites directory was put in use: %v, with other credentials: %v; the test proves nothing", looked, changed)
	}
	if oldOpen || sessions != 1 || !sessionStillOpen(sessionKey(r255Admin, p.admin)) {
		t.Errorf("with the new credentials in use, the old session was open: %v, of %d; the new one is open: %v; expected only the new one", oldOpen, sessions, sessionStillOpen(sessionKey(r255Admin, p.admin)))
	}
}

// B7: a site is added in two sections, with its folder made in between, and one without its folder is forgotten after
// a look at the disk: a session closed in the middle adds or forgets nothing, and leaves no folder.
func TestR255_B7_ASiteWhoseSessionClosesWhileTheDiskIsLookedAt(t *testing.T) {
	t.Run("addSite", func(t *testing.T) {
		p := r255PanelWithAll(t)
		before, folder, makeDir := p.state(), false, siteDirMake
		siteDirMake = func(path string, mode os.FileMode) error {
			err := makeDir(path, mode)
			folder = dirExists(p.dir + "new.test/@")
			p.ask("closeSessions", url.Values{})
			return err
		}
		t.Cleanup(func() { siteDirMake = makeDir })
		rec := r255PanelAction{name: "addSite", form: "s=new.test"}.send(p, "")
		if !folder || !r255SignInAgain(rec) || p.state() != before {
			t.Errorf("its folder was made: %v; %d %q; expected to sign in again, and nothing left:\n%s", folder, rec.code, rec.body.String(), p.state())
		}
	})
	t.Run("delSite", func(t *testing.T) {
		p := r255PanelWithAll(t)
		if err := os.RemoveAll(p.dir + "localhost/old"); err != nil {
			t.Fatal(err)
		}
		before, looked := p.state(), false
		siteDirStat = func(path string) (os.FileInfo, error) {
			if !looked {
				looked = true
				p.ask("closeSessions", url.Values{})
			}
			return os.Stat(path)
		}
		t.Cleanup(func() { siteDirStat = os.Stat })
		remove := r255PanelAction{name: "delSite", form: "s=localhost&d=old", password: "b"}
		if rec := remove.send(p, p.password); !looked || !r255SignInAgain(rec) || p.state() != before {
			t.Errorf("the disk was looked at: %v; %d %q; expected to sign in again, and the site not forgotten", looked, rec.code, rec.body.String())
		}
		if rec := remove.send(p, p.password); rec.code != 200 || p.state() == before {
			t.Errorf("from an open session: %d %q; expected the site forgotten", rec.code, rec.body.String())
		}
	})
}

// B7: an upload is now looked at again when its files take the place of those of the site, so its session is kept while
// they are written too: on a slow disk, one that took longer than a session lasts idle would be dropped at its end.
func TestR255_B7_AnUploadKeepsItsSessionWhileItIsWritten(t *testing.T) {
	p := r255PanelWithAll(t)
	renewal, made, swap := uploadSessionRenewal, afterUploadFolderMade, beforeUploadSwap
	t.Cleanup(func() { uploadSessionRenewal, afterUploadFolderMade, beforeUploadSwap = renewal, made, swap })
	uploadSessionRenewal = 0
	var expiry int64
	afterUploadFolderMade = func() { // Its files have arrived: what is left of its session ends while they are written
		expiry = time.Now().Unix() + 2
		withGlobalLock(func() {
			for key := range signedInTokens {
				signedInTokens[key] = expiry
			}
		})
	}
	beforeUploadSwap = func() { time.Sleep(time.Until(time.Unix(expiry, 0)) + 20*time.Millisecond) }
	rec := r255PanelAction{name: "hardUpload", form: "s=localhost&d=", password: "b"}.send(p, p.password)
	if content, _ := os.ReadFile(p.dir + "localhost/@/index.html"); rec.code != 200 || string(content) != "uploaded" {
		t.Errorf("%d %q, index.html %q; expected it applied", rec.code, rec.body.String(), content)
	}
}

// B7: a password compared with the one that has just replaced it is no wrong password: its session has ended.
func TestR255_B7_AWrongPasswordOfASessionThatEnded(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	useTestPassword(t)
	session := sessionKey(r255Asker, newSession(t, r255Asker))
	answer := func() *responseRecorder {
		rec := &responseRecorder{}
		var writer customNetHttp.ResponseWriter = rec
		if currentPasswordOK(writer, newPanelRequest("/admin:inside:setMBB", r255Asker+":40000"), session, "The-password-before") {
			t.Error("a wrong password matched")
		}
		return rec
	}
	if rec := answer(); rec.code != 400 || rec.body.String() != "Wrong current password" || rec.Header().Get("X-Turbo-Login") != "" {
		t.Errorf("with its session open: %d %q, X-Turbo-Login %q; expected 400, and the reason", rec.code, rec.body.String(), rec.Header().Get("X-Turbo-Login"))
	}
	for how, end := range map[string]func(){"closed": closeSessionsLocked, "expired": func() { signedInTokens[session] = time.Now().Unix() }} {
		withGlobalLock(end)
		if rec := answer(); !r255SignInAgain(rec) || strings.Contains(rec.body.String(), "Wrong") {
			t.Errorf("with its session %s: %d %q; expected to sign in again", how, rec.code, rec.body.String())
		}
	}
}
