package server

import (
	"os"
	"strings"
	"testing"
	"time"
)

// "D" is kept clean, and never has a path that leaves the @.
func TestCleanWritable(t *testing.T) {
	for _, test := range []struct {
		value, writable string
		valid           bool
	}{
		{"", "", true}, {" , ,", "", true}, {"/", "/", true}, {"uploads", "uploads", true}, {"/wp-content/uploads/", "wp-content/uploads", true},
		{"b, a,b/", "a,b", true}, {"a//b,./c", "a/b,c", true}, {".", "/", true}, {"files with spaces,ñ", "files with spaces,ñ", true},
		{"..", "", false}, {"a/../../b", "", false}, {"a/..", "", false}, {"a\\b", "", false}, {"a\nb", "", false}, {"a\x00", "", false}, {"a\xff", "", false},
		{"..a", "..a", true}, {"/, uploads", "/", true}, {"uploads,.", "/", true},
		// Each folder loses its spaces by itself: a ".." can't pass for them and become all of the @.
		{"uploads, ..", "", false}, {"uploads/.. ", "", false}, {" ..", "", false}, {".. ,a", "", false}, {"a/ .. /b", "", false}, {"uploads,../cache", "", false},
		{strings.Repeat("a", maxWritableBytes), strings.Repeat("a", maxWritableBytes), true}, {strings.Repeat("a", maxWritableBytes+1), "", false},
	} {
		writable, valid := cleanWritable(test.value)
		if valid != test.valid || valid && writable != test.writable {
			t.Errorf("%.40q: %.40q %v; expected %.40q %v", test.value, writable, valid, test.writable, test.valid)
		}
		if again, valid := cleanWritable(writable); test.valid && (!valid || again != writable) {
			t.Errorf("%.40q, cleaned again: %.40q %v", writable, again, valid)
		}
	}
	for folder, valid := range map[string]bool{"/": true, "a": true, "a/b": true, "": false, ".": false, "/a": false, "a/": false, "a//b": false, "../a": false, "a/../b": false, "a,b": false} {
		if validWritableFolder(folder) != valid {
			t.Errorf("%q: %v; expected %v", folder, !valid, valid)
		}
	}
}

// The scripts of a site saved by a version without "D" go on writing in all of its @. Those of a new one, or of one
// that had no scripts, only where "D" says. It is always saved, and a site kept without its folder doesn't lose it.
func TestWritableOfOldSections(t *testing.T) {
	dir := initForTest(t)
	for _, site := range []string{"scripts.test", "scripts.test/sub", "plain.test", "marked.test", "none.test", "new.test", "spaces.test"} {
		os.MkdirAll(dir+site+"/@", 0755)
	}
	program := `"?":{"cgi":` + jsonString(toolPath("cgiecho")) + `}`
	loadConfig(t, dir, `{"^":{"v":"2"},
		"scripts.test":{"":{"!":{"S":"0"},`+program+`},"sub":{`+program+`}},
		"plain.test":{"":{"!":{"S":"0"}}},
		"marked.test":{"":{"!":{"D":"wp-content%2Fuploads%2Cb%2Bc"},`+program+`}},
		"none.test":{"":{"!":{"D":""},`+program+`}},
		"spaces.test":{"":{"!":{"D":"a+folder%2C100%25"}}}}`)
	expected := map[string]string{"scripts.test": "/", "sub.scripts.test": "/", "plain.test": "", "marked.test": "b+c,wp-content/uploads", "none.test": "", "new.test": "", "spaces.test": "100%,a folder"}
	check := func(when string) {
		t.Helper()
		withReadLock(func() {
			for site, writable := range expected {
				if got := settingsOf(site).writable; got != writable {
					t.Errorf("%s: %s: %q; expected %q", when, site, got, writable)
				}
			}
		})
	}
	check("from the file")
	withReadLock(func() {
		if written := createSiteSettingsList("marked.test"); !strings.Contains(written, `"D":"b%2Bc%2Cwp-content%2Fuploads"`) {
			t.Errorf("written: %s", written)
		}
		if written := createSiteSettingsList("none.test"); !strings.Contains(written, `"D":""`) {
			t.Errorf("written without folders: %s", written)
		}
		if written := createSiteSettingsList("spaces.test"); !strings.Contains(written, `"D":"100%25%2Ca+folder"`) {
			t.Errorf("written with spaces: %s", written)
		}
	})
	os.Rename(dir+"scripts.test/sub/@", dir+"scripts.test/sub/away")
	checkSitesTwice(t)
	os.Rename(dir+"scripts.test/sub/away", dir+"scripts.test/sub/@")
	checkSitesTwice(t)
	check("once its @ is back")
}

func checkSitesTwice(t *testing.T) {
	t.Helper()
	for range 2 {
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
	}
}

// cfgD asks for the password, takes only folders that are there, and keeps them.
func TestCfgWritable(t *testing.T) {
	dir := initForTest(t)
	os.MkdirAll(dir+"localhost/@/uploads/more", 0755)
	os.WriteFile(dir+"localhost/@/file", nil, 0644)
	base := startServer(t)
	token := login(t, base)
	for _, test := range []struct {
		form     string
		code     int
		answer   string
		writable string
	}{
		{"a=uploads", 400, msgMissingData, ""},
		{"a=uploads&b=Admin", 200, "Writable folders saved", "uploads"},
		{"a=missing&b=Admin", 400, "Folder not found: missing", "uploads"},
		{"a=file&b=Admin", 400, "Folder not found: file", "uploads"},
		{"a=../..&b=Admin", 400, "Invalid folder", "uploads"},
		{"a=/uploads/more/,uploads&b=Admin", 200, "Writable folders saved", "uploads,uploads/more"},
		{"a=/&b=Admin", 200, "Writable folders saved", "/"},
		{"a=&b=Admin", 200, "Writable folders saved", ""},
	} {
		code, body, err := post(base, "/admin:inside:cfgD?s=localhost&d=&"+test.form, token)
		var writable string
		withReadLock(func() { writable = settingsOf("localhost").writable })
		if err != nil || code != test.code || !strings.HasPrefix(body, test.answer) || writable != test.writable {
			t.Errorf("%s: %d %q %v, kept %q; expected %d %q, %q", test.form, code, body, err, writable, test.code, test.answer, test.writable)
		}
	}
}

// Certbot's challenge for a site is outside its @, where its scripts can't reach. One that another client leaves in the
// @ is still served, and nothing else of the folder of Turbo's is.
func TestChallengeOutsideTheSite(t *testing.T) {
	dir := initForTest(t)
	own, public := dir+sitesWebrootDir+acmeChallengePath, dir+"localhost/@"+acmeChallengePath
	os.MkdirAll(own, 0700)
	os.MkdirAll(public, 0755)
	os.WriteFile(own+"turbos", []byte("of turbo"), 0644)
	os.WriteFile(own+"both", []byte("of turbo"), 0644)
	os.WriteFile(public+"both", []byte("of the site"), 0644)
	os.WriteFile(public+"another", []byte("of the site"), 0644)
	os.WriteFile(dir+sitesWebrootDir+"/secret", []byte("a secret"), 0644)
	base := startServer(t)
	for path, expected := range map[string]string{"turbos": "of turbo", "both": "of turbo", "another": "of the site"} {
		if response, body, err := rawGet(base, "localhost", acmeChallengePath+path); err != nil || response.StatusCode != 200 || body != expected {
			t.Errorf("%s: %v %v %q; expected %q", path, err, response, body, expected)
		}
	}
	for _, path := range []string{"missing", "../../secret", "%2e%2e/%2e%2e/secret"} {
		if response, body, err := rawGet(base, "localhost", acmeChallengePath+path); err == nil && (response.StatusCode == 200 || strings.Contains(body, "a secret")) {
			t.Errorf("%s: %d %q", path, response.StatusCode, body)
		}
	}
}

// Of all the workers that wait, whatever their users, there are as many as CGI slots: the one that has waited the
// longest ends.
func TestDXWaitingWorkersInAll(t *testing.T) {
	setupDX(t, toolPath("dxecho"))
	if applied, message := setting("CGP", "2"); !applied {
		t.Fatal(message)
	}
	mode := preprocessorModes["dx"].(*dxMode)
	var workers []*dxWorker
	for _, account := range []string{"one", "two", "three"} {
		key := dxPoolKey{user: account, program: toolPath("dxecho")}
		worker, _, err := mode.take(key, nil, t.Context())
		if err != nil {
			t.Fatal(err)
		}
		mode.give(key, worker)
		workers = append(workers, worker)
		time.Sleep(2 * time.Millisecond)
	}
	select {
	case <-workers[0].process.Exited():
	case <-time.After(5 * time.Second):
		t.Error("the oldest goes on")
	}
	for _, worker := range workers[1:] {
		select {
		case <-worker.process.Exited():
			t.Error("another one has ended")
		default:
		}
	}
	mode.mutex.Lock()
	waiting := mode.waiting
	mode.mutex.Unlock()
	mode.idle(func(string) bool { return false })
	mode.mutex.Lock()
	defer mode.mutex.Unlock()
	if waiting != 2 || mode.waiting != 0 {
		t.Errorf("%d counted, and %d once they go; expected 2 and 0", waiting, mode.waiting)
	}
}
