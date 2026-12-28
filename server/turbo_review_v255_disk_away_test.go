package server

// Review of v2.5.5: what the panel makes, saves and forgets in the sites directory while its disk isn't there (B30). It
// leaves no sites directory then or, mounted on it, the folder that is under it, empty as a rule.

import (
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// r255DiskAway takes the disk of the sites directory dir away, with an empty folder in its place if mountPoint. What it
// returns puts it back, and gives what was left in its place meanwhile.
func r255DiskAway(t *testing.T, dir string, mountPoint bool) (back func() (left []string)) {
	t.Helper()
	root := strings.TrimSuffix(dir, "/")
	r255Move(t, root, root+".away")
	if mountPoint {
		if err := os.Mkdir(root, 0755); err != nil {
			t.Fatal(err)
		}
	}
	return func() (left []string) {
		t.Helper()
		filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
			if err == nil && (path != root || !mountPoint) { // The sites directory itself too, where there was none
				left = append(left, filepath.ToSlash(path))
			}
			return nil
		})
		if err := os.RemoveAll(root); err != nil {
			t.Fatal(err)
		}
		r255Move(t, root+".away", root)
		return left
	}
}

// r255PanelSays asks the panel, on host, for an action, and checks the code of the answer and that it says every one of texts.
func r255PanelSays(t *testing.T, base, host, token, when, action string, code int, texts ...string) {
	t.Helper()
	got, answer := postHost(t, base, host, "/admin:inside:"+action, token)
	said := got == code
	for _, text := range texts {
		said = said && strings.Contains(answer, text)
	}
	if !said {
		t.Errorf("%s: %s: %d %q; expected %d with %q", when, action, got, answer, code, texts)
	}
}

const (
	r255CantRead   = "The sites directory can't be read ("
	r255NotMounted = "The sites directory has neither its turbo.config nor the folder of any of its sites, as when its disk isn't mounted: "
)

// B30: a site created while the disk of the sites wasn't there was made where it is mounted, with a sites directory of its
// own if there was none: it was answered "Site added", and hidden by the disk once it was back. So were the certificate of
// the panel, with the folders made for Certbot, and a configuration answered as saved. Each action of the panel that makes,
// saves or forgets something of the sites, without that directory and with an empty folder in its place, before a reload
// and after it, with a turbo.config there and without any: it says why, and nothing is left. The changes not saved stay,
// unless a reload finds the turbo.config of the disk again, as the answer says.
func TestR255_B30_NothingIsMadeWhileTheDiskIsAway(t *testing.T) {
	useFakeCertbot(t, "ok")
	dir, base, token := r255ScriptSites(t)
	const panel = "panel.test"
	email := "&z=" + url.QueryEscape("admin@example.com")
	withGlobalLock(func() {
		if ok, message := defaultSettingValidators["."]["PA"](panel, internalAuth); !ok {
			t.Fatal(message)
		}
		siteSSLConfig["localhost"].email, panelCertEmail = "admin@example.com", "admin@example.com" // Else those of the requests stay
	})
	actions := []struct {
		action, undone string
		ofActive       bool // Of a site that has to be active
		done           int  // The code of the answer with the disk there
	}{
		{"addSite?s=new.test", "nothing is created", false, 200},
		{"addSubdomain?s=localhost&d=new", "nothing is created", true, 200},
		{"cfgC?s=localhost&d=&a=1" + email, "no certificate is asked for", true, 202},
		{"cfgPC?a=1" + email, "no certificate is asked for", false, 202},
		{"setC?a=&b=Admin", "nothing is saved", false, 200},
		{"delSite?s=localhost&d=www&b=Admin", "nothing is deleted", false, 200},
		{"delSite?s=localhost&d=&b=Admin", "nothing is deleted", false, 200},
	}
	for _, away := range []struct {
		what                        string
		saved, mountPoint, reloaded bool
	}{
		{"without the sites directory, nothing saved", false, false, false},
		{"without the sites directory, nothing saved, after a reload", false, false, true},
		{"with an empty sites directory, nothing saved", false, true, false},
		{"with an empty sites directory, nothing saved, after a reload", false, true, true},
		{"without the sites directory", true, false, false},
		{"without the sites directory, after a reload", true, false, true},
		{"with an empty sites directory", true, true, false},
		{"with an empty sites directory, after a reload", true, true, true},
	} {
		if away.saved && !saveDefaultConfig() {
			t.Fatal("saving failed")
		}
		saved := r255ConfigInUse()
		value := "4000000"
		if strings.Contains(saved, value) {
			value = "5000000"
		}
		r255PanelSays(t, base, panel, token, "with the disk there", "setMBB?a="+value+"&b=Admin", 200)
		changed := r255ConfigInUse()
		if changed == saved {
			t.Fatal("nothing changed: the test proves nothing")
		}
		back := r255DiskAway(t, dir, away.mountPoint)
		if away.reloaded {
			updateSettings(true)
		}
		for _, action := range actions {
			reasons := []string{r255CantRead, action.undone + " until it can be"}
			if away.mountPoint {
				reasons = []string{r255NotMounted + action.undone + " until it is"}
			}
			switch {
			case action.ofActive && away.mountPoint && away.reloaded: // The reload deactivated its site, and keeps it
				reasons = []string{"Site not found"}
			case action.undone == "nothing is deleted" && (away.saved || !away.mountPoint): // With the reason of M6
				reasons = []string{action.undone}
			case action.undone == "nothing is saved":
				reasons = append(reasons, "Error saving: ", "its turbo.config may apply again, without them")
			}
			r255PanelSays(t, base, panel, token, away.what, action.action, 400, reasons...)
		}
		working := ""
		withGlobalLock(func() { working, currentCertDomain, currentCertEpoch = currentCertDomain, "localhost", certSitesEpoch })
		if working != "" {
			t.Fatalf("%s: Certbot is asked for a certificate of %s", away.what, working)
		}
		if !away.mountPoint || !away.reloaded { // One that was under way before the disk went: its own answer is waited for
			r255PanelSays(t, base, panel, token, away.what, actions[2].action, 202, "certificate being processed")
		}
		withGlobalLock(func() { currentCertDomain = "" })
		if left := back(); len(left) != 0 {
			t.Errorf("%s: %q was left where the disk is mounted", away.what, left)
		}
		updateSettings(true)
		r255ScriptsRun(t, base, "the disk back, "+away.what, "localhost", "www.localhost")
		expected := changed
		if away.saved && away.mountPoint && away.reloaded {
			expected = saved
		}
		if after := r255ConfigInUse(); after != expected {
			t.Errorf("the disk back, %s: the configuration in use is\n%s\nexpected\n%s", away.what, after, expected)
		}
	}

	for _, action := range actions {
		r255PanelSays(t, base, panel, token, "with the disk back", action.action, action.done)
		waitIdle()
		switch action.action {
		case actions[1].action:
			if !dirExists(dir+"new.test/@") || !dirExists(dir+"localhost/new/@") {
				t.Error("with the disk back, the folders of the new sites aren't there")
			}
		case actions[3].action:
			for _, folder := range []string{certificatesDirName, panelCertDirName, panelCertDirName + "/" + acmeWebrootDirName} {
				if info, err := os.Stat(dir + folder); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
					t.Errorf("with the disk back, the folder %s: %v %v; expected it private", folder, info, err)
				}
			}
			if !fileExists(dir+"localhost/"+certFileName) || !fileExists(dir+panelCertDirName+"/"+certFileName) {
				t.Error("with the disk back, a certificate wasn't issued")
			}
		}
	}
}

// B30: a sites directory without a turbo.config of its own, as the one that the "M" of the start directory's names. With
// its disk away, saving left the whole configuration where it is mounted, and in the start directory only where it was: the
// next start had none. And a site was forgotten there, as M6 left it for a directory that never had a turbo.config: back with
// its disk, its scripts were served as text.
func TestR255_B30_TheSitesDirectoryOfAnotherTurboConfig(t *testing.T) {
	r255QuickPasswords(t)
	start, dir := initForTest(t), filepath.ToSlash(t.TempDir())+"/"
	r255ScriptFolders(t, dir, "example.com")
	config := r255KnownConfig(`".":{"M":` + jsonString(dir) + `},"example.com":{"":RUN}`)
	loadConfig(t, start, config)
	base := startServer(t)
	token := login(t, base)
	if sitesDir.Get() != dir || fileExists(dir+configFileName) {
		t.Fatalf("the sites directory is %s; the test proves nothing", sitesDir.Get())
	}
	r255ScriptsRun(t, base, "with the disk there", "example.com")

	logged := captureLog(t)
	back := r255DiskAway(t, dir, true)
	updateSettings(true)
	r255PanelSays(t, base, "localhost", token, "with an empty sites directory", "setC?a=&b=Admin", 400, "Error saving: "+r255NotMounted+"nothing is saved")
	r255PanelSays(t, base, "localhost", token, "with an empty sites directory", "delSite?s=example.com&d=&b=Admin", 400, r255NotMounted+"nothing is deleted")
	if text := logged.String(); !strings.Contains(text, "Can't save turbo.config") || !strings.Contains(text, "as when its disk isn't mounted: nothing is saved") {
		t.Errorf("the log doesn't say why it wasn't saved:\n%s", text)
	}
	if left := back(); len(left) != 0 {
		t.Errorf("%q was left where the disk is mounted", left)
	}
	if data, err := os.ReadFile(start + configFileName); err != nil || string(data) != config {
		t.Errorf("the turbo.config of the start directory is now %q, %v", data, err)
	}
	updateSettings(true)
	r255ScriptsRun(t, base, "with the disk back", "example.com")
	r255Start(t, start)
	r255ScriptsRun(t, base, "after a start with the disk back", "example.com")
}

// B30: what isn't a disk that isn't there goes on as before: a sites directory where nothing has been saved, one that lost
// its turbo.config, or everything, by hand, and another one in its place that has something of its sites, as a deployment
// leaves it. A new and empty one in its place can't be told from a mount point: it is used once it has a site.
func TestR255_B30_ADirectoryThatIsInUse(t *testing.T) {
	r255QuickPasswords(t)
	start := func(t *testing.T) (dir, base, token string) {
		dir = initForTest(t)
		if !saveDefaultConfig() {
			t.Fatal("saving failed")
		}
		base = startServer(t)
		return dir, base, login(t, base)
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	works := func(t *testing.T, dir, base, token, when, site string) {
		t.Helper()
		r255PanelSays(t, base, "localhost", token, when, "addSite?s="+site, 200, "Site added")
		r255PanelSays(t, base, "localhost", token, when, "setC?a=&b=Admin", 200, "Configuration saved")
		if !dirExists(dir+site+"/@") || savedConfig(t, dir)[site] == nil {
			t.Errorf("%s: the folder of %s, or what was saved, isn't there", when, site)
		}
	}
	t.Run("another one, empty", func(t *testing.T) {
		_, base, token := start(t)
		dir := filepath.ToSlash(t.TempDir()) + "/"
		if ok, message := setSitesDir(dir, ""); !ok {
			t.Fatal(message)
		}
		works(t, dir, base, token, "nothing in it yet", "new.test")
	})
	t.Run("an empty one, at the start", func(t *testing.T) {
		_, base, _ := start(t)
		dir := filepath.ToSlash(t.TempDir()) + "/"
		r255Start(t, dir)
		works(t, dir, base, login(t, base), "nothing in it yet", "new.test")
	})
	for _, when := range []string{"before a reload", "after a reload"} {
		reload := func() string {
			if when == "after a reload" {
				updateSettings(true)
			}
			return when
		}
		t.Run("its turbo.config deleted, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			remove(t, dir+configFileName)
			works(t, dir, base, token, reload(), "new.test")
		})
		t.Run("emptied, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			remove(t, dir+configFileName)
			remove(t, dir+"localhost")
			works(t, dir, base, token, reload(), "new.test")
		})
		t.Run("another in its place, with the folder of a site, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			r255DiskAway(t, dir, true)
			if err := os.MkdirAll(dir+"localhost/@", 0755); err != nil {
				t.Fatal(err)
			}
			works(t, dir, base, token, reload(), "new.test")
		})
		t.Run("another in its place, with the folder of a wildcard site, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			r255PanelSays(t, base, "localhost", token, "first", "addSite?s="+url.QueryEscape("*.wild.test"), 200)
			r255DiskAway(t, dir, true)
			if err := os.MkdirAll(dir+"#.wild.test/@", 0755); err != nil {
				t.Fatal(err)
			}
			works(t, dir, base, token, reload(), "new.test")
		})
		t.Run("another in its place, with the folder of a site, without its @ yet, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			r255DiskAway(t, dir, true)
			if err := os.Mkdir(dir+"localhost", 0755); err != nil {
				t.Fatal(err)
			}
			works(t, dir, base, token, reload(), "new.test")
		})
		t.Run("another in its place, with its turbo.config, "+when, func(t *testing.T) {
			dir, base, token := start(t)
			config, err := os.ReadFile(dir + configFileName)
			if err != nil {
				t.Fatal(err)
			}
			r255DiskAway(t, dir, true)
			if err := os.WriteFile(dir+configFileName, config, 0600); err != nil {
				t.Fatal(err)
			}
			works(t, dir, base, token, reload(), "new.test")
		})
	}
	t.Run("a new one in its place", func(t *testing.T) {
		dir, base, token := start(t)
		r255DiskAway(t, dir, true)
		updateSettings(true)
		r255PanelSays(t, base, "localhost", token, "empty", "addSite?s=new.test", 400, r255NotMounted+"nothing is created", "if that directory is a new one, until it has the folder of a site")
		if err := os.MkdirAll(dir+"first.test/@", 0755); err != nil {
			t.Fatal(err)
		}
		updateSettings(true)
		works(t, dir, base, token, "with the folder of a site", "new.test")
	})
	t.Run("where no folder can be told from another", func(t *testing.T) {
		dir, base, token := start(t)
		same := sameFileInfo
		t.Cleanup(func() { sameFileInfo = same })
		sameFileInfo = func(os.FileInfo, os.FileInfo) bool { return false }
		updateSettings(true)
		works(t, dir, base, token, "as ever", "new.test")
	})
}

// B30: which directory it is isn't forgotten, nor learnt late: one where the configuration was just saved, without a site
// nor a reload since; one that only has a turbo.config, read at a start; and one that a reload or a save couldn't look at,
// as when a share fails before it goes away.
func TestR255_B30_TheDirectoryIsKnownAgain(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	base := startServer(t)
	token := login(t, base)
	dir := filepath.ToSlash(t.TempDir()) + "/"
	if ok, message := setSitesDir(dir, ""); !ok {
		t.Fatal(message)
	}
	r255PanelSays(t, base, "localhost", token, "a new sites directory", "setC?a=&b=Admin", 200, "Configuration saved")
	refused := func(when string) {
		t.Helper()
		back := r255DiskAway(t, dir, true)
		r255PanelSays(t, base, "localhost", token, when, "addSite?s=new.test", 400, r255NotMounted+"nothing is created")
		if left := back(); len(left) != 0 {
			t.Errorf("%s: %q was left where the disk is mounted", when, left)
		}
	}
	refused("saved, without a reload")
	r255Start(t, dir)
	token = login(t, base)
	refused("read at a start")
	unanswered := errors.New("the share doesn't answer")
	answersAgain := r255Disk(t, dir, unanswered, nil)
	updateSettings(true)
	answersAgain()
	refused("after a reload that couldn't look at it")
	answersAgain = r255Disk(t, dir, unanswered, nil)
	r255PanelSays(t, base, "localhost", token, "a directory that can't be looked at, with its turbo.config", "setC?a=&b=Admin", 200, "Configuration saved")
	answersAgain()
	refused("after a save that couldn't look at it")
	back := r255DiskAway(t, dir, true)
	answersAgain = r255Disk(t, dir, unanswered, nil)
	r255PanelSays(t, base, "localhost", token, "an empty one that can't be looked at", "addSite?s=new.test", 400, r255CantRead, "the share doesn't answer): nothing is created until it can be")
	answersAgain()
	back()
	r255PanelSays(t, base, "localhost", token, "with the disk back", "addSite?s=new.test", 200, "Site added")
}

// B30: a sites directory that can't be listed says so, whatever the error, and the disk isn't asked with the global lock
// held (r255Disk). The folders are made as before: through a link, and not where a file has their name.
func TestR255_B30_TheFoldersOfASite(t *testing.T) {
	dir, base, token := r255ScriptSites(t)
	answersAgain := r255Disk(t, dir, fs.ErrPermission, errors.New("the share doesn't answer"))
	for _, action := range []string{"addSite?s=new.test", "addSubdomain?s=localhost&d=new", "setC?a=&b=Admin"} {
		r255PanelSays(t, base, "localhost", token, "a share that doesn't answer", action, 400, r255CantRead+"open "+dir+": the share doesn't answer): nothing is ", " until it can be")
	}
	answersAgain()
	if dirExists(dir+"new.test") || dirExists(dir+"localhost/new") || fileExists(dir+configFileName) {
		t.Error("something was made in a sites directory that couldn't be read")
	}

	outside := filepath.ToSlash(t.TempDir()) + "/linked.test"
	if err := os.MkdirAll(outside+"/@", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir+"half.test", 0755); err != nil {
		t.Fatal(err)
	}
	for site, file := range map[string]string{"file.test": "file.test", "half.test": "half.test/@"} {
		if err := os.WriteFile(dir+file, []byte("not a folder"), 0644); err != nil {
			t.Fatal(err)
		}
		r255PanelSays(t, base, "localhost", token, "a file with the name of "+file, "addSite?s="+site, 400, "Error creating")
		if !fileExists(dir+file) || r255Site(site, "") != "none" {
			t.Errorf("%s, whose folder can't be made, was created, or the file in its place is gone", site)
		}
	}
	r255Link(t, outside, dir+"linked.test")
	updateSettings(true)
	r255PanelSays(t, base, "localhost", token, "a site whose folder is a link", "addSubdomain?s=linked.test&d=new", 200, "Subdomain added")
	if !dirExists(outside + "/new/@") {
		t.Error("the subdomain of a site whose folder is a link has no folder")
	}
	if err := makeSiteFolder(outside+"/other/", 0755); err == nil || dirExists(outside+"/other") {
		t.Errorf("a folder outside the sites directory: %v; expected it refused", err)
	}
	makeDir, back := siteDirMake, func() []string { return nil }
	t.Cleanup(func() { siteDirMake = makeDir })
	siteDirMake = func(path string, mode os.FileMode) error { // Gone once it has been looked at
		back = r255DiskAway(t, dir, false)
		return makeDir(path, mode)
	}
	r255PanelSays(t, base, "localhost", token, "gone before the folder is made", "addSite?s=new.test", 400, "Error creating")
	if left := back(); len(left) != 0 || r255Site("new.test", "") != "none" {
		t.Errorf("gone before the folder is made: %q was left where the disk is mounted, and the site is %s", left, r255Site("new.test", ""))
	}
}
