package server

// Review of v2.5.5: the sites whose folder isn't found, and those whose disk isn't there (M6).

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// r255ScriptSites makes localhost and its subdomain www, each with a script that a program of its own runs, starts the
// server and signs in to the panel. Nothing is saved.
func r255ScriptSites(t *testing.T) (dir, base, token string) {
	t.Helper()
	r255QuickPasswords(t)
	dir = initForTest(t)
	for _, folder := range []string{"localhost/@/", "localhost/www/@/"} {
		if err := os.MkdirAll(dir+folder, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+folder+"script.cgi", []byte("SOURCE OF THE SCRIPT"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	updateSettings(true)
	for _, subdomain := range []string{"", "www"} {
		withGlobalLock(func() {
			if ok, message := subdomainContentCheckers["?"](true, map[string]interface{}{"cgi": toolPath("cgiecho")}, false, "localhost", subdomain); !ok {
				t.Fatal(message)
			}
		})
	}
	base = startServer(t)
	return dir, base, login(t, base)
}

// r255ScriptsRun checks that the script of each host runs: with the defaults, its source is served as text.
func r255ScriptsRun(t *testing.T, base string, when string, hosts ...string) {
	t.Helper()
	for _, host := range hosts {
		answer, body, err := rawGet(base, host, "/script.cgi")
		if err != nil {
			t.Fatal(err)
		}
		if answer.StatusCode != 200 || strings.Contains(body, "SOURCE") {
			t.Errorf("%s: the script of %s gives %d %.60q; expected what its program writes", when, host, answer.StatusCode, body)
		}
	}
}

// r255Site is how Turbo has a site: "active", "kept" without its folder, or "none".
func r255Site(domain, subdomain string) (state string) {
	state = "none"
	withReadLock(func() {
		if _, kept := dormantSites[domain][subdomain]; kept {
			state = "kept"
		}
		if siteExists(domain, subdomain) {
			state = "active"
		}
	})
	return state
}

// r255DeleteSite deletes a site from the panel and checks the code of the answer, that it says every one of texts and,
// refused, that Turbo has the site as it was.
func r255DeleteSite(t *testing.T, base, token, when, domain, subdomain string, code int, texts ...string) {
	t.Helper()
	before := r255Site(domain, subdomain)
	got, answer, err := post(base, "/admin:inside:delSite?s="+domain+"&d="+subdomain+"&b=Admin", token)
	if err != nil {
		t.Fatal(err)
	}
	said := got == code
	for _, text := range texts {
		said = said && strings.Contains(answer, text)
	}
	if !said {
		t.Errorf("%s: deleting %s %s, %s: %d %q; expected %d with %q", when, domain, subdomain, before, got, answer, code, texts)
	}
	expected := "none"
	if code != 200 {
		expected = before
	}
	if after := r255Site(domain, subdomain); before == "none" || after != expected {
		t.Errorf("%s: deleting %s %s, with a %d: it was %s and is %s; expected %s", when, domain, subdomain, got, before, after, expected)
	}
}

// r255Move renames a file or a folder.
func r255Move(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// r255Link makes link lead to the folder target, or skips the test where links can't be made.
func r255Link(t *testing.T, target, link string) {
	t.Helper()
	if os.Symlink(target, link) == nil {
		return
	}
	if runtime.GOOS != "windows" {
		t.Skip("no links here")
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.FromSlash(link), filepath.FromSlash(target)).CombinedOutput(); err != nil {
		t.Skipf("no junctions here: %v %s", err, out)
	}
}

// M6: a disk that isn't there also answers that the folder of a site doesn't exist. The panel took it for a folder already
// deleted, forgot the settings of the site and answered "Site deleted"; and when the disk was back so was the site, as a
// new one, with the defaults: its scripts were served as text. Neither an active site nor one kept without its @ is
// deleted while the sites directory isn't there, nor while the empty folder where its disk is mounted is in its place.
func TestR255_M6_NothingIsDeletedWhileTheDiskIsAway(t *testing.T) {
	dir, base, token := r255ScriptSites(t)
	root := strings.TrimSuffix(dir, "/")
	for _, state := range []string{"active", "kept"} {
		if state == "kept" {
			r255Move(t, dir+"localhost/@", dir+"localhost/@.away")
			r255Move(t, dir+"localhost/www/@", dir+"localhost/www/@.away")
			updateSettings(true)
		}
		for _, away := range []struct {
			what                     string
			save, mountPoint, reload bool
		}{
			{"without the sites directory, nothing saved", false, false, false},
			{"without the sites directory", true, false, false},
			{"without the sites directory, after a reload", true, false, true},
			{"with an empty sites directory", true, true, false},
			{"with an empty sites directory, after a reload", true, true, true},
		} {
			if away.save && !saveDefaultConfig() {
				t.Fatal("saving failed")
			}
			for _, subdomain := range []string{"", "www"} {
				if got := r255Site("localhost", subdomain); got != state {
					t.Fatalf("before being left %s: localhost %s is %s; expected it %s", away.what, subdomain, got, state)
				}
			}
			r255Move(t, root, root+".away")
			if away.mountPoint {
				if err := os.Mkdir(root, 0755); err != nil {
					t.Fatal(err)
				}
			}
			if away.reload {
				updateSettings(true)
			}
			r255DeleteSite(t, base, token, away.what, "localhost", "www", 400, "www.localhost", "nothing is deleted")
			r255DeleteSite(t, base, token, away.what, "localhost", "", 400, "localhost", "nothing is deleted")
			if away.mountPoint {
				if err := os.Remove(root); err != nil { // Empty: nothing was written there
					t.Fatal(err)
				}
			}
			r255Move(t, root+".away", root)
			updateSettings(true)
			if state == "active" {
				r255ScriptsRun(t, base, "the disk back, "+away.what, "localhost", "www.localhost")
			}
		}
	}
	r255Move(t, dir+"localhost/@.away", dir+"localhost/@")
	r255Move(t, dir+"localhost/www/@.away", dir+"localhost/www/@")
	updateSettings(true)
	r255ScriptsRun(t, base, "with their @ again", "localhost", "www.localhost")
	r255DeleteSite(t, base, token, "with the disk there", "localhost", "www", 200, "Subdomain deleted")
	r255DeleteSite(t, base, token, "with the disk there", "localhost", "", 200, "Site deleted")
}

// M6: with the sites directory in sight, a site whose folder is gone is deleted, as before: active, until the next look at
// the disk, or kept; also in a sites directory that has never had a turbo.config. One that has lost it says nothing about
// the folders that it doesn't have, until the configuration is saved there.
func TestR255_M6_ASiteWhoseFolderIsGoneIsDeleted(t *testing.T) {
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a site", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		saveDefaultConfig()
		remove(t, dir+"localhost")
		r255DeleteSite(t, base, token, "without its folder", "localhost", "", 200, "Site deleted")
		if got := r255Site("localhost", "www"); got != "none" {
			t.Errorf("the subdomain of a site deleted without its folder, where its own was, is %s", got)
		}
	})
	t.Run("a subdomain", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		saveDefaultConfig()
		remove(t, dir+"localhost/www")
		r255DeleteSite(t, base, token, "without its folder", "localhost", "www", 200, "Subdomain deleted")
		r255ScriptsRun(t, base, "after deleting its subdomain", "localhost")
	})
	t.Run("a subdomain, and the folder of its site", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		saveDefaultConfig()
		remove(t, dir+"localhost")
		r255DeleteSite(t, base, token, "without the folder of its site", "localhost", "www", 200, "Subdomain deleted")
	})
	t.Run("a file in its place", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		saveDefaultConfig()
		remove(t, dir+"localhost")
		if err := os.WriteFile(dir+"localhost", []byte("not a folder"), 0644); err != nil {
			t.Fatal(err)
		}
		updateSettings(true)
		r255DeleteSite(t, base, token, "kept, with a file in the place of its folder", "localhost", "", 200, "no folder is deleted")
		if !fileExists(dir + "localhost") {
			t.Error("forgetting a site deleted the file in the place of its folder")
		}
	})
	t.Run("no turbo.config yet", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		remove(t, dir+"localhost")
		r255DeleteSite(t, base, token, "without its folder, nothing saved", "localhost", "", 200, "Site deleted")
	})
	t.Run("no turbo.config yet in the directory of setM", func(t *testing.T) {
		dir, base, token := r255ScriptSites(t)
		saveDefaultConfig()
		other := filepath.ToSlash(t.TempDir()) + "/"
		if err := os.MkdirAll(other+"other.test/@", 0755); err != nil {
			t.Fatal(err)
		}
		if ok, message := setSitesDir(other, ""); !ok {
			t.Fatal(message)
		}
		remove(t, other+"other.test")
		r255DeleteSite(t, base, token, "in another directory", "other.test", "", 200, "Site deleted")
		if !fileExists(dir + configFileName) {
			t.Error("the turbo.config of the first directory isn't there: the test proves nothing")
		}
	})
	t.Run("turbo.config gone", func(t *testing.T) {
		dir, base, _ := r255ScriptSites(t)
		saveDefaultConfig()
		resetTestState(dir) // As a new start: read, and not saved
		if err := updateSettings(false); err != nil {
			t.Fatal(err)
		}
		token := login(t, base)
		remove(t, dir+"localhost")
		remove(t, dir+configFileName)
		r255DeleteSite(t, base, token, "without turbo.config", "localhost", "", 400, "neither the folder of localhost nor its own turbo.config", "nothing is deleted")
		updateSettings(true)
		r255DeleteSite(t, base, token, "without turbo.config, after a reload", "localhost", "", 400, "nothing is deleted")
		if !saveDefaultConfig() {
			t.Fatal("saving failed")
		}
		r255DeleteSite(t, base, token, "with turbo.config saved again", "localhost", "", 200, "Site deleted")
	})
}

// M6: "not found" for the folder of a site isn't enough where its parent folder can't be listed or lists it, as with a
// network share that fails, whose errors Windows gives as "not found". Nor for one that is there when it is looked at
// again, nor any other error. Nothing is asked of the disk with the global lock held (r255Disk).
func TestR255_M6_NotFoundIsntGone(t *testing.T) {
	dir, base, token := r255ScriptSites(t)
	for _, state := range []string{"active", "kept"} {
		if state == "kept" {
			r255Move(t, dir+"localhost/@", dir+"localhost/@.away")
			r255Move(t, dir+"localhost/www/@", dir+"localhost/www/@.away")
			updateSettings(true)
		}
		for _, disk := range []struct {
			what    string
			listing error
			reason  string
		}{
			{"nothing can be listed", errors.New("the share doesn't answer"), "the share doesn't answer"},
			{"nothing is found, not even the list", fs.ErrNotExist, "nothing is deleted"},
			{"the folder is listed", nil, "it is listed, but not found"},
		} {
			answersAgain := r255Disk(t, "localhost", fs.ErrNotExist, disk.listing)
			r255DeleteSite(t, base, token, disk.what, "localhost", "www", 400, "The folder of www.localhost can't be looked at", disk.reason)
			r255DeleteSite(t, base, token, disk.what, "localhost", "", 400, "The folder of localhost can't be looked at", disk.reason)
			answersAgain()
		}
		if state == "active" { // Its folder can't be moved, and is there
			for _, err := range []error{fs.ErrNotExist, fs.ErrPermission} {
				rename := renameFile
				renameFile = func(from, to string) error { return &os.LinkError{Op: "rename", Old: from, New: to, Err: err} }
				r255DeleteSite(t, base, token, "moving it answers "+err.Error(), "localhost", "www", 400, "Error deleting")
				r255DeleteSite(t, base, token, "moving it answers "+err.Error(), "localhost", "", 400, "Error deleting")
				renameFile = rename
			}
			r255ScriptsRun(t, base, "with the disk again", "localhost", "www.localhost")
		}
	}
	r255Move(t, dir+"localhost/@.away", dir+"localhost/@")
	r255Move(t, dir+"localhost/www/@.away", dir+"localhost/www/@")
	updateSettings(true)
	r255ScriptsRun(t, base, "with their @ again", "localhost", "www.localhost")
}

// M6: a site whose folder is a link to another disk, which isn't there: read in turbo.config, it is kept, and forgetting it
// answered 200; with its disk, it came back with the defaults. An active one is deleted, with its link: nothing comes back.
func TestR255_M6_ALinkToADiskThatIsAway(t *testing.T) {
	dir, base, _ := r255ScriptSites(t)
	outside := filepath.ToSlash(t.TempDir()) + "/disk"
	if err := os.MkdirAll(outside+"/linked.test/@", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside+"/linked.test/@/script.cgi", []byte("SOURCE OF THE SCRIPT"), 0644); err != nil {
		t.Fatal(err)
	}
	r255Link(t, outside+"/linked.test", dir+"linked.test")
	updateSettings(true)
	withGlobalLock(func() {
		if ok, message := subdomainContentCheckers["?"](true, map[string]interface{}{"cgi": toolPath("cgiecho")}, false, "linked.test", ""); !ok {
			t.Fatal(message)
		}
	})
	r255ScriptsRun(t, base, "with its disk", "linked.test")
	saveDefaultConfig()

	r255Move(t, outside, outside+".away")
	resetTestState(dir) // As a start without the other disk
	if err := updateSettings(false); err != nil {
		t.Fatal(err)
	}
	token := login(t, base)
	if got := r255Site("linked.test", ""); got != "kept" {
		t.Fatalf("a site of turbo.config whose folder leads to a disk that isn't there is %s; expected it kept", got)
	}
	r255DeleteSite(t, base, token, "a link to a disk that isn't there", "linked.test", "", 400, "it is listed, but not found", "nothing is deleted")
	r255Move(t, outside+".away", outside)
	updateSettings(true)
	r255ScriptsRun(t, base, "its disk back", "linked.test")

	r255Move(t, outside, outside+".away")
	updateSettings(true)
	if got := r255Site("linked.test", ""); got != "active" {
		t.Fatalf("an active site whose disk goes away is %s; expected it active, as its folder is still listed", got)
	}
	r255DeleteSite(t, base, token, "active, a link to a disk that isn't there", "linked.test", "", 200, "Site deleted")
	r255Move(t, outside+".away", outside)
	updateSettings(true)
	if got := r255Site("linked.test", ""); got != "none" {
		t.Errorf("a site deleted with its link, once its disk is back, is %s", got)
	}
	if !fileExists(outside + "/linked.test/@/script.cgi") {
		t.Error("deleting a site whose folder is a link deleted the files that it leads to")
	}
}
