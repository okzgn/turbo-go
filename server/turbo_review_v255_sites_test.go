package server

// Review of v2.5.5: the sites whose folder isn't found, and those whose disk isn't there (M6); and which site has a host
// (M5), and its names in the rewrites (B22).

import (
	"errors"
	"io/fs"
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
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

// r255Answers asks each host for path and returns what answers it: the body, where it redirects to, or another code.
func r255Answers(t *testing.T, base string, path string, hosts ...string) (answers string) {
	t.Helper()
	for _, host := range hosts {
		answer, body, err := rawGet(base, host, path)
		if err != nil {
			t.Fatal(err)
		}
		if where := answer.Header.Get("Location"); where != "" {
			body = "to " + where
		} else if answer.StatusCode != 200 {
			body = strconv.Itoa(answer.StatusCode)
		}
		answers += host + ": " + body + "\n"
	}
	return answers
}

// r255SiteFolders makes the folder of each site, with a page that says whose it is, or the file of path in its place.
func r255SiteFolders(t *testing.T, dir string, path string, folders ...string) {
	t.Helper()
	for _, folder := range folders {
		file := dir + folder + "/@" + path
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(folder), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// M5: a site doesn't take the hosts of the subdomains written in another: neither a wildcard site nor a deeper one, from
// the panel, from its folder or at a start, whichever comes first. The site was chosen by its name alone: Turbo still had
// the subdomain, and the other site answered its host, or 404, and its aliases and the ACME challenges of its certificate.
func TestR255_M5_ASiteLeavesTheSubdomainsOfOthers(t *testing.T) {
	r255QuickPasswords(t)
	written := []string{"example.com", "example.com/foo", "example.com/a.b", "example.com/#.dev", "example.com/#.x.dev"}
	hosts := []string{"example.com", "foo.example.com", "a.b.example.com", "one.dev.example.com", "two.one.dev.example.com", "y.x.dev.example.com"}
	const served = "example.com: example.com\nfoo.example.com: example.com/foo\na.b.example.com: example.com/a.b\none.dev.example.com: example.com/#.dev\n" +
		"two.one.dev.example.com: example.com/#.dev\ny.x.dev.example.com: example.com/#.x.dev\n"
	for _, c := range []struct {
		site   string
		others []string // Hosts that no subdomain of example.com has written, and shop.test, an alias of foo
		served string
	}{
		{"*.example.com", []string{"shop.test", "new.example.com", "b.example.com", "dev.example.com", "x.new.example.com", "x.foo.example.com"},
			"shop.test: example.com/foo\nnew.example.com: #.example.com\nb.example.com: #.example.com\ndev.example.com: #.example.com\nx.new.example.com: 404\nx.foo.example.com: 404\n"},
		{"b.example.com", []string{"shop.test", "b.example.com", "c.b.example.com", "new.example.com"}, "shop.test: example.com/foo\nb.example.com: b.example.com\nc.b.example.com: 404\nnew.example.com: 404\n"},
		{"dev.example.com", []string{"dev.example.com", "new.example.com"}, "dev.example.com: dev.example.com\nnew.example.com: 404\n"},
		{"x.dev.example.com", []string{"x.dev.example.com", "dev.example.com"}, "x.dev.example.com: x.dev.example.com\ndev.example.com: 404\n"},
		{"*.com", []string{"shop.test", "new.example.com", "other.com"}, "shop.test: example.com/foo\nnew.example.com: 404\nother.com: #.com\n"},
		{"*", []string{"new.example.com", "other"}, "new.example.com: 404\nother: #\n"},
	} {
		folder := strings.ReplaceAll(c.site, "*", "#")
		for _, how := range []string{"added after them", "added before them", "found on the disk", "found by a start"} {
			dir := initForTest(t)
			base := startServer(t)
			token := login(t, base)
			ask := func(action string) {
				t.Helper()
				if code, answer, err := post(base, "/admin:inside:"+action, token); err != nil || code != 200 {
					t.Errorf("the site %s %s: %s answers %d %q %v", c.site, how, action, code, answer, err)
				}
			}
			if how == "added before them" {
				ask("addSite?s=" + url.QueryEscape(c.site))
				for _, name := range written {
					if site, subdomain, isSubdomain := strings.Cut(strings.ReplaceAll(name, "#", "*"), "/"); isSubdomain {
						ask("addSubdomain?s=" + site + "&d=" + url.QueryEscape(subdomain))
					} else {
						ask("addSite?s=" + site)
					}
				}
			}
			r255SiteFolders(t, dir, "/index.html", written...)
			r255SiteFolders(t, dir, acmeChallengePath+"token", "example.com/foo")
			if err := updateSettings(true); err != nil {
				t.Fatal(err)
			}
			if c.others[0] == "shop.test" {
				ask("addAlias?s=example.com&d=foo&a=shop.test")
			}
			if how == "added after them" {
				if before := r255Answers(t, base, "/", hosts...); before != served {
					t.Errorf("without the site %s:\n%s", c.site, before)
				}
				ask("addSite?s=" + url.QueryEscape(c.site))
			}
			r255SiteFolders(t, dir, "/index.html", folder)
			r255SiteFolders(t, dir, acmeChallengePath+"token", folder)
			switch how {
			case "found on the disk":
				if err := updateSettings(true); err != nil {
					t.Fatal(err)
				}
			case "found by a start":
				if !saveDefaultConfig() {
					t.Fatal("the configuration couldn't be saved")
				}
				r255Start(t, dir)
			}
			if answers := r255Answers(t, base, "/", hosts...) + r255Answers(t, base, "/", c.others...); answers != served+c.served {
				t.Errorf("with the site %s %s:\n%sexpected:\n%s", c.site, how, answers, served+c.served)
			}
			if proof := r255Answers(t, base, acmeChallengePath+"token", "foo.example.com"); proof != "foo.example.com: example.com/foo\n" {
				t.Errorf("with the site %s %s, the file of its challenge is of another: %s", c.site, how, proof)
			}
			ask("delSite?s=" + url.QueryEscape(c.site) + "&d=&b=Admin")
			if answers := r255Answers(t, base, "/", hosts...); answers != served {
				t.Errorf("without the site %s, %s and deleted:\n%s", c.site, how, answers)
			}
		}
	}
}

// M5: www.<site>, redirected to the site (cfgR), is one of its names: a wildcard site next to it doesn't take it. Another
// site that has it written does.
func TestR255_M5_TheRedirectionOfWWW(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	r255SiteFolders(t, dir, "/index.html", "example.com", "b.example.com", "#.example.com")
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ action, www, ofB, ofNew string }{
		{"", "#.example.com", "404", "404"},
		{"cfgR?s=example.com&d=&a=1", "to http://example.com/", "404", "404"},
		{"cfgR?s=b.example.com&d=&a=1", "to http://example.com/", "to http://b.example.com/", "404"},
		{"cfgR?s=*.example.com&d=&a=1", "to http://example.com/", "to http://b.example.com/", "to http://new.example.com/"},
		{"addSubdomain?s=example.com&d=www.b", "to http://example.com/", "example.com/www.b", "to http://new.example.com/"},
	} {
		if step.action != "" {
			if code, answer, err := post(base, "/admin:inside:"+step.action, token); err != nil || code != 200 {
				t.Errorf("%s answers %d %q %v", step.action, code, answer, err)
			}
		}
		if strings.HasPrefix(step.action, "addSubdomain") {
			r255SiteFolders(t, dir, "/index.html", "example.com/www.b")
		}
		expected := "www.example.com: " + step.www + "\nwww.b.example.com: " + step.ofB + "\nwww.new.example.com: " + step.ofNew + "\nnew.example.com: #.example.com\n"
		if answers := r255Answers(t, base, "/", "www.example.com", "www.b.example.com", "www.new.example.com", "new.example.com"); answers != expected {
			t.Errorf("after %q:\n%sexpected:\n%s", step.action, answers, expected)
		}
	}
}

// r255Name is the name of a site, or of one of its subdomains.
type r255Name struct{ site, subdomain string }

// takes reports whether host ends in the name of the site, whose "*" is one label, and whether this name serves it: the "*"
// of a subdomain is one label or more. And written, the bytes of host that it has written after its last "*".
func (name r255Name) takes(host string) (under, serves bool, written int) {
	labels, ofSite := strings.Split(host, "."), strings.Split(name.site, ".")
	first := len(labels) - len(ofSite)
	if first < 0 || ofSite[0] != "*" && ofSite[0] != labels[first] || !slices.Equal(ofSite[1:], labels[first+1:]) {
		return false, false, 0
	}
	before, written := strings.Join(labels[:first], "."), len(strings.TrimPrefix(strings.TrimPrefix(name.site, "*"), "."))
	after, isWildcard := strings.CutPrefix(name.subdomain, "*")
	if isWildcard && ofSite[0] != "*" {
		written += len(after)
	}
	return true, before == name.subdomain || isWildcard && len(before) > len(after) && strings.HasSuffix(before, after), written
}

// r255Owner returns which of names has host, by the rule of hostExist read name by name: the one that is the host whole,
// the site that redirects it (www), or the wildcard with the most written after its "*" (as much, the longest name); and
// none if it ends in the name of a site that has more of it written.
func r255Owner(host string, names []r255Name, redirected map[string]bool) (owner string) {
	site, isWWW := strings.CutPrefix(host, "www.")
	isWWW = isWWW && redirected[site]
	closest, closestSite := -1, -1
	for _, name := range names {
		full := joinedSite(name.subdomain, name.site)
		if full == host && !(isWWW && name.site == site) {
			return full
		}
		under, serves, written := name.takes(host)
		if under {
			closestSite = max(closestSite, len(strings.TrimPrefix(strings.TrimPrefix(name.site, "*"), ".")))
		}
		if serves && (written > closest || written == closest && len(full) > len(owner)) {
			owner, closest = full, written
		}
	}
	if isWWW {
		return "to " + site
	} else if closestSite > closest {
		return ""
	}
	return owner
}

// M5: which site has a host, in many configurations at random (sites and subdomains, wildcards, sites without their root,
// www redirected), against the same rule written name by name. The panel accepts any name that isn't another's, and each
// serves its own host: of 32 457 accepted, 385 were served by another site, or 404.
func TestR255_M5_TheClosestNameHasTheHost(t *testing.T) {
	initForTest(t)
	random := rand.New(rand.NewPCG(255, 5))
	name := func(most int) string {
		labels := make([]string, 1+random.IntN(most))
		for i := range labels {
			labels[i] = []string{"a", "b", "www", "com"}[random.IntN(4)]
		}
		return strings.Join(labels, ".")
	}
	anyName := func() string {
		if name := name(3); random.IntN(3) != 0 {
			return name
		} else if random.IntN(8) != 0 {
			return "*." + name
		}
		return "*"
	}
	served := func(host string) string {
		if _, pattern, labels, domain := hostExist(host); labels == "www" && pattern == "" && settingsOf(domain).wwwToRoot {
			return "to " + domain
		}
		return servingSite(host)
	}
	answered := make(map[bool]int)
	for round := 0; round < 3000 && !t.Failed(); round++ {
		withGlobalLock(func() {
			for site := range sitesMap {
				deleteSiteLocked(site, "")
			}
			var names []r255Name
			var all []string
			redirected := make(map[string]bool)
			for left := 2 + random.IntN(8); left > 0; left-- {
				site, subdomain, accepted, problem := anyName(), "", false, ""
				if random.IntN(2) == 0 {
					subdomain = anyName()
				}
				full := joinedSite(subdomain, site)
				taken := slices.Contains(all, full)
				if subdomain == "" {
					accepted, problem = addSite(site, true)
					if accepted && site != "*" && random.IntN(4) == 0 {
						redirected[site], siteSSLConfig[site].wwwToRoot = true, true
					}
				} else if _, exists := sitesMap[site]; exists {
					accepted, problem = addSubdomain(site, subdomain, true)
				} else if !taken { // As with the root kept without its @
					constructSiteLocked(site, subdomain)
					accepted = true
				}
				if accepted == taken {
					t.Errorf("%q of %q: accepted %v (%s), with %q", subdomain, site, accepted, problem, all)
				}
				if accepted {
					names, all = append(names, r255Name{site, subdomain}), append(all, full)
				}
			}
			for _, full := range all {
				if host := strings.ReplaceAll(full, "*", "other"); servingSite(host) != full {
					t.Errorf("%s is served by %q, with %q", host, servingSite(host), all)
				}
			}
			for i := 0; i < 15; i++ {
				host := name(6)
				if random.IntN(2) == 0 { // One near a name that there is
					host = strings.ReplaceAll(all[random.IntN(len(all))], "*", host)
				}
				owner := r255Owner(host, names, redirected)
				if got := served(host); got != owner {
					t.Errorf("%s is served by %q, expected %q, with %q (www redirected: %v)", host, got, owner, all, redirected)
				}
				answered[owner != ""]++
			}
		})
	}
	if answered[true] < 5000 || answered[false] < 5000 {
		t.Errorf("hosts served, %d; not served, %d: too few to compare", answered[true], answered[false])
	}
}

// B22: an alias of a wildcard gives the rewrites the name that was asked for, itself: no host takes the place of the "*" of
// its target. They redirected to https://%2A.example.com/, and cfgW to www.*.example.com.
func TestR255_B22_AnAliasOfAWildcard(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	base := startServer(t)
	token := login(t, base)
	serverRequestLimits.CII.Store(1 << 40) // It asks more at once than a client may
	ask := func(action string, values ...string) {
		t.Helper()
		form := url.Values{"d": {""}, "c": {"Admin"}}
		for i := 0; i < len(values); i += 2 {
			form.Set(values[i], values[i+1])
		}
		if code, answer, err := post(base, "/admin:inside:"+action+"?"+form.Encode(), token); err != nil || code != 200 {
			t.Fatalf("%s %q: %d %q %v", action, values, code, answer, err)
		}
	}
	keywords := []string{"DOMAIN", "SUBDOMAIN", "SITE", "FIRST_DOMAIN", "FIRST_SUBDOMAIN", "FIRST_SITE", "WILDCARD_DOMAIN", "WILDCARD_SUBDOMAIN", "WILDCARD_SITE"}
	text, expression := "https://static.test/?", "='https://static.test/?'"
	for _, keyword := range keywords {
		text += keyword + "={" + keyword + "}&"
		expression += " + '" + keyword + "=' + " + keyword + " + '&'"
	}
	ask("addSite", "s", "*.example.com")
	ask("addSubdomain", "s", "*.example.com", "d", "api")
	ask("addSite", "s", "example.net")
	for _, subdomain := range []string{"*", "*.api", "foo"} {
		ask("addSubdomain", "s", "example.net", "d", subdomain)
	}
	for _, c := range []struct {
		site, subdomain, host string
		alias                 bool
		values                string // Of the keywords, in their order
		sub                   string // Where https://{SUBDOMAIN}.example.org/ goes, or 500 without that value
	}{
		{"*.example.com", "", "one.test", true, "one.test,,one.test,one.test,,one.test,*.example.com,,*.example.com", "500"},
		{"*.example.com", "", "new.example.com", false, "new.example.com,,new.example.com,new.example.com,,new.example.com,*.example.com,,*.example.com", "500"},
		{"*.example.com", "api", "www.two.test", true, "www.two.test,api,www.two.test,two.test,www,www.two.test,*.example.com,api,api.*.example.com", "to https://api.example.org/"},
		{"*.example.com", "api", "api.new.example.com", false, "new.example.com,api,api.new.example.com,new.example.com,api,api.new.example.com,*.example.com,api,api.*.example.com", "to https://api.example.org/"},
		{"example.net", "*", "three.test", true, "example.net,,three.test,three.test,,three.test,example.net,*,*.example.net", "500"},
		{"example.net", "*", "new.example.net", false, "example.net,new,new.example.net,,,,example.net,*,*.example.net", "to https://new.example.org/"},
		{"example.net", "*.api", "four.test", true, "example.net,,four.test,four.test,,four.test,example.net,*.api,*.api.example.net", "500"},
		{"example.net", "foo", "five.test", true, "example.net,foo,foo.example.net,five.test,,five.test,example.net,foo,foo.example.net", "to https://foo.example.org/"},
	} {
		if c.alias {
			ask("addAlias", "s", c.site, "d", c.subdomain, "a", c.host)
			for source, target := range map[string]string{"/text": text, "/expression": expression, "/site": "https://{SITE}/", "/domain": "https://{DOMAIN}/",
				"/siteExpression": "='https://' + SITE + '/'", "/subdomain": "https://{SUBDOMAIN}.example.org/"} {
				ask("addRewrite", "s", c.site, "d", c.subdomain, "a", source, "b", target)
			}
		}
		values := strings.Split(c.values, ",")
		expected := url.Values{}
		for i, keyword := range keywords {
			expected.Set(keyword, values[i])
		}
		for _, source := range []string{"/text", "/expression"} {
			answer := r255Answers(t, base, source, c.host)
			_, query, _ := strings.Cut(strings.TrimSpace(answer), "?")
			if got, err := url.ParseQuery(query); err != nil || !maps.EqualFunc(got, expected, slices.Equal) {
				t.Errorf("%s of %s: %s\nexpected %v", source, c.host, answer, expected)
			}
		}
		for source, where := range map[string]string{"/site": "to https://" + values[2] + "/", "/siteExpression": "to https://" + values[2] + "/", "/domain": "to https://" + values[0] + "/", "/subdomain": c.sub} {
			if answer := r255Answers(t, base, source, c.host); answer != c.host+": "+where+"\n" {
				t.Errorf("%s of %s; expected %s", source, answer, where)
			}
		}
	}
	// The redirections of www have no host to go to through the alias: the site answers it
	ask("addSubdomain", "s", "*.example.com", "d", "www")
	ask("addAlias", "s", "*.example.com", "d", "www", "a", "six.test")
	for _, c := range []struct{ setting, host, redirected string }{
		{"cfgW", "new.example.com", "new.example.com: to http://www.new.example.com/\n"},
		{"cfgR", "www.new.example.com", "www.new.example.com: to http://new.example.com/\n"},
	} {
		ask(c.setting, "s", "*.example.com", "a", "1")
		if answer := r255Answers(t, base, "/", c.host); answer != c.redirected {
			t.Errorf("%s: %s", c.setting, answer)
		}
		if answers := r255Answers(t, base, "/", "one.test", "six.test"); strings.Contains(answers, "to ") {
			t.Errorf("%s redirects the aliases:\n%s", c.setting, answers)
		}
		ask(c.setting, "s", "*.example.com", "a", "0")
	}
}
