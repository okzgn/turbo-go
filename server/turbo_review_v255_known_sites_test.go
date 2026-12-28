package server

// Review of v2.5.5: the sites that Turbo knows when it looks for those on disk (I25). Only for one that it knows is a
// domain without an @ of its own looked into, and a folder with capital letters a site's.

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// r255KnownConfig is a turbo.config with the sites given, where the value RUN is a section that runs their scripts.
func r255KnownConfig(sites string) string {
	if sites != "" { // Only a value: the path of a temporary folder may have RUN too (RUNNER~1, on GitHub's Windows)
		sites = "," + strings.ReplaceAll(sites, `":RUN`, `":{"?":{"cgi":`+jsonString(toolPath("cgiecho"))+`}}`)
	}
	return `{"^":{"v":"2"}` + sites + `}`
}

// r255ScriptFolders makes the folder of each site, with a script in its @.
func r255ScriptFolders(t *testing.T, dir string, folders ...string) {
	t.Helper()
	for _, folder := range folders {
		if err := os.MkdirAll(dir+folder+"/@", 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+folder+"/@/script.cgi", []byte("SOURCE OF THE SCRIPT"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// r255ScriptAnswers is what the script of each host gives, hosts and answers with spaces between them: "runs", "source"
// when its source goes out as text, as with the defaults, or the code of an error.
func r255ScriptAnswers(t *testing.T, base string, hosts string) string {
	t.Helper()
	var answers []string
	for _, host := range strings.Fields(hosts) {
		answer, body, err := rawGet(base, host, "/script.cgi")
		switch {
		case err != nil:
			t.Fatal(err)
		case answer.StatusCode != 200:
			answers = append(answers, strconv.Itoa(answer.StatusCode))
		case strings.Contains(body, "SOURCE"):
			answers = append(answers, "source")
		default:
			answers = append(answers, "runs")
		}
	}
	return strings.Join(answers, " ")
}

// r255ReloadAsAStart edits turbo.config, which the reload applies, and checks what the scripts of hosts give then, and
// after a start with that file, which has to have the same sites.
func r255ReloadAsAStart(t *testing.T, dir, base, what, sites, hosts, expected string) {
	t.Helper()
	r255EditConfig(t, dir, r255KnownConfig(sites))
	if err := updateSettings(true); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	reloaded := r255ConfigInUse()
	if answers := r255ScriptAnswers(t, base, hosts); answers != expected {
		t.Errorf("%s: with the file read again, the scripts of %s give %s; expected %s", what, hosts, answers, expected)
	}
	r255Start(t, dir)
	if answers := r255ScriptAnswers(t, base, hosts); answers != expected {
		t.Errorf("%s: after a start, the scripts of %s give %s; expected %s", what, hosts, answers, expected)
	}
	if atStart := r255ConfigInUse(); atStart != reloaded {
		t.Errorf("%s: a reload leaves\n%s\nand a start\n%s", what, reloaded, atStart)
	}
}

// I25: a reload that applies a turbo.config knows the domains of that file, as a start does. It still knew those in use:
// the subdomains of a domain without an @ of its own, taken out of the file, were served with the defaults, their scripts
// as text, until the next start; and a save meanwhile wrote them back in the file.
func TestR255_I25_AReloadKnowsTheDomainsOfItsFile(t *testing.T) {
	r255QuickPasswords(t)
	for _, c := range []struct{ what, folders, file, edited, hosts, before, after string }{
		{"a domain named through its subdomain", "gone.test/sub", `"gone.test":{"sub":RUN}`, ``, "sub.gone.test", "runs", "404"},
		{"one with a section of its own", "gone.test/sub", `"gone.test":{"":RUN,"sub":RUN}`, ``, "gone.test sub.gone.test", "404 runs", "404 404"},
		{"one with an @ of its own", "gone.test gone.test/sub", `"gone.test":{"":RUN,"sub":RUN}`, ``, "gone.test sub.gone.test", "runs runs", "source source"},
		{"a wildcard subdomain", "gone.test/#", `"gone.test":{"*":RUN}`, ``, "any.gone.test", "runs", "404"},
		{"a wildcard domain", "#.gone.test/sub", `"*.gone.test":{"sub":RUN}`, ``, "sub.any.gone.test", "runs", "404"},
		{"a domain for another", "gone.test/sub new.test/sub", `"gone.test":{"sub":RUN}`, `"new.test":{"sub":RUN}`, "sub.gone.test sub.new.test", "runs 404", "404 runs"},
		{"a subdomain, not its domain", "stays.test/a stays.test/b", `"stays.test":{"a":RUN,"b":RUN}`, `"stays.test":{"a":RUN}`, "a.stays.test b.stays.test", "runs runs", "runs source"},
		{"all that a domain has", "stays.test/sub", `"stays.test":{"sub":RUN}`, `"stays.test":{}`, "sub.stays.test", "runs", "source"},
	} {
		dir := initForTest(t)
		r255ScriptFolders(t, dir, strings.Fields(c.folders)...)
		loadConfig(t, dir, r255KnownConfig(c.file))
		base := startServer(t)
		if answers := r255ScriptAnswers(t, base, c.hosts); answers != c.before {
			t.Fatalf("%s: before the edit, the scripts of %s give %s; expected %s", c.what, c.hosts, answers, c.before)
		}
		r255ReloadAsAStart(t, dir, base, c.what, c.edited, c.hosts, c.after)
	}
}

// I25: so it is with a folder that isn't there, or its @, when the file is edited: what Turbo kept of that site, or had
// found on disk, isn't in the file. Back with the edit, one with an @ of its own is a new site, if it is written as one.
func TestR255_I25_FoldersAwayWhenTheFileIsEdited(t *testing.T) {
	r255QuickPasswords(t)
	const hosts = "sub.bare.test own.test sub.own.test disk.test sub.disk.test"
	dir := initForTest(t)
	away := filepath.ToSlash(t.TempDir()) + "/"
	r255ScriptFolders(t, dir, "bare.test/sub", "own.test", "own.test/sub", "disk.test", "disk.test/sub")
	base := startServer(t)
	for _, c := range []struct{ what, bare, own, expected string }{
		{"back with the edit", "bare.test", "own.test", "404 source source 404 404"},
		{"back with the edit, with capitals", "Bare.Test", "Own.Test", "404 404 404 404 404"},
	} {
		resetTestState(dir)
		loadConfig(t, dir, r255KnownConfig(`"bare.test":{"sub":RUN},"own.test":{"":RUN,"sub":RUN}`))
		if answers := r255ScriptAnswers(t, base, hosts); answers != "runs runs runs source source" {
			t.Fatalf("%s: at first, the scripts of %s give %s", c.what, hosts, answers)
		}
		r255Move(t, dir+"bare.test", away+"bare.test")
		r255Move(t, dir+"own.test", away+"own.test")
		updateSettings(true)
		if bare, own := r255Site("bare.test", "sub"), r255Site("own.test", ""); bare != "kept" || own != "kept" {
			t.Fatalf("%s: without their folders, sub.bare.test is %s and own.test %s", c.what, bare, own)
		}
		r255Move(t, away+"bare.test", dir+c.bare)
		r255Move(t, away+"own.test", dir+c.own)
		r255Move(t, dir+"disk.test/@", away+"@")
		r255ReloadAsAStart(t, dir, base, c.what, `"localhost":{"":RUN}`, hosts, c.expected)
		r255Move(t, away+"@", dir+"disk.test/@")
		for from, to := range map[string]string{c.bare: "bare.test", c.own: "own.test"} { // By another name, as the disk may take both for one
			r255Move(t, dir+from, away+to)
			r255Move(t, away+to, dir+to)
		}
	}
}

// I25: while no turbo.config applies, Turbo knows the sites in use, active or kept without their folder: a subdomain of a
// domain without its @ goes on, a new one is served, and one whose folder is back has its settings.
func TestR255_I25_TheSitesInUseAreKnownMeanwhile(t *testing.T) {
	r255QuickPasswords(t)
	const hosts = "sub.own.test new.own.test disk.test sub.disk.test"
	for _, c := range []struct {
		what string
		file func(name string) error
	}{
		{"the same file", func(string) error { return nil }},
		{"a file that can't be used", func(name string) error { return os.WriteFile(name, []byte(`{"^":`), 0600) }},
		{"no file any more", os.Remove},
	} {
		dir := initForTest(t)
		away := filepath.ToSlash(t.TempDir()) + "/"
		r255ScriptFolders(t, dir, "own.test/sub", "disk.test", "disk.test/sub")
		loadConfig(t, dir, r255KnownConfig(`"own.test":{"sub":RUN}`))
		base := startServer(t)
		look := func(when, expected string) {
			t.Helper()
			_ = updateSettings(true) // The error of the file that can't be used
			if answers := r255ScriptAnswers(t, base, hosts); answers != expected {
				t.Errorf("%s, %s: the scripts of %s give %s; expected %s", c.what, when, hosts, answers, expected)
			}
		}
		look("at first", "runs 404 source source")
		if err := c.file(dir + configFileName); err != nil {
			t.Fatal(err)
		}
		r255Move(t, dir+"disk.test/@", away+"@")
		r255ScriptFolders(t, dir, "own.test/new")
		look("with a new folder, and disk.test without its @", "runs source 404 source")
		r255Move(t, dir+"own.test", away+"own.test")
		look("without the folder of own.test", "404 404 404 source")
		r255Move(t, away+"own.test", dir+"own.test")
		look("with it back", "runs source 404 source")
		r255Move(t, away+"@", dir+"disk.test/@")
		look("with the @ of disk.test back", "runs source source source")
	}
}

// I25: a turbo.config that never applied, gone again, leaves the sites in use as they were, and Turbo knows them.
func TestR255_I25_AFileThatNeverApplied(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	r255ScriptFolders(t, dir, "disk.test", "disk.test/sub")
	updateSettings(true)
	if err := os.WriteFile(dir+configFileName, []byte(`{"^":`), 0600); err != nil {
		t.Fatal(err)
	}
	if updateSettings(true) == nil {
		t.Fatal("a turbo.config cut halfway applied")
	}
	if err := os.Remove(dir + configFileName); err != nil {
		t.Fatal(err)
	}
	r255Move(t, dir+"disk.test/@", filepath.ToSlash(t.TempDir())+"/@")
	r255ScriptFolders(t, dir, "disk.test/new")
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	const hosts = "disk.test sub.disk.test new.disk.test"
	if answers := r255ScriptAnswers(t, startServer(t), hosts); answers != "404 source source" {
		t.Errorf("the scripts of %s give %s; expected 404 source source", hosts, answers)
	}
}

// I25: in another sites directory, Turbo knows the domains of the turbo.config that applies there: its own or, without
// one, the whole one that names that directory. Those of the directory left, never.
func TestR255_I25_TheSitesKnownInAnotherDirectory(t *testing.T) {
	r255QuickPasswords(t)
	const hosts = "sub.left.test sub.whole.test more.whole.test sub.there.test more.there.test"
	for _, c := range []struct{ what, there, whole, expected string }{
		{"a turbo.config there", `"there.test":{"sub":RUN}`, "yes", "404 404 404 runs source"},
		{"none there", "", "yes", "404 runs source 404 404"},
		{"none there, from the panel", "", "", "404 404 404 404 404"},
	} {
		dir, other := initForTest(t), filepath.ToSlash(t.TempDir())+"/"
		r255ScriptFolders(t, dir, "left.test/sub")
		r255ScriptFolders(t, other, "left.test/sub", "whole.test/sub", "whole.test/more", "there.test/sub", "there.test/more")
		loadConfig(t, dir, r255KnownConfig(`"left.test":{"sub":RUN}`))
		base := startServer(t)
		if answers := r255ScriptAnswers(t, base, "sub.left.test"); answers != "runs" {
			t.Fatalf("%s: at first, the script of sub.left.test gives %s", c.what, answers)
		}
		if c.there != "" {
			if err := os.WriteFile(other+configFileName, []byte(r255KnownConfig(c.there)), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if c.whole != "" {
			r255EditConfig(t, dir, r255KnownConfig(`"whole.test":{"sub":RUN},".":{"M":`+jsonString(other)+`}`))
			if err := updateSettings(true); err != nil {
				t.Fatal(err)
			}
		} else if ok, message := setSitesDir(other, ""); !ok {
			t.Fatal(message)
		}
		if !sameDir(sitesDir.Get(), other) {
			t.Fatalf("%s: the sites directory is %s", c.what, sitesDir.Get())
		}
		if answers := r255ScriptAnswers(t, base, hosts); answers != c.expected {
			t.Errorf("%s: the scripts of %s give %s; expected %s", c.what, hosts, answers, c.expected)
		}
	}
}

// r255CapitalsWarned empties the log and returns the folders that it said aren't served for their capital letters, in
// alphabetical order.
func r255CapitalsWarned(logs *syncBuffer) string {
	var folders []string
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, "Site folder with capital letters") {
			_, folder, _ := strings.Cut(line, " folder=")
			folders = append(folders, folder)
		}
	}
	logs.Reset()
	slices.Sort(folders)
	return strings.Join(folders, " ")
}

// I25: where the disk ignores capitals (Windows, macOS), the folder of a site that Turbo knows is that site's however it
// is written, as the disk has it. It was so only for one kept without its folder: the log said that the folder of a site
// that is served isn't, a new subdomain in it wasn't served, and one of a domain without an @ didn't come back with its own.
func TestR255_I25_TheFolderOfAKnownSiteWithCapitals(t *testing.T) {
	r255QuickPasswords(t)
	const hosts = "b.test sub.b.test new.b.test other.b.test sub.bare.test no.test"
	dir := initForTest(t)
	away := filepath.ToSlash(t.TempDir()) + "/"
	r255ScriptFolders(t, dir, "B.Test", "B.Test/Sub", "B.Test/new", "B.Test/Other", "Bare.Test/sub", "No.Test", "low.test", "low.test/sub",
		"low.test/Not a host", "Not a host")
	for _, folder := range []string{"low.test/Folder", "Folder"} { // Of no site: without an @
		if err := os.Mkdir(dir+folder, 0755); err != nil {
			t.Fatal(err)
		}
	}
	served, warned := "runs runs source 404 runs 404", "B.Test/Other No.Test"
	withoutIt, low, subRenamed, renamed := "runs runs source 404 404 404", "runs runs", "", ""
	if !namesIgnoreCaseIn(t, dir) { // Those are other folders: of no site
		served, warned = "404 404 404 404 404 404", "B.Test No.Test"
		withoutIt, low, subRenamed, renamed = served, "404 404", "low.test/SUB", "Low.Test"
	}
	logs := captureLog(t)
	loadConfig(t, dir, r255KnownConfig(`"b.test":{"":RUN,"sub":RUN},"bare.test":{"sub":RUN},"low.test":{"":RUN,"sub":RUN}`))
	base := startServer(t)
	look := func(when, expected, expectedLog string) {
		t.Helper()
		if answers := r255ScriptAnswers(t, base, hosts); answers != expected {
			t.Errorf("%s: the scripts of %s give %s; expected %s", when, hosts, answers, expected)
		}
		if folders := r255CapitalsWarned(logs); folders != expectedLog {
			t.Errorf("%s: the log says that %q aren't served; expected %q", when, folders, expectedLog)
		}
	}
	look("at the start", served, warned)
	updateSettings(true)
	look("once more", served, "")
	r255Move(t, dir+"Bare.Test/sub/@", away+"@")
	updateSettings(true)
	look("without the @ of the subdomain", withoutIt, "")
	r255Move(t, away+"@", dir+"Bare.Test/sub/@")
	r255Move(t, dir+"low.test/sub", dir+"low.test/SUB")
	updateSettings(true)
	look("with it back, and the folder of sub.low.test written with capitals", served, subRenamed)
	r255Move(t, dir+"low.test", dir+"Low.Test")
	updateSettings(true)
	look("with the folder of low.test written so too", served, renamed)
	if answers := r255ScriptAnswers(t, base, "low.test sub.low.test"); answers != low {
		t.Errorf("low.test and sub.low.test, their folders written with capitals: their scripts give %s; expected %s", answers, low)
	}
}
