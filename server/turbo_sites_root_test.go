//go:build linux

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The root process of these tests, as in a Turbo, starts its own program with the account of a site.
func init() {
	if len(os.Args) > 1 && os.Args[1] == siteAccountArgument {
		os.Exit(siteAccountTask(os.Args[2:]))
	}
	if len(os.Args) == 4 && os.Args[1] == "swap-links" { // TestLinksWhileGiving: a folder of its own is one, and a link to another site, by turns
		folder, target := os.Args[2], os.Args[3]
		for start := time.Now(); time.Since(start) < 20*time.Second; {
			os.Rename(folder, folder+"-away")
			os.Symlink(target, folder)
			os.Remove(folder)
			os.Rename(folder+"-away", folder)
		}
		os.Exit(0)
	}
}

// rootSystem is a Turbo started as root whose sites have scripts of sh.
type rootSystem struct {
	*turboProcess
	dir     string // The sites directory, with its final slash
	scripts int
}

// startSites starts it with the files of its sites, "<folder>/@/<path>" to their content, and what turbo.config has of
// them, where {sh} is the program that runs their scripts.
func startSites(t *testing.T, config string, files map[string]string) *rootSystem {
	t.Helper()
	dir, _ := rootSites(t)
	program := filepath.Dir(dir) + "/shcgi"
	os.WriteFile(program, []byte("#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\n'\n. \"$SCRIPT_FILENAME\" 2>&1\n"), 0755)
	os.Chmod(program, 0755)
	for name, content := range files {
		os.MkdirAll(filepath.Dir(dir+"/"+name), 0755)
		os.WriteFile(dir+"/"+name, []byte(content), 0644)
	}
	os.MkdirAll(dir+"/localhost/@", 0755)
	os.WriteFile(dir+"/turbo.config", []byte(`{"^":{"v":"2"},`+strings.ReplaceAll(config, "{sh}", `"?":{"sh":"`+program+`"}`)+`}`), 0600)
	filepath.WalkDir(dir, func(path string, _ os.DirEntry, _ error) error { return os.Lchown(path, rootTestUser, rootTestUser) })
	return &rootSystem{turboProcess: startRootTurbo(t, dir, withoutIsolationVariable+"="), dir: dir + "/"}
}

// put adds a file of the web process to a site.
func (system *rootSystem) put(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(system.dir+path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	os.Chown(system.dir+path, rootTestUser, rootTestUser)
}

// run runs commands as a script of a site, "a.test" or "a.test/shop", and returns what they write.
func (system *rootSystem) run(t *testing.T, site string, commands string) string {
	t.Helper()
	system.scripts++
	name := fmt.Sprintf("/script%d.sh", system.scripts)
	system.put(t, site+"/@"+name, commands)
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		response, body, err := rawGet(system.base, hostOf(site), name)
		if err == nil && response.StatusCode == 200 {
			return strings.TrimSpace(body)
		}
		if err != nil || response.StatusCode != 503 || time.Since(start) > 10*time.Second {
			t.Fatalf("%s, %s: %v %v %q\n%s", site, commands, err, response, body, system.out.String())
		}
	}
}

func (system *rootSystem) can(t *testing.T, site string, command string) bool {
	t.Helper()
	answer := system.run(t, site, "if ( "+command+" ) >/dev/null 2>&1; then echo yes; else echo no; fi")
	if answer != "yes" && answer != "no" {
		t.Errorf("%s: %s: %q", site, command, answer)
	}
	return answer == "yes"
}

// act is an action of the panel, with its form in the query.
func (system *rootSystem) act(t *testing.T, token string, action string) string {
	t.Helper()
	code, body, err := postWithin(20*time.Second, system.base, "/admin:inside:"+action, token)
	if err != nil || code != 200 {
		t.Fatalf("%s: %d %q %v\n%s", action, code, body, err, system.out.String())
	}
	return body
}

// Each site has a user of its own, that of its subdomains too, which reads its site and no other one, writes only where
// it may, and reaches nothing of Turbo's.
func TestSitesAreIsolated(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	system := startSites(t, `"a.test":{"":{{sh},"!":{"D":"uploads"}},"shop":{{sh},"!":{"D":""}}},"b.test":{"":{{sh},"!":{"D":""}}},"old.test":{"":{{sh}}}`, map[string]string{
		"a.test/@/secret": "of a", "a.test/@/uploads/before": "", "a.test/@/uploads/deep/before": "", "a.test/shop/@/secret": "of the shop", "b.test/@/secret": "of b", "old.test/@/secret": "of old", "old.test/@/folder/file": "",
	})
	dir, web, root := system.dir, webProcessOf(t, system.cmd.Process.Pid), system.cmd.Process.Pid
	users := map[string]string{}
	for _, site := range []string{"a.test", "a.test/shop", "b.test", "old.test"} {
		users[site] = system.run(t, site, `echo "$(id -u) $(id -g) $(id -G) $(id -un)"`)
		fields := strings.Fields(users[site])
		if len(fields) != 4 || fields[0] != fields[1] || fields[1] != fields[2] || !strings.HasPrefix(fields[3], siteUserPrefix) || len(fields[3]) > 20 {
			t.Fatalf("%s runs as %q", site, users[site])
		}
	}
	if users["a.test"] != users["a.test/shop"] || users["a.test"] == users["b.test"] || users["b.test"] == users["old.test"] || users["a.test"] == users["old.test"] {
		t.Errorf("users: %v", users)
	}
	homeOfA := system.run(t, "a.test", `echo "$HOME"`)
	for _, test := range []struct {
		site, command string
		can           bool
	}{
		{"a.test", "cat " + dir + "a.test/@/secret", true}, {"a.test", "cat " + dir + "a.test/shop/@/secret", true}, {"a.test/shop", "cat " + dir + "a.test/@/secret", true},
		{"a.test", "echo x > " + dir + "a.test/@/uploads/new", true}, {"a.test", "echo x > " + dir + "a.test/@/uploads/deep/before", true}, {"a.test", "mkdir " + dir + "a.test/@/uploads/folder", true},
		{"a.test", "echo x > " + dir + "a.test/@/new", false}, {"a.test", "echo x > " + dir + "a.test/@/secret", false}, {"a.test", "mv " + dir + "a.test/@/secret " + dir + "a.test/@/moved", false},
		{"a.test", "mv " + dir + "a.test/@/uploads " + dir + "a.test/@/moved", false}, {"a.test", "chmod 777 " + dir + "a.test/@", false}, {"a.test", "ln " + dir + "a.test/@/secret " + dir + "a.test/@/uploads/hard", false},
		{"a.test", "echo x > " + dir + "a.test/shop/@/new", false}, {"b.test", "echo x > " + dir + "b.test/@/new", false},
		{"old.test", "echo x > " + dir + "old.test/@/new", true}, {"old.test", "echo x > " + dir + "old.test/@/folder/file", true}, {"old.test", "rm " + dir + "old.test/@/secret", true},
		{"a.test", "cat " + dir + "b.test/@/secret", false}, {"a.test", "ls " + dir + "b.test/@", false}, {"a.test", "ls " + dir + "b.test", false}, {"b.test", "cat " + dir + "a.test/@/uploads/new", false},
		{"b.test", "echo x > " + dir + "a.test/@/uploads/of-b", false}, {"b.test", "ls " + dir + "old.test/@", false},
		{"a.test", "ls " + dir, false}, {"a.test", "cat " + dir + "turbo.config", false}, {"a.test", "touch " + dir + "a.test/new", false}, {"a.test", "mkdir " + dir + "new.test", false},
		{"a.test", fmt.Sprintf("kill -0 %d", web), false}, {"a.test", fmt.Sprintf("kill -0 %d", root), false}, {"a.test", fmt.Sprintf("cat /proc/%d/environ", web), false}, {"a.test", fmt.Sprintf("ls /proc/%d/fd", web), false},
		{"a.test", `[ -O "$HOME" ] && [ "$TMPDIR$TMP$TEMP" = "$HOME$HOME$HOME" ] && echo x > "$HOME/temporary"`, true},
		{"b.test", "cat " + homeOfA + "/temporary", false}, {"b.test", "ls " + homeOfA, false}, {"a.test", "ls /var/lib/turbo", false}, {"a.test", "cat /var/lib/turbo/users.json", false}, {"a.test", "touch /var/lib/turbo/new", false},
		{"a.test", "grep -q 'NoNewPrivs:.1' /proc/self/status && grep -q 'CapEff:.0000000000000000' /proc/self/status && grep -q 'CapBnd:.00000000000004e3' /proc/self/status", true},
		{"a.test", "su -c true root </dev/null", false}, {"a.test", "ln -s " + dir + "turbo.config " + dir + "a.test/@/uploads/config && ln -s " + dir + "b.test/@/secret " + dir + "a.test/@/uploads/other", true},
	} {
		if can := system.can(t, test.site, test.command); can != test.can {
			t.Errorf("%s: %s: %v; expected %v", test.site, test.command, can, test.can)
		}
	}
	for path, expected := range map[string]string{"/uploads/new": "x\n", "/secret": "of a", "/uploads/config": "", "/uploads/other": ""} { // What a script links from elsewhere isn't served
		response, body, err := rawGet(system.base, "a.test", path)
		if err != nil || (expected != "") != (response.StatusCode == 200) || expected != "" && body != expected || strings.Contains(body, "of b") || strings.Contains(body, `"^"`) {
			t.Errorf("%s: %v %v %q", path, err, response, body)
		}
	}
	for name, expected := range map[string]string{"a.test/@": "drwxr-x---", "b.test/@": "drwxr-x---", "old.test/@": "drwxrwx---", "a.test": "drwx--x--x", "turbo.config": "-rw-------", "": "drwx--x--x"} {
		if info, err := os.Stat(dir + name); err != nil || info.Mode().String() != expected {
			t.Errorf("%s: %v %v; expected %s", name, info.Mode(), err, expected)
		}
	}
	if log := system.out.String(); strings.Contains(log, "level=ERROR") || strings.Contains(log, "level=WARN msg=\"The @") {
		t.Errorf("the log:\n%s", log)
	}
}

// uploadTo uploads files (name and content) to a site through the panel.
func (system *rootSystem) uploadTo(t *testing.T, token string, domain string, subdomain string, files [][2]string) {
	t.Helper()
	if status, answer := uploadForm(t, system.base, "/admin:inside:hardUpload?s="+domain+"&d="+subdomain, token, files); status != 200 {
		t.Fatalf("the upload: %d %s\n%s", status, answer, system.out.String())
	}
}

// startSleeping has a script of a site run until something ends it, and returns its process.
func (system *rootSystem) startSleeping(t *testing.T, site string) int {
	t.Helper()
	system.put(t, site+"/@/sleep.sh", `echo $$ > "$HOME/pid"; sleep 300`)
	home := system.run(t, site, `rm -f "$HOME/pid"; echo "$HOME"`)
	go rawGet(system.base, hostOf(site), "/sleep.sh")
	for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		if content, err := os.ReadFile(home + "/pid"); err == nil && len(content) > 0 {
			pid, err := strconv.Atoi(strings.TrimSpace(string(content)))
			if err != nil || pid < 2 {
				t.Fatalf("the PID of the script: %q", content)
			}
			t.Cleanup(func() { // Its group: Turbo ended with a SIGKILL leaves it
				if alive(pid) {
					syscall.Kill(-pid, syscall.SIGKILL)
				}
			})
			return pid
		}
	}
	t.Fatalf("the script doesn't start\n%s", system.out.String())
	return 0
}

func endsSoon(pid int) bool {
	for start := time.Now(); time.Since(start) < 8*time.Second; time.Sleep(20 * time.Millisecond) {
		if !alive(pid) {
			return true
		}
	}
	return false
}

// What the panel does with the sites leaves them with their users: an upload, with what the scripts had written before,
// a new site, the folders in which one can write, and one that is deleted, whose scripts end.
func TestPanelWithUsers(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	system := startSites(t, `"a.test":{"":{{sh},"!":{"D":"uploads"}}},"b.test":{"":{{sh},"!":{"D":""}}}`, map[string]string{"a.test/@/uploads/before": "", "b.test/@/data/file": ""})
	dir, token := system.dir, login(t, system.base)

	if !system.can(t, "a.test", "umask 077; mkdir -p "+dir+"a.test/@/uploads/closed/more && echo x > "+dir+"a.test/@/uploads/closed/more/file && chmod 0 "+dir+"a.test/@/uploads/closed/more") {
		t.Fatal("the script can't write in its folder")
	}
	system.uploadTo(t, token, "a.test", "", [][2]string{{"site/index.html", "new"}, {"site/folder/page.html", "page"}, {"site/folder/x.sh", "id -u"}})
	if entries, _ := os.ReadDir(dir + "a.test"); len(entries) != 1 {
		t.Errorf("the upload leaves %v", entries)
	}
	if system.can(t, "a.test", "echo x > "+dir+"a.test/@/index.html") || !system.can(t, "a.test", "echo x > "+dir+"a.test/@/uploads/new") {
		t.Error("after an upload, the script writes where it can't, or can't where it may")
	}
	if response, body, err := rawGet(system.base, "a.test", "/folder/page.html"); err != nil || response.StatusCode != 200 || body != "page" {
		t.Errorf("a file of the upload: %v %v %q", err, response, body)
	}

	if system.can(t, "b.test", "echo x > "+dir+"b.test/@/data/file") {
		t.Error("b.test writes before it may")
	}
	if answer := system.act(t, token, "cfgD?s=b.test&d=&a=data&b=Admin"); answer != "Writable folders saved" {
		t.Errorf("cfgD: %q", answer)
	}
	if !system.can(t, "b.test", "echo x > "+dir+"b.test/@/data/file") {
		t.Error("b.test can't write in its folder")
	}
	system.act(t, token, "cfgD?s=b.test&d=&a=&b=Admin")
	if system.can(t, "b.test", "echo x > "+dir+"b.test/@/data/file") || system.can(t, "b.test", "echo x > "+dir+"b.test/@/data/new") {
		t.Error("b.test still writes once it may not")
	}

	if answer := system.act(t, token, "addSite?s=new.test"); strings.Contains(answer, "scripts") {
		t.Errorf("a new site: %q", answer)
	}
	if info, err := os.Stat(dir + "new.test/@"); err != nil || info.Mode().Perm() != 0750 || strings.HasSuffix(ownerNumbers(dir+"new.test/@"), ":"+strconv.Itoa(rootTestUser)) {
		t.Errorf("the @ of a new site: %v %v %s", info, err, ownerNumbers(dir+"new.test/@"))
	}
	closed := t.TempDir()
	os.Chmod(closed, 0700)
	os.WriteFile(closed+"/program", []byte("#!/bin/sh\n"), 0755)
	os.Chmod(filepath.Dir(closed), 0755)
	os.Chown(closed, rootTestUser, rootTestUser)
	if answer := system.act(t, token, "addPreprocessor?s=new.test&d=&a=xx&b="+closed+"/program&c=Admin"); !strings.Contains(answer, "sudo chmod o+x "+closed) {
		t.Errorf("a program that the user of the site can't reach: %q", answer)
	}

	pid := system.startSleeping(t, "a.test")
	home := system.run(t, "a.test", `echo "$HOME"`)
	system.act(t, token, "delSite?s=a.test&d=&b=Admin")
	if !endsSoon(pid) {
		t.Error("a script of a deleted site goes on")
	}
	if _, err := os.Lstat(dir + "a.test"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the folder of the deleted site: %v", err)
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("the home folder of a deleted site: %v %v", left, err)
	}
	if leftovers, _ := filepath.Glob(dir + deletedFolderMark + "*"); len(leftovers) != 0 {
		t.Errorf("left: %v", leftovers)
	}
	if log := system.out.String(); strings.Contains(log, "level=ERROR") {
		t.Errorf("the log:\n%s", log)
	}
}

// The user of a site changes from the panel: its name, its password, and a subdomain that goes from that of its site to
// one of its own and back, which keeps nothing of the one that it had.
func TestPanelUsersAsRoot(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	system := startSites(t, `"a.test":{"":{{sh},"!":{"D":""}},"shop":{{sh},"!":{"D":"uploads"}}},"b.test":{"":{{sh},"!":{"D":""}}}`, map[string]string{
		"a.test/@/secret": "of a", "a.test/shop/@/secret": "of the shop", "a.test/shop/@/uploads/before": "", "b.test/@/secret": "of b"})
	dir, token := system.dir, login(t, system.base)
	who := func(site string) (name string, number string) {
		t.Helper()
		fields := strings.Fields(system.run(t, site, "id -un; id -u"))
		if len(fields) != 2 {
			t.Fatalf("%s runs as %q", site, fields)
		}
		return fields[0], fields[1]
	}
	first, ofA := who("a.test")
	if !system.can(t, "a.test/shop", "echo x > "+dir+"a.test/shop/@/uploads/of-a") {
		t.Fatal("the subdomain can't write in its folder")
	}
	if users := usersInPanel(t, system.base, token, "a.test"); users[""] != first+"||0" || users["shop"] != first+"|a.test|0" {
		t.Errorf("at first: %v", users)
	}

	pid := system.startSleeping(t, "a.test")
	if answer := system.act(t, token, "cfgU?s=a.test&d=&a=tb-renamed&b=Admin"); answer != "User renamed" {
		t.Errorf("renamed: %q", answer)
	}
	for _, site := range []string{"a.test", "a.test/shop"} {
		if name, number := who(site); name != "tb-renamed" || number != ofA {
			t.Errorf("once renamed, %s runs as %s, %s; expected the same number, %s", site, name, number, ofA)
		}
	}
	if !alive(pid) {
		t.Error("renaming the user ends its scripts")
	}
	if code, body, err := post(system.base, "/admin:inside:cfgU?s=b.test&d=&a=tb-renamed&b=Admin", token); err != nil || code != 400 || body != "User name taken" {
		t.Errorf("a name that another site has: %d %q %v", code, body, err)
	}

	if answer := system.act(t, token, "cfgU?s=a.test&d=shop&a=tb-shop&b=Admin"); answer != "The subdomain has its own user now" {
		t.Errorf("a user for the subdomain: %q", answer)
	}
	name, ofShop := who("a.test/shop")
	if name != "tb-shop" || ofShop == ofA {
		t.Errorf("the subdomain runs as %s, %s", name, ofShop)
	}
	if name, number := who("a.test"); name != "tb-renamed" || number != ofA {
		t.Errorf("its site runs as %s, %s", name, number)
	}
	for _, test := range []struct {
		site, command string
		can           bool
	}{
		{"a.test/shop", "cat " + dir + "a.test/shop/@/secret", true}, {"a.test/shop", "cat " + dir + "a.test/@/secret", false}, {"a.test", "cat " + dir + "a.test/shop/@/secret", false},
		{"a.test/shop", "echo x > " + dir + "a.test/shop/@/uploads/of-a", true}, {"a.test/shop", "echo x > " + dir + "a.test/shop/@/uploads/of-shop", true}, {"a.test", "echo x > " + dir + "a.test/shop/@/uploads/of-shop", false},
	} {
		if can := system.can(t, test.site, test.command); can != test.can {
			t.Errorf("with a user each, %s: %s: %v; expected %v", test.site, test.command, can, test.can)
		}
	}

	if answer := system.act(t, token, "cfgK?s=a.test&d=shop&a=a-long-password&b=Admin"); !strings.HasPrefix(answer, "Password saved. ") || !strings.Contains(answer, "DenyUsers tb-*") {
		t.Errorf("a password: %q", answer)
	}
	if users := usersInPanel(t, system.base, token, "a.test"); users[""] != "tb-renamed||0" || users["shop"] != "tb-shop||1" || !hasPassword(siteUser{Name: "tb-shop"}) {
		t.Errorf("with a password: %v", users)
	}
	if strings.Contains(system.out.String(), "a-long-password") {
		t.Error("the log has the password")
	}

	home, ofTheShop := system.run(t, "a.test/shop", `echo x > "$HOME/file"; echo "$HOME"`), system.startSleeping(t, "a.test/shop")
	if answer := system.act(t, token, "cfgU?s=a.test&d=shop&a=&b=Admin"); answer != "The subdomain uses the user of its site" {
		t.Errorf("again with that of its site: %q", answer)
	}
	if name, number := who("a.test/shop"); name != "tb-renamed" || number != ofA {
		t.Errorf("the subdomain runs as %s, %s", name, number)
	}
	if !endsSoon(ofTheShop) || !alive(pid) {
		t.Error("the scripts of the user that the subdomain had go on, or those of its site don't")
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("the home folder of the user that the subdomain had: %v %v", left, err)
	}
	if hasPassword(siteUser{Name: "tb-shop"}) {
		t.Error("the user that the subdomain had keeps its password")
	}
	if !system.can(t, "a.test", "cat "+dir+"a.test/shop/@/uploads/of-shop") || !system.can(t, "a.test/shop", "echo x > "+dir+"a.test/shop/@/uploads/of-shop") {
		t.Error("the site can't use what the user of its subdomain wrote")
	}

	// A deleted site leaves its account without a password, and a new one with its name has the same
	system.act(t, token, "cfgU?s=a.test&d=&a=&b=Admin")
	system.act(t, token, "cfgK?s=a.test&d=&a=a-long-password&b=Admin")
	if !hasPassword(siteUser{Name: first}) {
		t.Error("the user of the site has no password")
	}
	system.act(t, token, "delSite?s=a.test&d=&b=Admin")
	if hasPassword(siteUser{Name: first}) || !endsSoon(pid) {
		t.Error("the user of a deleted site keeps its password, or its scripts")
	}
	system.checkUsersLog(t)
}

func (system *rootSystem) checkUsersLog(t *testing.T) {
	t.Helper()
	if log := system.out.String(); strings.Contains(log, "level=ERROR") {
		t.Errorf("the log:\n%s", log)
	}
}

// With the default password, whoever is in the machine signs in, but not a script.
func TestDefaultPasswordFromAScript(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	system := startSites(t, `"a.test":{"":{{sh},"!":{"D":""}}}`, map[string]string{"a.test/@/index.html": ""})
	command := curl + " -s -H 'Host: localhost' -d u=Turbo -d p=Admin " + system.base + "/admin:"
	if answer := system.run(t, "a.test", command); strings.HasPrefix(answer, "ok") || answer == "" {
		t.Errorf("from a script: %q", answer)
	}
	if answer, err := exec.Command("sh", "-c", command).Output(); err != nil || !strings.HasPrefix(string(answer), "ok") {
		t.Errorf("from the machine: %q %v", answer, err)
	}
}

// However Turbo ends, no script goes on.
func TestScriptsEndWithTurbo(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	for what, end := range map[string]func(root, web int){
		"SIGKILL to the web process": func(_, web int) { syscall.Kill(web, syscall.SIGKILL) },
		"SIGTERM twice to root's one": func(root, _ int) {
			syscall.Kill(root, syscall.SIGTERM)
			time.Sleep(200 * time.Millisecond)
			syscall.Kill(root, syscall.SIGTERM)
		},
	} {
		system := startSites(t, `"a.test":{"":{{sh},"!":{"D":""}}}`, map[string]string{"a.test/@/index.html": ""})
		root := system.cmd.Process.Pid
		pid := system.startSleeping(t, "a.test")
		end(root, webProcessOf(t, root))
		if !system.endsWithin(10 * time.Second) {
			t.Errorf("%s: Turbo goes on", what)
		}
		if !endsSoon(pid) {
			t.Errorf("%s: a script goes on\n%s", what, system.out.String())
		}
	}
}

// testSiteUsers is a root process with users for the sites of a new sites directory.
func testSiteUsers(t *testing.T) (server *rootServer, dir string) {
	t.Helper()
	folder, _ := rootSites(t)
	dir = folder + "/"
	web := systemUser{name: strconv.Itoa(rootTestUser), uid: rootTestUser, gid: rootTestUser}
	server = &rootServer{web: web, users: reopenedUsers(t, nil, web), runs: map[uint64]*rootRun{}}
	if problem := server.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	return server, dir
}

func reopenedUsers(t *testing.T, before *siteUsers, web systemUser) *siteUsers {
	t.Helper()
	if before != nil {
		before.lock.Close()
		before.inside.Close()
	}
	users, err := openSiteUsers(web)
	if err != nil {
		t.Fatal(err)
	}
	return users
}

// makeOwned makes files and folders ("name/") of an account in a folder.
func makeOwned(folder string, number int, names ...string) {
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			os.MkdirAll(folder+name, 0755)
		} else {
			os.WriteFile(folder+name, nil, 0644)
		}
		os.Lchown(folder+strings.TrimSuffix(name, "/"), number, number)
	}
}

// The accounts of the sites: one each, made once, that of its site for a subdomain until it has its own name, and the
// same after a restart, also if the list is lost.
func TestAccountsOfSites(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	server, dir := testSiteUsers(t)
	users := server.users
	os.MkdirAll(dir+"a.test/@", 0755)
	os.MkdirAll(dir+"a.test/shop/@", 0755)
	os.MkdirAll(dir+"alone.test/shop/@", 0755)
	expect := func(site string, name string, number uint32, owner string) {
		t.Helper()
		account, of, err := server.userOf(site)
		if err != nil || name != "" && account.Name != name || number != 0 && account.ID != number || of != owner {
			t.Errorf("%s: %+v of %s, %v; expected %s %d of %s", site, account, of, err, name, number, owner)
			return
		}
		entry, err := user.LookupId(strconv.Itoa(int(account.ID)))
		if err != nil || entry.Username != account.Name || entry.HomeDir != users.home(owner) || entry.Gid != entry.Uid {
			t.Errorf("%s: the account %+v %v", site, entry, err)
		}
		if info, err := os.Stat(users.home(owner)); err != nil || info.Mode().Perm() != 0700 || ownerNumbers(users.home(owner)) != fmt.Sprintf("%d:%d", account.ID, account.ID) {
			t.Errorf("%s: its home folder: %v %v", site, info, err)
		}
	}
	ofA := users.defaultName("a.test")
	expect("a.test", ofA, 65536, "a.test")
	expect("a.test/shop", ofA, 65536, "a.test")
	expect("alone.test/shop", users.defaultName("alone.test/shop"), 65537, "alone.test/shop")

	for _, name := range []string{"root", "turbo", "tb-", "tb-A", "tb-a b", "tb-a:b", "tb-" + strings.Repeat("a", 18), "-tb-a"} {
		if err := users.rename("a.test", dir, name); err == nil {
			t.Errorf("%q is taken as a name", name)
		}
	}
	rename := func(site string, name string) {
		t.Helper()
		if err := users.rename(site, dir, name); err != nil {
			t.Fatalf("%s: %q: %v", site, name, err)
		}
	}
	rename("a.test", "tb-a")
	expect("a.test", "tb-a", 65536, "a.test")
	expect("a.test/shop", "tb-a", 65536, "a.test")
	if err := users.rename("alone.test/shop", dir, "tb-a"); !errors.Is(err, errUserNameTaken) {
		t.Errorf("a name that another one has: %v", err)
	}
	rename("a.test/shop", "tb-shop")
	expect("a.test/shop", "tb-shop", 65538, "a.test/shop")
	rename("a.test/shop", "")
	expect("a.test/shop", "tb-a", 65536, "a.test")
	rename("a.test/shop", "tb-shop-2")
	expect("a.test/shop", "tb-shop-2", 65538, "a.test/shop") // What it had left in its @ is still its own
	rename("a.test", "")
	expect("a.test", ofA, 65536, "a.test")

	shadow := func(name string) string {
		content, _ := os.ReadFile("/etc/shadow")
		_, rest, _ := strings.Cut("\n"+string(content), "\n"+name+":")
		hash, _, _ := strings.Cut(rest, ":")
		entry, _ := os.ReadFile("/etc/passwd")
		_, line, _ := strings.Cut("\n"+string(entry), "\n"+name+":")
		line, _, _ = strings.Cut(line, "\n")
		return hash[:min(len(hash), 1)] + " " + filepath.Base(line)
	}
	if got := shadow(ofA); got != "! nologin" {
		t.Errorf("a new account: %s", got)
	}
	if err := users.setPassword("a.test", dir, "short"); err == nil {
		t.Error("a short password is taken")
	}
	if err := users.setPassword("a.test", dir, "a-long-password\nroot:x"); err == nil {
		t.Error("a password with a line break is taken")
	}
	if err := users.setPassword("a.test", dir, "A-long-Password-1"); err != nil || shadow(ofA) != "$ bash" {
		t.Errorf("with a password: %v %s", err, shadow(ofA))
	}
	if err := users.setPassword("a.test", dir, ""); err != nil || shadow(ofA) != "! nologin" {
		t.Errorf("without it again: %v %s", err, shadow(ofA))
	}
	if _, err := openSiteUsers(server.web); err == nil || !strings.Contains(err.Error(), "another Turbo is using it") {
		t.Errorf("a second Turbo with the same folder: %v", err)
	}

	for what, change := range map[string]func(){
		"the same list":       func() {},
		"without the list":    func() { os.Remove(users.data + "/" + usersFileName) },
		"a list half written": func() { os.WriteFile(users.data+"/"+usersFileName, []byte(`{"v":1,"users":{"a`), 0600) },
		"an account missing":  func() { exec.Command("/usr/sbin/userdel", ofA).Run() },
		"a list with nonsense": func() {
			os.WriteFile(users.data+"/"+usersFileName, []byte(`{"v":1,"users":{"../x":{"name":"root","id":0},"a.test":{"name":"root","id":0}}}`), 0600)
		},
		"renamed by the system": func() { exec.Command("/usr/sbin/usermod", "--login", "someone", "tb-shop-2").Run() },
	} {
		change()
		server.users = reopenedUsers(t, server.users, server.web)
		users = server.users
		name := "tb-shop-2"
		if entry, err := user.LookupId("65538"); err == nil {
			name = entry.Username
		}
		t.Log(what, name)
		expect("a.test", ofA, 65536, "a.test")
		expect("a.test/shop", name, 65538, "a.test/shop")
		expect("alone.test/shop", users.defaultName("alone.test/shop"), 65537, "alone.test/shop")
	}
	exec.Command("/usr/sbin/userdel", ofA).Run()
	exec.Command("/usr/sbin/useradd", "--uid", "65536", "--no-create-home", "stranger").Run()
	server.users = reopenedUsers(t, server.users, server.web)
	if account, _, err := server.userOf("a.test"); err == nil {
		t.Errorf("with its number taken by another account, a.test runs as %+v", account)
	}
}

// What give, take and the panel's deletions change of an @, and what they leave.
func TestGiveSite(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	server, dir := testSiteUsers(t)
	public := dir + "a.test/@"
	makeOwned(dir, rootTestUser, "a.test/", "a.test/@/", "a.test/@/index.html", "a.test/@/uploads/", "a.test/@/uploads/file", "a.test/@/uploads/deep/", "a.test/@/uploads/deep/file", "a.test/@/other/", "a.test/@/other/file", "b.test/", "b.test/@/", "b.test/@/file")
	account, _, err := server.userOf("a.test")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := server.userOf("b.test")
	if err != nil {
		t.Fatal(err)
	}
	makeOwned(public+"/", 54322, "uploads/foreign")
	makeOwned(public+"/", int(other.ID), "uploads/of-b", "other/of-b")
	os.WriteFile(filepath.Dir(filepath.Clean(dir))+"/outside", nil, 0644)
	os.Link(filepath.Dir(filepath.Clean(dir))+"/outside", public+"/uploads/hard")
	os.Lchown(public+"/uploads/hard", rootTestUser, rootTestUser)
	os.Symlink(dir+"b.test/@", public+"/linked")
	os.Lchown(public+"/linked", rootTestUser, rootTestUser)
	os.Symlink(dir+"b.test/@/file", public+"/uploads/link")

	request := rootRequest{Do: "give", Site: "a.test", Folder: public, Writable: []string{"linked", "missing", "uploads", "uploads/deep"}}
	answer, err := server.give(request)
	if err != nil || answer.Changed != 1 { // other/of-b
		t.Errorf("%+v %v", answer, err)
	}
	if _, known := server.users.given(public); known {
		t.Error("the permissions are taken as set, with something to do yet")
	}
	answer, err = server.give(request)
	if err != nil || answer.Changed != 0 || answer.Left != 4 { // linked, foreign, hard and the link of root
		t.Errorf("again: %+v %v", answer, err)
	}
	if writable, known := server.users.given(public); !known || writable != "linked,missing,uploads,uploads/deep" {
		t.Errorf("given: %q %v", writable, known)
	}
	web, its := fmt.Sprintf("%d:%d", rootTestUser, rootTestUser), fmt.Sprintf("%d:%d", account.ID, account.ID)
	check := func(when string, expected map[string]string) {
		t.Helper()
		for name, owner := range expected {
			if got := ownerNumbers(dir + name); got != owner {
				t.Errorf("%s: %s is of %s; expected %s", when, name, got, owner)
			}
		}
	}
	check("given", map[string]string{
		"a.test/@": fmt.Sprintf("%d:%d", rootTestUser, account.ID), "a.test/@/index.html": web, "a.test/@/uploads": its, "a.test/@/uploads/file": its, "a.test/@/uploads/deep/file": its, "a.test/@/uploads/of-b": its,
		"a.test/@/uploads/foreign": "54322:54322", "a.test/@/uploads/hard": web, "a.test/@/other/of-b": web, "a.test/@/linked": web, "b.test/@": web, "b.test/@/file": web,
	})
	for _, folder := range []string{"/etc", dir + "../outside", dir + "missing", filepath.Dir(filepath.Clean(dir)) + "/sites-not"} {
		if _, err := server.give(rootRequest{Do: "give", Site: "a.test", Folder: folder}); err == nil {
			t.Errorf("%s is given", folder)
		}
		if err := server.take(folder); err == nil {
			t.Errorf("%s is taken", folder)
		}
	}
	if err := server.take(dir + "a.test"); err != nil {
		t.Error(err)
	}
	check("taken", map[string]string{"a.test/@/uploads": web, "a.test/@/uploads/file": web, "a.test/@/uploads/deep/file": web, "a.test/@/uploads/foreign": "54322:54322"})
}

// The tasks with the account of a site: its old temporaries go, and what it runs ends, that of another one doesn't.
func TestSiteAccountTasks(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	server, _ := testSiteUsers(t)
	users := server.users
	account, _, err := server.userOf("a.test")
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := server.userOf("b.test")
	if err != nil {
		t.Fatal(err)
	}
	home, long := users.home("a.test")+"/", time.Now().Add(-temporariesAge-time.Hour)
	outside := t.TempDir() + "/outside"
	os.WriteFile(outside, nil, 0666)
	makeOwned(home, int(account.ID), "old", "new", "old-folder/", "old-folder/old", "mixed/", "mixed/old", "mixed/new")
	makeOwned(home, 0, "of-root")
	os.Symlink(outside, home+"link")
	for _, name := range []string{"old", "old-folder/old", "mixed/old", "old-folder", "mixed", "of-root"} {
		os.Chtimes(home+name, long, long)
	}
	os.Chtimes(outside, long, long)
	if err := server.accountTask(account, "a.test", "clean"); err != nil {
		t.Fatal(err)
	}
	var left []string
	filepath.WalkDir(home, func(path string, _ os.DirEntry, _ error) error {
		left = append(left, strings.TrimPrefix(path, home))
		return nil
	})
	if left = left[1:]; !slices.Equal(left, []string{"link", "mixed", "mixed/new", "new"}) {
		t.Errorf("left: %q", left)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("a file outside: %v", err)
	}
	running := map[uint32]*exec.Cmd{}
	for number, script := range map[uint32]string{account.ID: "while :; do kill -9 -1; done 2>/dev/null", other.ID: "exec sleep 60"} { // That of a.test ends all that it can, all the time
		command := exec.Command("sh", "-c", script)
		command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: number, Gid: number}}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		running[number] = command
	}
	time.Sleep(200 * time.Millisecond)
	if err := server.endSite("a.test"); err != nil {
		t.Error(err)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("the home folder of a deleted site has %v", entries)
	}
	if !endsSoon(running[account.ID].Process.Pid) || !alive(running[other.ID].Process.Pid) {
		t.Errorf("what a.test runs goes on: %v; what b.test does: %v", alive(running[account.ID].Process.Pid), alive(running[other.ID].Process.Pid))
	}
	for _, command := range running {
		command.Process.Kill()
		command.Wait()
	}
	number, free := strconv.Itoa(int(account.ID)), strconv.Itoa(int(users.last))
	for _, arguments := range [][]string{nil, {"end", number}, {"end", "0", free}, {"end", number, "0"}, {"end", number, "/home"}, {"end", "1000", free}, {"clean", number, "/"}, {"empty", "0", "/"}, {"other", number, free}} {
		if siteAccountTask(arguments) != 1 {
			t.Errorf("root does %q", arguments)
		}
	}
}

// forEveryone is a copy of a program that every user can run: go test makes its own in a folder that only root can enter.
func forEveryone(t *testing.T, program string) string {
	t.Helper()
	content, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	copied := folder + "/" + filepath.Base(program)
	if err := os.WriteFile(copied, content, 0755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(folder, 0755)
	os.Chmod(filepath.Dir(folder), 0755)
	return copied
}

// A script that changes its folders for links to another site, while their owners are set, gets nothing of it.
func TestLinksWhileGiving(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	server, dir := testSiteUsers(t)
	account, _, err := server.userOf("a.test")
	if err != nil {
		t.Fatal(err)
	}
	makeOwned(dir, rootTestUser, "a.test/", "a.test/@/", "b.test/", "b.test/@/", "b.test/@/folder/", "b.test/@/folder/file", "b.test/@/file")
	os.Chmod(dir+"b.test/@", 0755) // So that only the links are tried
	uploads := dir + "a.test/@/uploads/"
	makeOwned(uploads, int(account.ID), "", "one/", "one/folder/", "one/folder/file", "one/file", "two/", "two/folder/")
	os.Lchown(uploads, int(account.ID), int(account.ID))
	own, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program := forEveryone(t, own)
	var swapping []*exec.Cmd
	for _, folder := range []string{"one", "two", "one/folder"} {
		target := dir + "b.test/@"
		if strings.Contains(folder, "/") {
			target += "/folder"
		}
		command := exec.Command(program, "swap-links", uploads+folder, target)
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: account.ID, Gid: account.ID}}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		swapping = append(swapping, command)
	}
	rounds := 0
	for start := time.Now(); time.Since(start) < 4*time.Second; rounds++ {
		server.give(rootRequest{Do: "give", Site: "a.test", Folder: dir + "a.test/@", Writable: []string{"uploads", "uploads/one"}})
		server.take(dir + "a.test/@")
	}
	for _, command := range swapping {
		command.Process.Kill()
		command.Wait()
	}
	for _, name := range []string{"b.test/@", "b.test/@/folder", "b.test/@/folder/file", "b.test/@/file"} {
		if got, expected := ownerNumbers(dir+name), fmt.Sprintf("%d:%d", rootTestUser, rootTestUser); got != expected {
			t.Errorf("after %d rounds, %s is of %s", rounds, name, got)
		}
	}
	t.Logf("%d rounds", rounds)
	if rounds < 100 {
		t.Errorf("only %d rounds: the test proves little", rounds)
	}
}

// The workers of dx have the user of their site, and one never serves two; permissions changed by hand are set again
// before a script runs; and the sites of another directory have their users too.
func TestWorkersAndDirectoriesWithUsers(t *testing.T) {
	if inOwnSystem(t) {
		return
	}
	worker := forEveryone(t, toolPath("dxecho"))
	dx := `"?":{"dx":"dx>` + worker + `"}`
	system := startSites(t, `"a.test":{"":{`+dx+`,"!":{"D":""}},"shop":{`+dx+`}},"b.test":{"":{{sh},"!":{"D":"data"}}},"c.test":{"":{`+dx+`,"!":{"D":""}}}`,
		map[string]string{"a.test/@/x.dx": "", "a.test/shop/@/x.dx": "", "b.test/@/data/file": "", "c.test/@/x.dx": ""})
	workerOf := func(host string) (pid int, uid string) {
		t.Helper()
		for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
			response, body, err := rawGet(system.base, host, "/x.dx?pid=1")
			if err == nil && response.StatusCode == 200 {
				_, rest, _ := strings.Cut(body, "PID=")
				line, _, _ := strings.Cut(rest, "\n")
				pid, _ := strconv.Atoi(strings.TrimSpace(line))
				uid, _, _ := strings.Cut(processStatus(t, pid, "Uid"), " ")
				return pid, uid
			}
			if err != nil || response.StatusCode != 503 || time.Since(start) > 10*time.Second {
				t.Fatalf("%s: %v %v %q\n%s", host, err, response, body, system.out.String())
			}
		}
	}
	pidOfA, ofA := workerOf("a.test")
	pidOfShop, ofShop := workerOf("shop.a.test")
	pidOfC, ofC := workerOf("c.test")
	if pidOfA != pidOfShop || ofA != ofShop || pidOfA == pidOfC || ofA == ofC || ofA == strconv.Itoa(rootTestUser) || ofC == strconv.Itoa(rootTestUser) {
		t.Errorf("workers: a.test %d of %s, its subdomain %d of %s, c.test %d of %s", pidOfA, ofA, pidOfShop, ofShop, pidOfC, ofC)
	}

	ofB := system.run(t, "b.test", "id -u")
	exec.Command("chown", "-R", fmt.Sprintf("%d:%d", rootTestUser, rootTestUser), system.dir).Run() // What one does after copying files
	exec.Command("chmod", "-R", "u=rwX,go=rX", system.dir+"b.test").Run()
	if again := system.run(t, "b.test", "id -u; echo x > "+system.dir+"b.test/@/data/file && echo written"); again != ofB+"\nwritten" {
		t.Errorf("after a chown -R, b.test runs as %q; it was %s", again, ofB)
	}
	if info, err := os.Stat(system.dir + "b.test/@"); err != nil || info.Mode().Perm() != 0750 {
		t.Errorf("after it, its @: %v %v", info, err)
	}

	token := login(t, system.base)
	next := filepath.Dir(filepath.Clean(system.dir)) + "/next/"
	config, _ := os.ReadFile(system.dir + "turbo.config")
	makeOwned(next, 54322, "", "b.test/", "b.test/@/", "b.test/@/data/", "localhost/", "localhost/@/")
	os.Chown(next, 54322, 54322)
	os.WriteFile(next+"turbo.config", config, 0600)
	exec.Command("chmod", "-R", "a+rwX", next).Run()
	action := "setM?b=Admin&a=" + strings.TrimSuffix(next, "/")
	if code, body, err := post(system.base, "/admin:inside:"+action, token); err != nil || code != 400 || !strings.Contains(body, "belongs to someone else") {
		t.Errorf("a sites directory of someone else: %d %q %v", code, body, err)
	}
	if user := system.run(t, "b.test", "id -u"); user != ofB {
		t.Errorf("once it is refused, b.test runs as %s", user)
	}
	exec.Command("chown", "-R", fmt.Sprintf("%d:%d", rootTestUser, rootTestUser), next).Run()
	exec.Command("chmod", "-R", "go-w", next).Run()
	system.act(t, token, action)
	system.dir = next
	if user := system.run(t, "b.test", "id -u; pwd -P >/dev/null; echo x > "+next+"b.test/@/data/file && echo written"); user != ofB+"\nwritten" {
		t.Errorf("in another sites directory, b.test runs as %q; it was %s\n%s", user, ofB, system.out.String())
	}
	if system.can(t, "b.test", "cat "+next+"turbo.config") || system.can(t, "b.test", "ls "+next) {
		t.Error("in another sites directory, b.test reads what is Turbo's")
	}
	if log := system.out.String(); strings.Contains(log, "level=ERROR") {
		t.Errorf("the log:\n%s", log)
	}
}
