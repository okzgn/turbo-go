//go:build windows

package server

// The tests that need an administrator make accounts in the system, with a password that nobody knows, and delete them.
// They only run with TURBO_TEST_ADMINISTRATOR=1, from a program started as administrator. All that they make is in a
// folder of their own, but for the accounts, their rights, a service, and the source of its events.

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const administratorVariable = "TURBO_TEST_ADMINISTRATOR"

func needsAdministrator(t *testing.T) {
	t.Helper()
	if os.Getenv(administratorVariable) == "" || !isAdministrator() {
		t.Skip("needs an administrator, and " + administratorVariable + "=1: it makes accounts in the system, and deletes them")
	}
	enablePrivileges("SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeDebugPrivilege")
}

// administratorFolder is a folder for the Turbos of a test, with "/". Their accounts are deleted with it.
func administratorFolder(t *testing.T) string {
	t.Helper()
	needsAdministrator(t)
	folder, err := os.MkdirTemp("", "turbo-administrator-test")
	if err != nil {
		t.Fatal(err)
	}
	if folder, err = realFolder(folder); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, account := range accountsIn(folder) {
			if err := deleteAccount(account.name); err != nil {
				t.Errorf("the account %s is left: %v", account.name, err)
			}
		}
		if handle, err := openFolderPath(filepath.FromSlash(folder), accessReadControl|fileListFolder); err == nil { // Something may be closed to the administrators too
			if list, err := handleAccess(handle); err == nil {
				(&accessWalk{}).inside(handle, list, "")
			}
			syscall.CloseHandle(handle)
		}
		for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
			err := os.RemoveAll(folder)
			if err == nil {
				break
			}
			if time.Since(start) > 5*time.Second {
				t.Errorf("the folder of the test is left: %v", err)
				break
			}
		}
	})
	return folder + "/"
}

// accountsIn are the accounts of the system whose home folders are in a folder.
func accountsIn(folder string) (found []localAccount) {
	var buffer *byte
	var read, total uint32
	var resume uintptr
	procNetUserEnum.Call(0, 3, 2, uintptr(unsafe.Pointer(&buffer)), 0xffffffff, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buffer == nil {
		return nil
	}
	defer syscall.NetApiBufferFree(buffer)
	for _, info := range unsafe.Slice((*userInfo3)(unsafe.Pointer(buffer)), read) {
		if account := readLocalAccount(&info); strings.HasPrefix(strings.ToLower(filepath.ToSlash(account.home)), strings.ToLower(putSlash(folder))) {
			found = append(found, account)
		}
	}
	return found
}

func deleteAccount(name string) error {
	id, err := accountID(name)
	if err != nil {
		return err
	}
	endProcessesOf(id)
	err = errors.Join(setAccountRights(id, nil, []string{denyLocalLogon, denyRemoteLogon}), hideAccount(name, false))
	if code, _, _ := lazySystemProc("netapi32.dll", "NetUserDel").Call(0, uintptr(unsafe.Pointer(utf16Text(name)))); code != 0 {
		return errors.Join(err, syscall.Errno(code))
	}
	return err
}

// logon starts a session with a password: 2, a local one, or 3, from the network.
func logon(name string, password string, kind uintptr) error {
	var session syscall.Handle
	ok, _, err := procLogonUser.Call(uintptr(unsafe.Pointer(utf16Text(name))), uintptr(unsafe.Pointer(utf16Text("."))), uintptr(unsafe.Pointer(utf16Text(password))), kind, 0, uintptr(unsafe.Pointer(&session)))
	if ok == 0 {
		return err
	}
	return syscall.CloseHandle(session)
}

// administratorSystem is a Turbo started as administrator, whose sites have scripts of cgiecho.
type administratorSystem struct {
	*turboProcess
	folder string // That of the test
	dir    string // The sites directory, with its final slash
	data   string
}

// prepareSites makes the files of some sites, "<folder>/@/<path>" to their content, and a turbo.config, where {cgi} is
// the program that runs their scripts, in a folder next to them.
func prepareSites(t *testing.T, config string, files map[string]string) *administratorSystem {
	t.Helper()
	folder := administratorFolder(t)
	system := &administratorSystem{folder: folder, dir: folder + "sites/", data: folder + "data"}
	for name, content := range files {
		os.MkdirAll(filepath.Dir(system.dir+name), 0700)
		os.WriteFile(system.dir+name, []byte(content), 0600)
	}
	for _, tool := range []string{"cgiecho", "dxecho"} {
		program, err := os.ReadFile(toolPath(tool))
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(system.dir+"tools", 0700)
		os.WriteFile(system.dir+"tools/"+tool+".exe", program, 0700)
	}
	os.MkdirAll(system.dir+"localhost/@", 0700)
	config = `".":{"MHB":"20480"},` + strings.NewReplacer("{cgi}", `"?":{"cgi":"`+system.dir+`tools/cgiecho.exe"}`, "{dx}", `"?":{"dx":"dx>`+system.dir+`tools/dxecho.exe"}`).Replace(config)
	os.WriteFile(system.dir+configFileName, []byte(`{"^":{"v":"2"},`+config+`}`), 0600)
	return system
}

// start starts Turbo in the sites directory and waits until it answers.
func (system *administratorSystem) start(t *testing.T, environment ...string) *administratorSystem {
	t.Helper()
	address := "127.0.0.1:" + freePort(t)
	p := &turboProcess{cmd: exec.Command(builtTurbo(t)), base: "http://" + address, out: &syncBuffer{}, done: make(chan error, 1)}
	p.cmd.Dir = system.dir
	p.cmd.Env = append(append(testEnviron(), "TURBO_HTTP_ADDR="+address, "TURBO_HTTPS_ADDR=127.0.0.1:"+freePort(t), "STATE_DIRECTORY="+system.data, withoutIsolationVariable+"="), environment...)
	p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
	p.cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.done <- p.cmd.Wait() }()
	t.Cleanup(p.stop)
	system.turboProcess = p
	for start := time.Now(); time.Since(start) < 30*time.Second; time.Sleep(50 * time.Millisecond) {
		if _, ended := p.exited(); ended {
			return system
		}
		if response, err := (&http.Client{Timeout: time.Second}).Get(p.base + "/"); err == nil {
			response.Body.Close()
			return system
		}
	}
	t.Fatalf("Turbo doesn't answer\n%s", p.out.String())
	return nil
}

func (p *turboProcess) endsWithin(wait time.Duration) bool {
	for start := time.Now(); time.Since(start) < wait; time.Sleep(20 * time.Millisecond) {
		if _, ended := p.exited(); ended {
			return true
		}
	}
	return false
}

// run asks a site, "a.test" or "a.test/shop", for its script x.cgi, and returns what it writes.
func (system *administratorSystem) run(t *testing.T, site string, query url.Values) string {
	t.Helper()
	if !fileExists(system.dir + site + "/@/x.cgi") {
		os.WriteFile(system.dir+site+"/@/x.cgi", nil, 0600)
	}
	return scriptAnswer(t, system.base, hostOf(site), "/x.cgi?"+query.Encode(), system.out)
}

// try has a script of a site try something with a file, and says whether it can.
func (system *administratorSystem) try(t *testing.T, site string, what string) (can bool, why string) {
	t.Helper()
	answer := system.run(t, site, url.Values{"try": {what}})
	_, answer, found := strings.Cut(answer, "TRY "+what+": ")
	if answer, _, _ = strings.Cut(answer, "\n"); !found {
		t.Fatalf("%s: %s: nothing\n%s", site, what, system.out.String())
	}
	return answer == "ok", answer
}

// variable is one that the scripts of a site have.
func (system *administratorSystem) variable(t *testing.T, site string, name string) string {
	t.Helper()
	_, value, _ := strings.Cut(system.run(t, site, url.Values{"env": {name}}), "\n"+name+"=")
	value, _, _ = strings.Cut(value, "\n")
	return value
}

// output is that of a program that a script runs.
func (system *administratorSystem) output(t *testing.T, site string, order ...string) string {
	t.Helper()
	_, output, _ := strings.Cut(system.run(t, site, url.Values{"run": order}), "\nRUN ")
	output, _, _ = strings.Cut(output, "\nENV_NAMES=")
	return output
}

// ofWindows is the path of a program of Windows. Git has others with the same names, which the PATH may have first.
func ofWindows(program string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", program)
}

func (system *administratorSystem) act(t *testing.T, token string, action string) string {
	t.Helper()
	code, body, err := postWithin(30*time.Second, system.base, "/admin:inside:"+action, token)
	if err != nil || code != 200 {
		t.Fatalf("%s: %d %q %v\n%s", action, code, body, err, system.out.String())
	}
	return body
}

// processesOf are the processes of an account.
func processesOf(t *testing.T, id securityID) (numbers []uint32) {
	t.Helper()
	owners, err := processOwners()
	if err != nil {
		t.Fatal(err)
	}
	for number, owner := range owners {
		if owner == id {
			numbers = append(numbers, number)
		}
	}
	return numbers
}

// accountOf is the account that Turbo made for a site, or for the web process with "".
func (system *administratorSystem) accountOf(t *testing.T, site string) (name string, id securityID) {
	t.Helper()
	comment := siteUserComment + site
	if site == "" {
		comment = webAccountComment
	}
	for _, account := range accountsIn(system.folder) {
		if account.comment == comment {
			id, err := accountID(account.name)
			if err != nil {
				t.Fatal(err)
			}
			return account.name, id
		}
	}
	t.Fatalf("there is no account for %q\n%s", site, system.out.String())
	return
}

func (system *administratorSystem) webProcess(t *testing.T) uint32 {
	t.Helper()
	_, id := system.accountOf(t, "")
	var found []uint32
	for _, number := range processesOf(t, id) { // Without its console, invisible, which is a process of Windows
		if strings.HasPrefix(strings.ToLower(filepath.Base(programOf(number))), "turbo") {
			found = append(found, number)
		}
	}
	if len(found) != 1 {
		t.Fatalf("the web processes: %v\n%s", found, system.out.String())
	}
	return found[0]
}

// killProcess ends a process as the task manager does: an administrator can, whoever it is of.
func killProcess(t *testing.T, number uint32) {
	t.Helper()
	process, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, number)
	if err == nil {
		err = syscall.TerminateProcess(process, 1)
		syscall.CloseHandle(process)
	}
	if err != nil {
		t.Fatalf("the process %d can't be ended: %v", number, err)
	}
}

// programOf is the path of the program of a process, "" if it has ended.
func programOf(number uint32) string {
	const queryLimited = 0x1000
	process, err := syscall.OpenProcess(queryLimited, false, number)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(process)
	path := make([]uint16, 1024)
	size := uint32(len(path))
	lazySystemProc("kernel32.dll", "QueryFullProcessImageNameW").Call(uintptr(process), 0, uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&size)))
	return syscall.UTF16ToString(path)
}

func (system *administratorSystem) checkLog(t *testing.T) {
	t.Helper()
	if log := system.out.String(); strings.Contains(log, "level=ERROR") {
		t.Errorf("the log:\n%s", log)
	}
}

// ---------------------------------------------------------------- Tests

// Each site has a user of its own, that of its subdomains too, which reads its site and no other one, writes only where
// it may, and reaches nothing of Turbo's.
func TestAdministratorSitesAreIsolated(t *testing.T) {
	system := prepareSites(t, `"a.test":{"":{{cgi},"!":{"D":"uploads"}},"shop":{{cgi},"!":{"D":""}}},"b.test":{"":{{cgi},"!":{"D":""}}},"old.test":{"":{{cgi}}}`, map[string]string{
		"a.test/@/secret": "of a", "a.test/@/uploads/before": "", "a.test/@/uploads/deep/before": "", "a.test/shop/@/secret": "of the shop", "b.test/@/secret": "of b", "old.test/@/secret": "of old", "old.test/@/folder/file": "", "a.test/privkey.pem": "a key",
	}).start(t, "PATH="+os.Getenv("PATH")+strings.Repeat(`;C:\nothing`, 1400))
	dir := system.dir
	names := map[string]string{}
	for _, site := range []string{"a.test", "a.test/shop", "b.test", "old.test"} {
		output := system.output(t, site, ofWindows("whoami.exe"))
		if _, names[site], _ = strings.Cut(strings.TrimSpace(output), `\`); !strings.HasPrefix(output, "<nil>") || !strings.HasPrefix(names[site], siteUserPrefix) || len(names[site]) > 20 {
			t.Fatalf("%s runs as %q\n%s", site, output, system.out.String())
		}
	}
	if names["a.test"] != names["a.test/shop"] || names["a.test"] == names["b.test"] || names["b.test"] == names["old.test"] || names["a.test"] == names["old.test"] {
		t.Errorf("users: %v", names)
	}
	rights := system.output(t, "a.test", ofWindows("whoami.exe"), "/priv") // Their names are the same in every language; the titles aren't
	if found := regexp.MustCompile(`\bSe\w+Privilege\b`).FindAllString(rights, -1); !slices.Equal(found, []string{"SeChangeNotifyPrivilege"}) {
		t.Errorf("the rights of a script:\n%s", rights)
	}
	web, root := system.webProcess(t), system.cmd.Process.Pid
	webName, _ := system.accountOf(t, "")
	home := filepath.ToSlash(system.variable(t, "a.test", "TMP"))
	if !strings.HasPrefix(home, system.data+"/"+siteUserPrefix) || filepath.ToSlash(system.variable(t, "a.test", "USERPROFILE")) != home {
		t.Errorf("the home folder: %s", home)
	}
	for _, test := range []struct {
		site, what string
		can        bool
	}{
		{"a.test", "read|" + dir + "a.test/@/secret", true}, {"a.test", "read|" + dir + "a.test/shop/@/secret", true}, {"a.test/shop", "read|" + dir + "a.test/@/secret", true}, {"a.test", "list|" + dir + "a.test/@", true},
		{"a.test", "write|" + dir + "a.test/@/uploads/new", true}, {"a.test", "write|" + dir + "a.test/@/uploads/deep/before", true}, {"a.test", "folder|" + dir + "a.test/@/uploads/folder", true}, {"a.test", "write|" + dir + "a.test/@/uploads/folder/file", true},
		{"a.test", "rename|" + dir + "a.test/@/uploads/before|" + dir + "a.test/@/uploads/renamed", true}, {"a.test", "remove|" + dir + "a.test/@/uploads/renamed", true},
		{"a.test", "permissions|" + dir + "a.test/@/uploads/new", false}, {"a.test", "close|" + dir + "a.test/@/uploads/new", false},
		{"a.test", "write|" + dir + "a.test/@/new", false}, {"a.test", "write|" + dir + "a.test/@/secret", false}, {"a.test", "rename|" + dir + "a.test/@/secret|" + dir + "a.test/@/uploads/moved", false}, {"a.test", "remove|" + dir + "a.test/@/secret", false},
		{"a.test", "rename|" + dir + "a.test/@/uploads|" + dir + "a.test/@/moved", false}, {"a.test", "permissions|" + dir + "a.test/@", false}, {"a.test", "hardlink|" + dir + "a.test/@/secret|" + dir + "a.test/@/uploads/hard", false},
		{"a.test", "write|" + dir + "a.test/shop/@/new", false}, {"b.test", "write|" + dir + "b.test/@/new", false},
		{"old.test", "write|" + dir + "old.test/@/new", true}, {"old.test", "write|" + dir + "old.test/@/folder/file", true}, {"old.test", "remove|" + dir + "old.test/@/secret", true},
		{"a.test", "read|" + dir + "b.test/@/secret", false}, {"a.test", "list|" + dir + "b.test/@", false}, {"a.test", "list|" + dir + "b.test", false}, {"b.test", "read|" + dir + "a.test/@/uploads/new", false},
		{"b.test", "write|" + dir + "a.test/@/uploads/of-b", false}, {"b.test", "list|" + dir + "old.test/@", false}, {"a.test", "read|" + dir + "a.test/privkey.pem", false},
		{"a.test", "list|" + dir, false}, {"a.test", "read|" + dir + "turbo.config", false}, {"a.test", "write|" + dir + "a.test/new", false}, {"a.test", "folder|" + dir + "new.test", false}, {"a.test", "write|" + dir + "tools/cgiecho.exe", false},
		{"a.test", fmt.Sprintf("kill|%d", web), false}, {"a.test", fmt.Sprintf("kill|%d", root), false},
		{"a.test", "write|" + home + "/temporary", true}, {"b.test", "read|" + home + "/temporary", false}, {"b.test", "list|" + home, false},
		{"a.test", "list|" + system.data, false}, {"a.test", "read|" + system.data + "/users.json", false}, {"a.test", "write|" + system.data + "/new", false}, {"a.test", "list|" + system.data + "/web", false}, {"a.test", "list|" + system.data + "/certificates", false},
		{"a.test", "junction|" + filepath.FromSlash(dir+"a.test/@/uploads/other") + "|" + filepath.FromSlash(dir+"b.test/@"), true}, {"a.test", "junction|" + filepath.FromSlash(dir+"a.test/@/uploads/all") + "|" + filepath.FromSlash(dir), true},
	} {
		if can, why := system.try(t, test.site, test.what); can != test.can {
			t.Errorf("%s: %s: %v (%s); expected %v", test.site, test.what, can, why, test.can)
		}
	}
	for path, expected := range map[string]string{"/uploads/new": "x", "/secret": "of a", "/uploads/other/secret": "", "/uploads/all/turbo.config": ""} { // What a script links from elsewhere isn't served
		response, body, err := rawGet(system.base, "a.test", path)
		if err != nil || (expected != "") != (response.StatusCode == 200) || expected != "" && body != expected || strings.Contains(body, "of b") || strings.Contains(body, `"^"`) {
			t.Errorf("%s: %v %v %q", path, err, response, body)
		}
	}
	request, _ := http.NewRequest("GET", system.base+"/x.cgi", nil) // With that PATH, variables too long for the function that starts a program with an account
	request.Host = "a.test"
	request.Header.Set("Cookie", strings.Repeat("c", 18_000))
	if response, err := http.DefaultClient.Do(request); err != nil || response.StatusCode != 200 {
		t.Errorf("a script with long variables: %v %v", response, err)
	} else {
		var body bytes.Buffer
		body.ReadFrom(response.Body)
		response.Body.Close()
		if !strings.Contains(body.String(), "HTTP_COOKIE="+strings.Repeat("c", 18_000)+"\n") {
			t.Errorf("a script with long variables: %.300s", body.String())
		}
	}

	// With the default password, whoever is in the machine signs in, but not a script
	curl := []string{ofWindows("curl.exe"), "-s", "-H", "Host: localhost", "-F", "u=Turbo", "-F", "p=Admin", system.base + "/admin:"}
	if output := system.output(t, "a.test", curl...); !strings.HasPrefix(output, "<nil>: ") || strings.HasPrefix(output, "<nil>: ok") {
		t.Errorf("signing in from a script: %q", output)
	}
	if output, err := exec.Command(curl[0], curl[1:]...).Output(); err != nil || !strings.HasPrefix(string(output), "ok") {
		t.Errorf("signing in from the machine: %q %v", output, err)
	}
	if err := logon(names["a.test"], "", 2); err == nil {
		t.Error("the account of a site starts a session without a password")
	}
	if output := system.output(t, "a.test", ofWindows("cscript.exe"), "//?"); !strings.HasPrefix(output, "<nil>") { // It needs a desktop, as php-cgi does
		t.Errorf("a program that needs a desktop: %q", output)
	}
	log := system.out.String()
	if !strings.Contains(log, "Per-user isolation of sites and subdomains") || !strings.Contains(log, "user="+webName) || !strings.Contains(log, "it runs a copy") {
		t.Errorf("the log:\n%s", log)
	}
	system.checkLog(t)
}

// What the panel does with the sites leaves them with their users: an upload, with what the scripts had written before,
// a new site, the folders in which one can write, a certificate, and one that is deleted, whose scripts end.
func TestAdministratorPanel(t *testing.T) {
	system := prepareSites(t, `"a.test":{"":{{cgi},"!":{"D":"uploads","E":"a@b.co"}}},"b.test":{"":{{cgi},"!":{"D":""}}},"c.test":{"":{"?":{"cgi":"{folder}away/cgiecho.exe"},"!":{"D":""}}}`, map[string]string{"a.test/@/uploads/before": "", "b.test/@/data/file": "", "c.test/@/file": ""})
	config, _ := os.ReadFile(system.dir + configFileName)
	os.WriteFile(system.dir+configFileName, []byte(strings.ReplaceAll(string(config), "{folder}", system.folder)), 0600)
	program, _ := os.ReadFile(toolPath("cgiecho"))
	os.Mkdir(system.folder+"away", 0700)
	os.WriteFile(system.folder+"away/cgiecho.exe", program, 0700)
	certbot, _ := os.ReadFile(toolPath("certbot"))
	os.Mkdir(system.folder+"bin", 0700)
	os.WriteFile(system.folder+"bin/certbot.exe", certbot, 0700)
	system.start(t, "PATH="+filepath.FromSlash(system.folder+"bin")+";"+os.Getenv("PATH"), "FAKE_CERTBOT_MODE=ok")
	dir, token := system.dir, login(t, system.base)

	for _, what := range []string{"folder|" + dir + "a.test/@/uploads/closed", "write|" + dir + "a.test/@/uploads/closed/file"} {
		if can, why := system.try(t, "a.test", what); !can {
			t.Fatalf("%s: %s", what, why)
		}
	}
	name, id := system.accountOf(t, "a.test")
	system.uploadTo(t, token, "a.test", [][2]string{{"site/index.html", "new"}, {"site/folder/page.html", "page"}, {"site/x.cgi", ""}})
	if entries, _ := os.ReadDir(dir + "a.test"); len(entries) != 1 {
		t.Errorf("the upload leaves %v", entries)
	}
	if can, _ := system.try(t, "a.test", "write|"+dir+"a.test/@/index.html"); can {
		t.Error("after an upload, a script writes where it can't")
	}
	if can, why := system.try(t, "a.test", "write|"+dir+"a.test/@/uploads/new"); !can {
		t.Errorf("after an upload, a script can't write where it may: %s", why)
	}
	if response, body, err := rawGet(system.base, "a.test", "/folder/page.html"); err != nil || response.StatusCode != 200 || body != "page" {
		t.Errorf("a file of the upload: %v %v %q", err, response, body)
	}

	if can, _ := system.try(t, "b.test", "write|"+dir+"b.test/@/data/file"); can {
		t.Error("b.test writes before it may")
	}
	if answer := system.act(t, token, "cfgD?s=b.test&d=&a=data&b=Admin"); answer != "Writable folders saved" {
		t.Errorf("cfgD: %q", answer)
	}
	if can, why := system.try(t, "b.test", "write|"+dir+"b.test/@/data/file"); !can {
		t.Errorf("b.test can't write in its folder: %s", why)
	}
	system.act(t, token, "cfgD?s=b.test&d=&a=&b=Admin")
	if can, _ := system.try(t, "b.test", "write|"+dir+"b.test/@/data/new"); can {
		t.Error("b.test still writes once it may not")
	}

	// A program in a closed folder: the log says how to let the web process look at it, and the users of the sites run it
	os.WriteFile(dir+"c.test/@/x.cgi", nil, 0600)
	orderAfter := func(what string) (order string) {
		t.Helper()
		for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
			if response, body, err := rawGet(system.base, "c.test", "/x.cgi"); err != nil || response.StatusCode == 200 {
				t.Errorf("a program that a site can't run: %v %v %q", err, response, body)
			}
			_, log, found := strings.Cut(strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(system.out.String()), what)
			if order = regexp.MustCompile(`icacls "[^"]*\\away" /grant "[^"]+"`).FindString(log); found && order != "" {
				return order
			}
			if time.Since(start) > 10*time.Second {
				t.Fatalf("the log doesn't say how to let the sites run a program (%q):\n%s", what, system.out.String())
			}
		}
	}
	orderAfter("can't look at the executable")
	webName, _ := system.accountOf(t, "")
	if output, err := exec.Command("icacls", filepath.FromSlash(system.folder+"away"), "/grant", webName+":(OI)(CI)RX").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	order := orderAfter("the user of the site, " + siteUserPrefix)
	command := exec.Command("cmd")
	command.SysProcAttr = &syscall.SysProcAttr{CmdLine: `/c "` + order + `"`}
	if output, err := command.CombinedOutput(); err != nil {
		t.Errorf("%s: %v %s", order, err, output)
	}
	if output := system.output(t, "c.test", ofWindows("whoami.exe")); !strings.Contains(output, siteUserPrefix) {
		t.Errorf("once it can run it: %q", output)
	}

	// A certificate: Certbot is run by the administrator process, and its key isn't of the scripts
	if code, body, err := postWithin(30*time.Second, system.base, "/admin:inside:cfgC?s=a.test&d=&a=1", token); err != nil || code != 202 {
		t.Errorf("a certificate: %d %q %v", code, body, err)
	}
	for start := time.Now(); !fileExists(dir + "a.test/" + keyFileName); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("there is no certificate\n%s", system.out.String())
		}
	}
	if can, _ := system.try(t, "a.test", "read|"+dir+"a.test/"+keyFileName); can {
		t.Error("a script reads the key of its certificate")
	}
	if dirExists(dir+certificatesDirName) || !dirExists(system.data+"/"+issuedName+"/a.test") {
		t.Error("Certbot's folder isn't in the data folder")
	}

	if answer := system.act(t, token, "addSite?s=new.test"); strings.Contains(answer, "scripts") {
		t.Errorf("a new site: %q", answer)
	}
	_, ofNew := system.accountOf(t, "new.test")
	if list := accessOf(t, filepath.FromSlash(dir+"new.test/@")); !list.can(ofNew, accessRead) || list.can(ofNew, 0x2) || list.can(id, 0x1) {
		t.Errorf("the @ of a new site:\n%s", show(list.entries))
	}

	go rawGet(system.base, "a.test", "/x.cgi?early=1&sleep=60000&child=60000")
	for start := time.Now(); len(processesOf(t, id)) < 2; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("the script doesn't start\n%s", system.out.String())
		}
	}
	home := system.data + "/" + name
	system.act(t, token, "delSite?s=a.test&d=&b=Admin")
	if left := processesOf(t, id); len(left) != 0 {
		t.Errorf("scripts of a deleted site go on: %v", left)
	}
	if pathExists(dir + "a.test") {
		t.Error("the folder of the deleted site is there")
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("the home folder of a deleted site: %v %v", left, err)
	}
	if leftovers, _ := filepath.Glob(dir + deletedFolderMark + "*"); len(leftovers) != 0 {
		t.Errorf("left: %v", leftovers)
	}
}

func (system *administratorSystem) uploadTo(t *testing.T, token string, domain string, files [][2]string) {
	t.Helper()
	status, answer := uploadForm(t, system.base, "/admin:inside:hardUpload?s="+domain+"&d=", token, files)
	if status != 200 {
		t.Fatalf("the upload: %d %s\n%s", status, answer, system.out.String())
	}
}

// The user of a site changes from the panel: its name, its password, and a subdomain that goes from that of its site to
// one of its own and back, which keeps nothing of the one that it had.
func TestAdministratorPanelUsers(t *testing.T) {
	system := prepareSites(t, `"a.test":{"":{{cgi},"!":{"D":""}},"shop":{{cgi},"!":{"D":"uploads"}}},"b.test":{"":{{cgi},"!":{"D":""}}}`, map[string]string{
		"a.test/@/secret": "of a", "a.test/shop/@/secret": "of the shop", "a.test/shop/@/uploads/before": "", "b.test/@/secret": "of b"}).start(t)
	dir, token := system.dir, login(t, system.base)
	who := func(site string) string {
		t.Helper()
		_, name, _ := strings.Cut(strings.TrimSpace(system.output(t, site, ofWindows("whoami.exe"))), `\`)
		return name
	}
	startSleeping := func(site string, id securityID) {
		t.Helper()
		go rawGet(system.base, hostOf(site), "/x.cgi?early=1&sleep=60000&child=60000")
		for start := time.Now(); len(processesOf(t, id)) < 2; time.Sleep(50 * time.Millisecond) {
			if time.Since(start) > 10*time.Second {
				t.Fatalf("the script of %s doesn't start\n%s", site, system.out.String())
			}
		}
	}
	first := who("a.test")
	accountName, ofA := system.accountOf(t, "a.test")
	if first != accountName {
		t.Fatalf("a.test runs as %q, not as %q", first, accountName)
	}
	if can, why := system.try(t, "a.test/shop", "write|"+dir+"a.test/shop/@/uploads/of-a"); !can {
		t.Fatalf("the subdomain can't write in its folder: %s", why)
	}
	if users := usersInPanel(t, system.base, token, "a.test"); users[""] != first+"||0" || users["shop"] != first+"|a.test|0" {
		t.Errorf("at first: %v", users)
	}

	startSleeping("a.test", ofA)
	if answer := system.act(t, token, "cfgU?s=a.test&d=&a=tb-renamed&b=Admin"); answer != "User renamed" {
		t.Errorf("renamed: %q", answer)
	}
	if name, id := system.accountOf(t, "a.test"); name != "tb-renamed" || id != ofA || who("a.test") != name || who("a.test/shop") != name {
		t.Errorf("once renamed: %s", name)
	}
	if len(processesOf(t, ofA)) < 2 {
		t.Error("renaming the user ends its scripts")
	}
	if code, body, err := post(system.base, "/admin:inside:cfgU?s=b.test&d=&a=tb-renamed&b=Admin", token); err != nil || code != 400 || body != "User name taken" {
		t.Errorf("a name that another site has: %d %q %v", code, body, err)
	}

	if answer := system.act(t, token, "cfgU?s=a.test&d=shop&a=tb-shop&b=Admin"); answer != "The subdomain has its own user now" {
		t.Errorf("a user for the subdomain: %q", answer)
	}
	if shop, site := who("a.test/shop"), who("a.test"); shop != "tb-shop" || site != "tb-renamed" {
		t.Errorf("the subdomain runs as %s, and its site as %s", shop, site)
	}
	_, ofShop := system.accountOf(t, "a.test/shop")
	for _, test := range []struct {
		site, what string
		can        bool
	}{
		{"a.test/shop", "read|" + dir + "a.test/shop/@/secret", true}, {"a.test/shop", "read|" + dir + "a.test/@/secret", false}, {"a.test", "read|" + dir + "a.test/shop/@/secret", false},
		{"a.test/shop", "write|" + dir + "a.test/shop/@/uploads/of-a", true}, {"a.test/shop", "write|" + dir + "a.test/shop/@/uploads/of-shop", true}, {"a.test", "write|" + dir + "a.test/shop/@/uploads/of-shop", false},
	} {
		if can, why := system.try(t, test.site, test.what); can != test.can {
			t.Errorf("with a user each, %s: %s: %v (%s); expected %v", test.site, test.what, can, why, test.can)
		}
	}

	const password = "a-Long-password-1"
	if answer := system.act(t, token, "cfgK?s=a.test&d=shop&a="+password+"&b=Admin"); !strings.HasPrefix(answer, "Password saved. ") {
		t.Errorf("a password: %q", answer)
	}
	if users := usersInPanel(t, system.base, token, "a.test"); users[""] != "tb-renamed||0" || users["shop"] != "tb-shop||1" {
		t.Errorf("with a password: %v", users)
	}
	if err := logon("tb-shop", password, 2); err != nil {
		t.Errorf("a session with the password: %v", err)
	}
	if name := who("a.test/shop"); name != "tb-shop" {
		t.Errorf("with a password, the subdomain runs as %s", name)
	}
	if strings.Contains(system.out.String(), password) {
		t.Error("the log has the password")
	}

	home := system.variable(t, "a.test/shop", "TMP")
	system.try(t, "a.test/shop", "write|"+filepath.ToSlash(home)+"/file")
	startSleeping("a.test/shop", ofShop)
	if answer := system.act(t, token, "cfgU?s=a.test&d=shop&a=&b=Admin"); answer != "The subdomain uses the user of its site" {
		t.Errorf("again with that of its site: %q", answer)
	}
	if name := who("a.test/shop"); name != "tb-renamed" {
		t.Errorf("the subdomain runs as %s", name)
	}
	if ofIt, ofSite := processesOf(t, ofShop), processesOf(t, ofA); len(ofIt) != 0 || len(ofSite) < 2 {
		t.Errorf("the scripts of the user that the subdomain had: %v; those of its site: %v", ofIt, ofSite)
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("the home folder of the user that the subdomain had: %v %v", left, err)
	}
	if err := logon("tb-shop", password, 2); err == nil {
		t.Error("the user that the subdomain had keeps its password")
	}
	for _, what := range []string{"read|" + dir + "a.test/shop/@/uploads/of-shop", "write|" + dir + "a.test/shop/@/uploads/of-shop"} {
		if can, why := system.try(t, "a.test", what); !can {
			t.Errorf("the site can't use what the user of its subdomain wrote: %s: %s", what, why)
		}
	}

	// A deleted site leaves its account without a password
	system.act(t, token, "cfgU?s=a.test&d=&a=&b=Admin")
	system.act(t, token, "cfgK?s=a.test&d=&a="+password+"&b=Admin")
	if err := logon(first, password, 2); err != nil {
		t.Errorf("a session as the user of the site: %v", err)
	}
	system.act(t, token, "delSite?s=a.test&d=&b=Admin")
	if err := logon(first, password, 2); err == nil || len(processesOf(t, ofA)) != 0 {
		t.Error("the user of a deleted site keeps its password, or its scripts")
	}
	system.checkLog(t)
}

// The workers of dx have the user of their site, and Turbo ends with all that it runs however it ends.
func TestAdministratorEnds(t *testing.T) {
	for _, test := range []struct {
		what    string
		end     func(system *administratorSystem, web uint32)
		code    int
		expects string
	}{
		{"Ctrl+Break", func(system *administratorSystem, _ uint32) {
			const ctrlBreak = 1
			lazySystemProc("kernel32.dll", "GenerateConsoleCtrlEvent").Call(ctrlBreak, uintptr(system.cmd.Process.Pid))
		}, 0, "msg=Stopped"},
		{"the web process killed", func(_ *administratorSystem, web uint32) {
			killProcess(t, web)
		}, 1, "The web process has ended"},
		{"the first process killed", func(system *administratorSystem, _ uint32) { system.cmd.Process.Kill() }, 1, ""},
	} {
		system := prepareSites(t, `"a.test":{"":{{cgi},"!":{"D":""}}},"b.test":{"":{{dx},"!":{"D":""}}}`, map[string]string{"a.test/@/x.cgi": "", "b.test/@/x.dx": ""}).start(t)
		scriptAnswer(t, system.base, "b.test", "/x.dx", system.out)
		system.run(t, "a.test", nil)
		_, ofA := system.accountOf(t, "a.test")
		_, ofB := system.accountOf(t, "b.test")
		if len(processesOf(t, ofB)) == 0 {
			t.Errorf("the worker of dx isn't of the user of its site\n%s", system.out.String())
		}
		go rawGet(system.base, "a.test", "/x.cgi?early=1&sleep=60000&child=60000")
		for start := time.Now(); len(processesOf(t, ofA)) < 2 && time.Since(start) < 10*time.Second; time.Sleep(50 * time.Millisecond) {
		}
		web := system.webProcess(t)
		_, ofWeb := system.accountOf(t, "")
		test.end(system, web)
		if !system.endsWithin(20 * time.Second) {
			t.Errorf("%s: Turbo goes on\n%s", test.what, system.out.String())
			system.stop()
		}
		if code := system.cmd.ProcessState.ExitCode(); code != test.code {
			t.Errorf("%s: exit code %d; expected %d\n%s", test.what, code, test.code, system.out.String())
		}
		for what, id := range map[string]securityID{"a script": ofA, "a worker": ofB, "the web process": ofWeb} {
			for start := time.Now(); len(processesOf(t, id)) != 0; time.Sleep(20 * time.Millisecond) {
				if time.Since(start) > 8*time.Second {
					t.Errorf("%s: %s goes on", test.what, what)
					break
				}
			}
		}
		if !strings.Contains(system.out.String(), test.expects) {
			t.Errorf("%s: the log, without %q:\n%s", test.what, test.expects, system.out.String())
		}
	}
}

// administratorServer is an administrator process, this one, with real accounts.
func administratorServer(t *testing.T) (server *rootServer, dir string) {
	t.Helper()
	folder := administratorFolder(t)
	data := folder + "data"
	if err := readyDataFolder(data); err != nil {
		t.Fatal(err)
	}
	if err := readyDataFolder(data); err != nil { // Its own, a second time
		t.Fatal(err)
	}
	session, err := webSession(data)
	if err != nil {
		t.Fatal(err)
	}
	dir = folder + "sites/"
	os.Mkdir(dir, 0700)
	server = &rootServer{web: session.user, runs: map[uint64]*rootRun{}}
	server.data, server.startDir = data, dir
	server.reopenUsers(t)
	t.Cleanup(func() {
		server.users.lock.Close()
		server.users.inside.Close()
		if server.folder != nil {
			syscall.CloseHandle(server.folder.handle)
		}
	})
	if problem := server.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	return server, dir
}

func (server *rootServer) reopenUsers(t *testing.T) {
	t.Helper()
	if server.users != nil {
		server.users.lock.Close()
		server.users.inside.Close()
	}
	users, err := openSiteUsers(server.data, server.web)
	if err != nil {
		t.Fatal(err)
	}
	server.users = users
}

// The accounts of the sites: one each, made once, that of its site for a subdomain until it has its own name, and the
// same after a restart, also if the list is lost. A password that the panel gives them is theirs.
func TestAdministratorAccounts(t *testing.T) {
	server, dir := administratorServer(t)
	for _, folder := range []string{"a.test/@", "a.test/shop/@", "alone.test/shop/@"} {
		os.MkdirAll(dir+folder, 0700)
	}
	numbers := map[string]uint32{}
	expect := func(site string, name string, owner string) {
		t.Helper()
		account, of, err := server.userOf(site)
		if err != nil || account.Name != name || of != owner || numbers[owner] != 0 && numbers[owner] != account.ID {
			t.Errorf("%s: %+v of %s, %v; expected %s, %d, of %s", site, account, of, err, name, numbers[owner], owner)
			return
		}
		numbers[owner] = account.ID
		if found, there, err := findAccount(name); err != nil || !there || found.number != account.ID || !server.users.madeFor(found, owner) {
			t.Errorf("%s: its account: %+v %v %v", site, found, there, err)
		}
		if session, err := server.users.sessionOf(owner); err != nil || session.user.id.number() != account.ID {
			t.Errorf("%s: its session: %+v %v", site, session, err)
		}
		home := accessOf(t, filepath.FromSlash(server.users.home(owner)))
		if id := server.users.idOf(account); !home.can(id, accessRead|0x2) || home.can(id, accessWriteList) || home.can(testAccount(5000), 0x1) {
			t.Errorf("%s: its home folder:\n%s", site, show(home.entries))
		}
	}
	users := server.users
	ofA, ofAlone := users.defaultName("a.test"), users.defaultName("alone.test/shop")
	expect("a.test", ofA, "a.test")
	expect("a.test/shop", ofA, "a.test")
	expect("alone.test/shop", ofAlone, "alone.test/shop")
	if numbers["a.test"] == numbers["alone.test/shop"] {
		t.Error("two sites have the same account")
	}
	rename := func(site string, name string) {
		t.Helper()
		if err := server.users.rename(site, dir, name); err != nil {
			t.Fatalf("%s: %q: %v", site, name, err)
		}
	}
	suffix := strconv.Itoa(os.Getpid())
	own, other := "tb-"+suffix, "tb-s"+suffix
	rename("a.test", own)
	expect("a.test", own, "a.test")
	expect("a.test/shop", own, "a.test")
	if err := users.rename("alone.test/shop", dir, own); !errors.Is(err, errUserNameTaken) {
		t.Errorf("a name that another one has: %v", err)
	}
	rename("a.test/shop", other)
	expect("a.test/shop", other, "a.test/shop")
	rename("a.test/shop", "")
	expect("a.test/shop", own, "a.test")
	rename("a.test/shop", other+"-2")
	expect("a.test/shop", other+"-2", "a.test/shop")
	rename("a.test", "")
	expect("a.test", ofA, "a.test")

	const denied = syscall.Errno(1385) // ERROR_LOGON_TYPE_NOT_GRANTED
	password := "A-long-Password-" + randomPassword()[4:20]
	if err := users.setPassword("a.test", dir, password); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(logon(ofA, password, 2), logon(ofA, password, 3)); err != nil {
		t.Errorf("a session with the password of the panel: %v", err)
	}
	if list, _ := os.ReadFile(server.data + "/" + usersFileName); len(list) == 0 || bytes.Contains(list, []byte(password)) {
		t.Errorf("the list has the password as it is, or isn't there:\n%s", list)
	}
	server.reopenUsers(t)
	expect("a.test", ofA, "a.test")
	if err := logon(ofA, password, 2); err != nil {
		t.Errorf("after a restart, a session with the password of the panel: %v", err)
	}
	if err := setAccountPassword(ofA, password+"-another"); err != nil {
		t.Fatal(err)
	}
	server.reopenUsers(t)
	if _, _, err := server.userOf("a.test"); !errors.Is(err, errOtherPassword) {
		t.Errorf("with its password changed out of Turbo: %v", err)
	}
	server.users.accounts.Lock()
	entry, _ := server.users.listed("a.test")
	err := server.users.changePassword("a.test", entry, "")
	server.users.accounts.Unlock()
	if err != nil {
		t.Errorf("a random password again: %v", err)
	}
	expect("a.test", ofA, "a.test")
	if err := logon(ofA, password, 3); !errors.Is(err, syscall.Errno(errorLogonFailure)) {
		t.Errorf("the password that was taken away: %v", err)
	}
	if err := setAccountPassword(ofA, password); err != nil {
		t.Fatal(err)
	}
	if err := logon(ofA, password, 2); !errors.Is(err, denied) {
		t.Errorf("a local session of an account without a password of the panel: %v; expected %v", err, denied)
	}
	if err := logon(ofA, password, 10); err == nil {
		t.Error("a remote session of an account of a site")
	}

	if _, err := openSiteUsers(server.data, server.web); err == nil || !strings.Contains(err.Error(), "another Turbo is using it") {
		t.Errorf("a second Turbo with the same folder: %v", err)
	}
	for what, change := range map[string]func(){
		"the same list":       func() {},
		"without the list":    func() { os.Remove(server.data + "/" + usersFileName) },
		"a list half written": func() { os.WriteFile(server.data+"/"+usersFileName, []byte(`{"v":1,"users":{"a`), 0600) },
		"a list with nonsense": func() {
			os.WriteFile(server.data+"/"+usersFileName, []byte(`{"v":1,"users":{"../x":{"name":"root","id":500},"a.test":{"name":"root","id":500}}}`), 0600)
		},
	} {
		change()
		server.reopenUsers(t)
		t.Log(what)
		expect("a.test", ofA, "a.test")
		expect("a.test/shop", other+"-2", "a.test/shop")
		expect("alone.test/shop", ofAlone, "alone.test/shop")
	}
	locked := false // As anyone can have an account, with wrong passwords, if the system does it
	for try := 0; try < 20 && !locked; try++ {
		locked = errors.Is(logon(ofAlone, "not-the-password", 3), syscall.Errno(errorLockedOut))
	}
	t.Log("locked by wrong passwords:", locked)
	server.reopenUsers(t)
	expect("alone.test/shop", ofAlone, "alone.test/shop")
	if err := renameAccount(ofAlone, "tb-r"+suffix); err != nil {
		t.Fatal(err)
	}
	server.reopenUsers(t)
	expect("alone.test/shop", "tb-r"+suffix, "alone.test/shop") // Renamed by the system
	if err := deleteAccount(ofA); err != nil {
		t.Fatal(err)
	}
	server.reopenUsers(t)
	before := numbers["a.test"]
	numbers["a.test"] = 0
	expect("a.test", ofA, "a.test")
	if numbers["a.test"] == before {
		t.Error("an account made again has the number of the deleted one")
	}
	answer, err := server.give(rootRequest{Site: "a.test", Folder: dir + "a.test/@"}) // Its new number replaces the old one
	if list := accessOf(t, filepath.FromSlash(dir+"a.test/@")); err != nil || answer.Left != 0 || !list.can(server.web.id.withNumber(numbers["a.test"]), accessRead) || slices.ContainsFunc(list.entries, func(entry accessEntry) bool { return entry.who.number() == before && entry.who.ofAccount() }) {
		t.Errorf("the @ of a site with a new account: %v\n%s", err, show(list.entries))
	}
	for range 5 { // The rest of the time of this test is of what the system takes to make an account
		start := time.Now()
		if _, _, err := server.userOf(fmt.Sprintf("s%d.test", start.UnixNano())); err != nil {
			t.Fatal(err)
		}
		t.Logf("an account more: %v", time.Since(start).Round(time.Millisecond))
	}
}

// There is room for the desktops of many sites, and programs that need one start in them.
func TestAdministratorDesktops(t *testing.T) {
	server, dir := administratorServer(t)
	os.MkdirAll(dir+"a.test/@", 0700)
	_, owner, err := server.userOf("a.test")
	if err != nil {
		t.Fatal(err)
	}
	session, err := server.users.sessionOf(owner)
	if err != nil {
		t.Fatal(err)
	}
	var null [3]*os.File
	for i := range null {
		null[i], _ = os.OpenFile(os.DevNull, os.O_RDWR, 0)
		defer null[i].Close()
	}
	system := filepath.FromSlash(windowsFolder()) + `\System32\`
	start := time.Now()
	const wanted = 200
	for i := range wanted {
		desktop, err := ownDesktop(session.user.id)
		if err != nil {
			t.Fatalf("the desktop %d: %v", i+1, err)
		}
		if i%20 != 0 && i != wanted-1 {
			continue
		}
		another := *session
		another.desktop = desktop
		process, err := another.start(launch{path: system + "cscript.exe", order: "cscript.exe //?", folder: system, variables: os.Environ(), files: null})
		if err != nil {
			t.Fatalf("a program in the desktop %d: %v", i+1, err)
		}
		procResumeThread.Call(uintptr(process.Thread))
		state, _ := syscall.WaitForSingleObject(process.Process, 20_000)
		var code uint32
		syscall.GetExitCodeProcess(process.Process, &code)
		if state != syscall.WAIT_OBJECT_0 || code != 0 {
			t.Errorf("a program in the desktop %d ends with 0x%x", i+1, code)
		}
		syscall.TerminateProcess(process.Process, 1)
		syscall.CloseHandle(process.Process)
		syscall.CloseHandle(process.Thread)
	}
	t.Logf("%d desktops in %v", wanted, time.Since(start).Round(time.Millisecond))
}

// Turbo as a service of Windows, of SYSTEM: it starts and stops when it is told, runs the scripts of a site with its
// user, writes in the event log, and is started again if it fails.
func TestAdministratorService(t *testing.T) {
	system := prepareSites(t, `"a.test":{"":{{cgi},"!":{"D":""}}}`, map[string]string{"a.test/@/x.cgi": "", "a.test/@/secret": "of a"})
	name := fmt.Sprintf("turbo-test-%d", os.Getpid())
	sc := func(arguments ...string) (string, error) {
		output, err := exec.Command("sc.exe", arguments...).CombinedOutput()
		return string(output), err
	}
	hadSource := exec.Command("reg", "query", `HKLM\`+eventSourceKey).Run() == nil
	program := filepath.FromSlash(system.folder + "turbo.exe")
	content, err := os.ReadFile(builtTurbo(t))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(program, content, 0700)
	if output, err := exec.Command("icacls", program, "/grant", "*"+usersID.String()+":RX").CombinedOutput(); err != nil { // So that it needs no copy
		t.Fatalf("%v %s", err, output)
	}
	if output, err := sc("create", name, "binPath=", program, "start=", "demand"); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	state := func() string {
		output, _ := sc("query", name)
		for _, state := range []string{"RUNNING", "STOPPED", "START_PENDING", "STOP_PENDING"} {
			if strings.Contains(output, state) {
				return state
			}
		}
		return output
	}
	waitFor := func(wanted string, wait time.Duration) {
		t.Helper()
		for start := time.Now(); state() != wanted; time.Sleep(100 * time.Millisecond) {
			if time.Since(start) > wait {
				t.Fatalf("the service is %s; expected %s\n%s", state(), wanted, events())
			}
		}
	}
	t.Cleanup(func() {
		sc("config", name, "start=", "disabled") // Windows doesn't start it again
		sc("stop", name)
		for start := time.Now(); state() != "STOPPED" && time.Since(start) < 15*time.Second; time.Sleep(100 * time.Millisecond) {
		}
		if output, err := sc("delete", name); err != nil {
			t.Errorf("the service %s is left: %v %s", name, err, output)
		}
		if !hadSource {
			exec.Command("reg", "delete", `HKLM\`+eventSourceKey, "/f").Run()
		}
	})
	address := "127.0.0.1:" + freePort(t)
	variables := strings.Join([]string{"STATE_DIRECTORY=" + system.data, "TURBO_DIR=" + system.dir, "TURBO_HTTP_ADDR=" + address, "TURBO_HTTPS_ADDR=127.0.0.1:" + freePort(t)}, `\0`)
	if output, err := exec.Command("reg", "add", `HKLM\SYSTEM\CurrentControlSet\Services\`+name, "/v", "Environment", "/t", "REG_MULTI_SZ", "/d", variables, "/f").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	if output, err := sc("start", name); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	waitFor("RUNNING", 30*time.Second)
	system.turboProcess = &turboProcess{base: "http://" + address, out: &syncBuffer{}}
	answers := func() {
		t.Helper()
		for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
			if _, _, err := rawGet(system.base, "localhost", "/"); err == nil {
				break
			}
			if time.Since(start) > 20*time.Second {
				t.Fatalf("the service doesn't answer\n%s", events())
			}
		}
		if output := system.output(t, "a.test", ofWindows("whoami.exe")); !strings.Contains(output, siteUserPrefix) {
			t.Errorf("a script of the service: %q\n%s", output, events())
		}
	}
	answers()
	if can, why := system.try(t, "a.test", "read|"+system.dir+"a.test/@/secret"); !can {
		t.Errorf("a script of the service can't read its site: %s", why)
	}
	for _, what := range []string{"write|" + system.dir + "a.test/@/new", "read|" + system.dir + "turbo.config", "read|" + system.data + "/users.json"} {
		if can, _ := system.try(t, "a.test", what); can {
			t.Errorf("a script of the service can %s", what)
		}
	}
	if output, _ := sc("qfailure", name); !strings.Contains(output, " 5000 ") || !strings.Contains(output, " 30000 ") || !strings.Contains(output, " 60000 ") { // The words are in the language of Windows
		t.Errorf("what Windows does if it fails:\n%s", output)
	}
	if dirExists(system.data + "/" + programCopyName) {
		t.Error("a copy of a program that every user can run")
	}

	killProcess(t, system.webProcess(t))
	for start := time.Now(); state() == "RUNNING"; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("without its web process, the service goes on\n%s", events())
		}
	}
	waitFor("RUNNING", 30*time.Second)
	answers()

	if output, err := sc("stop", name); err != nil {
		t.Fatalf("%v %s", err, output)
	}
	waitFor("STOPPED", 20*time.Second)
	if output, _ := sc("query", name); strings.Count(output, "(0x0)") != 2 { // Its two exit codes
		t.Errorf("stopped:\n%s", output)
	}
	if log := events(); !strings.Contains(log, "msg=Starting") || !strings.Contains(log, "msg=Stopped") || !strings.Contains(log, "The web process has ended") {
		t.Errorf("the event log:\n%s", log)
	}
}

// events are the last ones of Turbo in the event log.
func events() string {
	output, err := exec.Command("wevtutil", "qe", "Application", `/q:*[System[Provider[@Name='`+serverName+`'] and TimeCreated[timediff(@SystemTime) <= 120000]]]`, "/c:300", "/rd:true", "/f:text").CombinedOutput()
	if err != nil {
		return err.Error() + ": " + string(output)
	}
	return string(output)
}
