//go:build windows

package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"turbo/customNetHttp"
)

// This program is also, for these tests, the web process of an administrator process that is a test (startTwoProcesses).
func init() {
	if len(os.Args) == 2 && os.Args[1] == webProcessArgument {
		Main("test")
		os.Exit(0)
	}
}

// testChannels are the two ends of a channel, the one of the administrator process first.
func testChannels(t *testing.T) (root rootChannel, web rootChannel) {
	t.Helper()
	var pipes [4]*os.File
	for i := 0; i < 4; i += 2 {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		pipes[i], pipes[i+1] = read, write
	}
	return newPipeChannel(pipes[0], pipes[3]), newPipeChannel(pipes[2], pipes[1])
}

// linkFolder makes a junction, which needs no right.
func linkFolder(t *testing.T, target string, link string) {
	t.Helper()
	if output, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.FromSlash(link), filepath.FromSlash(target)).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, output)
	}
}

// userToken is the token of this process without the rights of an administrator, if it has them.
var userToken = sync.OnceValues(func() (syscall.Token, error) {
	self, _ := syscall.GetCurrentProcess()
	var own, user syscall.Token
	const allAccess, forUser = 0xf01ff, 4 // LUA_TOKEN
	if err := syscall.OpenProcessToken(self, allAccess, &own); err != nil {
		return 0, err
	}
	defer own.Close()
	ok, _, err := procCreateRestrictedToken.Call(uintptr(own), forUser, 0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&user)))
	if ok == 0 {
		return 0, err
	}
	return user, nil
})

// turboCommand runs a program as a user that isn't an administrator, also where the tests are run by one, as in the CI:
// Turbo would make accounts in the system.
func turboCommand(program string) *exec.Cmd {
	command := exec.Command(program)
	if isAdministrator() {
		if token, err := userToken(); err == nil {
			command.SysProcAttr = &syscall.SysProcAttr{Token: token}
		} else {
			command.Err = err
		}
	}
	return command
}

func TestPipeChannel(t *testing.T) {
	root, web := testChannels(t)
	sent := [][]byte{[]byte("{}"), {}, bytes.Repeat([]byte("x"), 3<<20), []byte("a"), bytes.Repeat([]byte("y"), maxRootMessage)}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for _, message := range sent {
			if err := web.send(message, nil); err != nil {
				t.Error(err)
			}
		}
		if err := web.send(make([]byte, maxRootMessage+1), nil); err == nil {
			t.Error("a message too long goes")
		}
		web.Close()
	}()
	for _, message := range sent {
		if got, files, err := root.receive(); err != nil || len(files) != 0 || !bytes.Equal(got, message) {
			t.Fatalf("%d bytes arrive, %v; expected %d", len(got), err, len(message))
		}
	}
	if _, _, err := root.receive(); err != io.EOF {
		t.Errorf("closed, it says %v", err)
	}
	<-closed // Its two pipes are closed one after the other
	if err := root.send([]byte("{}"), nil); !errors.Is(err, syscall.EPIPE) {
		t.Errorf("written to one that is closed: %v", err)
	}
	for _, wrong := range [][]byte{{1, 0}, {5, 0, 0, 0, 'a'}, {0xff, 0xff, 0xff, 0xff}, binary.LittleEndian.AppendUint32(nil, maxRootMessage+1)} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		write.Write(wrong)
		write.Close()
		if message, _, err := newPipeChannel(read, nil).receive(); err == nil {
			t.Errorf("%v is taken as %q", wrong, message)
		}
		read.Close()
	}
}

// What only the web process of Windows asks for.
func TestRootRequestsOnWindows(t *testing.T) {
	for message, valid := range map[string]bool{
		`{"id":1,"do":"open","port":"http"}`: false, `{"id":1,"do":"open"}`: false,
		`{"id":1,"do":"whose","from":"127.0.0.1:5000","to":"127.0.0.1:80"}`: true, `{"id":1,"do":"whose","from":"127.0.0.1:5000"}`: false,
		`{"id":1,"do":"certbot-stop"}`: true, `{"id":1,"do":"certbot","folder":"a.test"}`: true, `{"id":1,"do":"certbot","folder":"turbo.panel"}`: true, `{"id":1,"do":"certbot"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test/shop"}`: false, `{"id":1,"do":"certbot","folder":".."}`: false, `{"id":1,"do":"certbot","folder":"C:/Windows"}`: false, `{"id":1,"do":"certbot","folder":"_acme-accounts"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test","names":["a.test"],"email":"a@b.co"}`: true, `{"id":1,"do":"certbot","folder":"#.a.test","names":["*.a.test","a.test"],"email":"a@b.co","adapter":"dns-cloudflare"}`: true,
		`{"id":1,"do":"certbot","folder":"a.test","names":["a.test"]}`: false, `{"id":1,"do":"certbot","folder":"a.test","names":["a.test"],"email":"--config=x@b.co"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test","names":["a.test"],"email":"a@b.co","adapter":"manual"}`: false, `{"id":1,"do":"certbot","folder":"a.test","adapter":"dns-x --hook"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test","names":[""],"email":"a@b.co"}`: false, `{"id":1,"do":"certbot","folder":"a.test","names":["*."],"email":"a@b.co"}`: false, `{"id":1,"do":"certbot","folder":"a.test","names":["--pre-hook"],"email":"a@b.co"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test","names":["-a.test"],"email":"a@b.co"}`: false, `{"id":1,"do":"certbot","folder":"a.test","names":["a test"],"email":"a@b.co"}`: false,
		`{"id":1,"do":"certbot","folder":"a.test","names":["a.test",` + strings.Repeat(`"b.test",`, maxCertificateNames) + `"c.test"],"email":"a@b.co"}`: false,
	} {
		if _, err := parseRootRequest([]byte(message)); (err == nil) != valid {
			t.Errorf("%.200s: %v; expected it to be valid: %v", message, err, valid)
		}
	}
}

// ---------------------------------------------------------------- The permissions of the sites

// can says whether an access list lets an account do something, as the system works it out: the entries in their order,
// each for the account, and the groups that every account is in.
func (list accessList) can(who securityID, access uint32) bool {
	if list.open {
		return true
	}
	mine := []securityID{who, usersID, everyoneID, authenticatedID, securityIDOf(5, 2), securityIDOf(5, 15)} // Also those of a session from the network
	if list.owner == who {
		mine = append(mine, ownerRightsID)
		if !slices.ContainsFunc(list.entries, func(entry accessEntry) bool { return entry.who == ownerRightsID && entry.flags&onlyBelow == 0 }) {
			access &^= accessReadControl | accessWriteList
		}
	}
	for _, entry := range list.entries {
		if entry.flags&onlyBelow != 0 || !slices.Contains(mine, entry.who) {
			continue
		}
		if mask := specificAccess(entry.mask); entry.kind == entryAllow {
			access &^= mask
		} else if mask&access != 0 {
			return false
		}
	}
	return access == 0
}

// testRootServer is an administrator process whose accounts aren't in the system, with a sites directory: this process,
// which has its files, can set their permissions.
func testRootServer(t *testing.T, sites map[string]uint32) (server *rootServer, dir string) {
	t.Helper()
	base := filepath.ToSlash(t.TempDir())
	if real, err := realFolder(base); err == nil { // Without the short names of the variable TEMP
		base = real
	}
	previousFolder, previousOwners := certbotDefaultFolder, certbotDefaultOwners
	certbotDefaultFolder, certbotDefaultOwners = filepath.FromSlash(base)+`\certbot-defaults`, []securityID{systemID, administratorsID, ownID()}
	t.Cleanup(func() { certbotDefaultFolder, certbotDefaultOwners = previousFolder, previousOwners })
	data := base + "/data"
	dir = base + "/sites/"
	os.Mkdir(data, 0700)
	os.Mkdir(dir, 0700)
	os.WriteFile(dir+configFileName, []byte(`{"^":{"v":"2"}}`), 0600)
	server = &rootServer{web: systemUser{name: "turbo", id: testAccount(4000)}, runs: map[uint64]*rootRun{}}
	server.data, server.startDir = data, dir
	users, err := openSiteUsers(data, server.web)
	if err != nil {
		t.Fatal(err)
	}
	server.users = users
	t.Cleanup(func() {
		users.inside.Close()
		users.lock.Close()
		if server.folder != nil {
			syscall.CloseHandle(server.folder.handle)
		}
	})
	for site, number := range sites {
		users.list.Users[site] = siteUser{Name: siteUserPrefix + strconv.Itoa(int(number)), ID: number}
		users.made[site] = true
		os.MkdirAll(dir+site+"/@", 0700)
	}
	return server, dir
}

func (server *rootServer) mustGive(t *testing.T, dir string, site string, writable ...string) rootMessage {
	t.Helper()
	answer, err := server.give(rootRequest{Site: site, Folder: dir + site + "/@", Writable: writable})
	if err != nil {
		t.Fatalf("%s: %v", site, err)
	}
	return answer
}

// What the permissions let the web process, the users of the sites, and another user of the machine do.
func TestPermissionsOfSites(t *testing.T) {
	server, dir := testRootServer(t, map[string]uint32{"a.test": 4001, "b.test": 4002, "a.test/own": 4003})
	make := func(files ...string) {
		for _, file := range files {
			os.MkdirAll(filepath.Dir(dir+file), 0700)
			if err := os.WriteFile(dir+file, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	make("a.test/@/index.html", "a.test/@/uploads/deep/file", "a.test/@/lib/x.php", "a.test/shop/@/index.html", "a.test/own/@/index.html", "b.test/@/index.html", "a.test/privkey.pem", "turbo.dev/panel.html", "php/php-cgi.exe", "turbo.panel/key", "programs/bin/turbo.exe", "programs/bin/other.exe", "programs2/file")
	onDisk := programOnDisk
	programOnDisk = func() string { return dir + "programs/Bin/turbo.exe" }
	t.Cleanup(func() { programOnDisk = onDisk })
	before := accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, allBelow), allow(everyoneID, accessAll, allBelow), allow(systemID, accessAll, allBelow)}}
	setAccess(t, filepath.FromSlash(strings.TrimSuffix(dir, "/")), before) // As the root of a disk lets everyone in
	if problem := server.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	server.mustGive(t, dir, "a.test", "uploads", "uploads/deep")
	server.mustGive(t, dir, "a.test/own", wholePublicFolder)
	server.mustGive(t, dir, "b.test")
	if _, err := server.give(rootRequest{Site: "a.test/shop", Folder: dir + "a.test/shop/@"}); err != nil { // With the user of its site
		t.Fatal(err)
	}
	make("a.test/@/uploads/new", "a.test/@/new", "b.test/new", "turbo.visits")

	web, a, own, b, other := server.web.id, testAccount(4001), testAccount(4003), testAccount(4002), testAccount(5000)
	const read, write, list, remove = 0x1 | 0x20 | 0x80 | accessReadControl, 0x2 | 0x4, 0x1, accessDelete
	for _, test := range []struct {
		path   string
		access uint32
		who    []securityID // Who can. None of the others
	}{
		{"", 0x20, []securityID{web, a, own, b, other}}, {"", list, []securityID{web}}, {"", write, []securityID{web}}, {"", remove, nil},
		{"turbo.config", read, []securityID{web}}, {"turbo.config", write, []securityID{web}}, {"turbo.config", accessWriteList, nil}, {"turbo.visits", read, []securityID{web}},
		{"turbo.panel/key", read, []securityID{web}}, {"turbo.dev", write, nil}, {"turbo.dev/panel.html", read, []securityID{web}}, {"turbo.dev/panel.html", write, nil}, {"turbo.dev/panel.html", remove, nil},
		{"php/php-cgi.exe", read, []securityID{web}}, {"programs", read, []securityID{web}}, {"programs", write, nil}, {"programs", remove, nil}, {"programs/bin", write, nil}, {"programs/bin", remove, nil},
		{"programs/bin/turbo.exe", read, []securityID{web}}, {"programs/bin/turbo.exe", write, nil}, {"programs/bin/turbo.exe", remove, nil}, {"programs/bin/other.exe", write, nil}, {"programs2/file", write, []securityID{web}},
		{"a.test", list, []securityID{web, a}}, {"a.test", write, []securityID{web}}, {"a.test/privkey.pem", read, []securityID{web}},
		{"a.test/@", read, []securityID{web, a}}, {"a.test/@", write, []securityID{web}}, {"a.test/@", accessDeleteBelow, nil}, {"a.test/@", accessWriteList, nil},
		{"a.test/@/index.html", read, []securityID{web, a}}, {"a.test/@/index.html", write, []securityID{web}}, {"a.test/@/new", write, []securityID{web}}, {"a.test/@/lib/x.php", read, []securityID{web, a}},
		{"a.test/@/uploads", write, []securityID{web, a}}, {"a.test/@/uploads", remove, []securityID{web}}, {"a.test/@/uploads", accessWriteList, nil},
		{"a.test/@/uploads/deep", remove, []securityID{web, a}}, {"a.test/@/uploads/deep/file", write | remove, []securityID{web, a}}, {"a.test/@/uploads/new", write | remove, []securityID{web, a}},
		{"a.test/shop/@/index.html", read, []securityID{web, a}}, {"a.test/shop/@/index.html", write, []securityID{web}},
		{"a.test/own", list, []securityID{web, own}}, {"a.test/own/@", write, []securityID{web, own}}, {"a.test/own/@", remove, []securityID{web}}, {"a.test/own/@/index.html", write | remove, []securityID{web, own}},
		{"b.test/@/index.html", read, []securityID{web, b}}, {"b.test/@", write, []securityID{web}},
	} {
		now := accessOf(t, filepath.FromSlash(dir+test.path))
		for name, who := range map[string]securityID{"the web process": web, "the user of a.test": a, "that of own.a.test": own, "that of b.test": b, "another one": other} {
			if can := now.can(who, test.access); can != slices.Contains(test.who, who) {
				t.Errorf("%q, 0x%x: %s can: %v\n%s", test.path, test.access, name, can, show(now.entries))
			}
		}
	}

	// A second time there is nothing to change, and what changes is put right
	if answer := server.mustGive(t, dir, "a.test", "uploads", "uploads/deep"); answer.Left != 0 {
		t.Errorf("left: %+v", answer)
	}
	file := accessOf(t, filepath.FromSlash(dir+"a.test/@/uploads/new"))
	file.owner = "" // Who made it, this process and not that user
	server.mustGive(t, dir, "a.test")
	if now := accessOf(t, filepath.FromSlash(dir+"a.test/@/uploads/new")); now.can(a, write) || !now.can(a, read) || !now.can(web, write|remove) {
		t.Errorf("a.test still writes once it may not\n%s", show(now.entries))
	}
	if !server.openProgramFolder(dir + "php/php-cgi.exe") {
		t.Error("the folder of a preprocessor isn't opened")
	}
	if now := accessOf(t, filepath.FromSlash(dir+"php/php-cgi.exe")); !now.can(a, accessRead) || now.can(a, write) {
		t.Errorf("the program of a preprocessor\n%s", show(now.entries))
	}
	for _, closed := range []string{"a.test/privkey.pem", "turbo.panel/key", "turbo.config", "b.test/@/index.html"} {
		if server.openProgramFolder(dir + closed) {
			t.Errorf("%s is opened to everyone", closed)
		}
	}
	server.folderMutex.Lock()
	if err := server.reviewFolder(); err != nil {
		t.Error(err)
	}
	server.folderMutex.Unlock()
	if now := accessOf(t, filepath.FromSlash(dir+"php/php-cgi.exe")); !now.can(a, accessRead) {
		t.Errorf("a review closes the program of a preprocessor\n%s", show(now.entries))
	}

	// What is Turbo's own stays closed to the web process, whatever it asks for, and to who an administrator lets read it
	for _, site := range []string{"turbo.dev", "programs", "programs/bin"} {
		os.Mkdir(dir+site+"/@", 0700)
		server.users.list.Users[site], server.users.made[site] = siteUser{Name: "tb-own", ID: 4010}, true
		if _, err := server.give(rootRequest{Site: site, Folder: dir + site + "/@"}); err == nil {
			t.Errorf("%s is given", site)
		}
	}
	programs := accessOf(t, filepath.FromSlash(dir+"programs/bin"))
	setAccess(t, filepath.FromSlash(dir+"programs/bin"), accessList{protected: true, entries: inOrder(append(programs.entries, allow(usersID, accessRead, allBelow)))})
	server.folderMutex.Lock()
	server.folder.list = accessList{} // As if it had never been looked at
	setAccess(t, filepath.FromSlash(strings.TrimSuffix(dir, "/")), before)
	if err := server.reviewFolder(); err != nil {
		t.Error(err)
	}
	server.folderMutex.Unlock()
	for _, path := range []string{"turbo.dev/panel.html", "programs/bin/turbo.exe", "programs/bin/other.exe", "programs/bin", "programs"} {
		now := accessOf(t, filepath.FromSlash(dir+path))
		if now.can(web, 0x2) || now.can(web, accessDelete) || !now.can(web, accessRead) || now.can(a, accessRead) != strings.HasPrefix(path, "programs/") || now.can(a, 0x2) {
			t.Errorf("%s has\n%s", path, show(now.entries))
		}
	}

	// A site moved there from another folder of the disk keeps the permissions that it had there until a review, and one
	// that inherits nothing until its user is given it
	elsewhere := filepath.FromSlash(filepath.Dir(filepath.Clean(dir)) + "/elsewhere")
	os.Mkdir(elsewhere, 0700)
	setAccess(t, elsewhere, before)
	for i, site := range []string{"moved.test", "closed.test"} {
		os.MkdirAll(elsewhere+`\`+site+`\@`, 0700)
		os.WriteFile(elsewhere+`\`+site+`\@\index.html`, nil, 0600)
		if site == "closed.test" {
			setAccess(t, elsewhere+`\`+site, before)
			setAccess(t, elsewhere+`\`+site+`\@`, before)
		}
		if err := os.Rename(elsewhere+`\`+site, dir+site); err != nil {
			t.Fatal(err)
		}
		if now := accessOf(t, filepath.FromSlash(dir+site+"/@/index.html")); !now.can(other, 0x1) || now.can(web, 2) != now.can(other, 2) {
			t.Fatalf("just moved, %s has\n%s", site, show(now.entries))
		}
		server.folderMutex.Lock()
		server.reviewFolder()
		server.folderMutex.Unlock()
		number := uint32(4004 + i)
		check := func(when string) {
			t.Helper()
			for _, path := range []string{site, site + "/@", site + "/@/index.html"} {
				if now := accessOf(t, filepath.FromSlash(dir+path)); now.can(other, 0x1) || !now.can(web, read|write) {
					t.Errorf("%s, %s has\n%s", when, path, show(now.entries))
				}
			}
		}
		if site == "moved.test" {
			check("after a review")
		}
		server.users.list.Users[site], server.users.made[site] = siteUser{Name: "tb-moved", ID: number}, true
		server.mustGive(t, dir, site)
		check("given")
		if now := accessOf(t, filepath.FromSlash(dir+site+"/@/index.html")); !now.can(testAccount(number), read) || now.can(testAccount(number), write) {
			t.Errorf("for its user, %s has\n%s", site, show(now.entries))
		}
	}

	if err := os.Rename(dir+"a.test/@", dir+"a.test/@.previous-1"); err != nil {
		t.Fatal(err)
	}
	if answer := server.do(rootRequest{Do: "take", Folder: dir + "a.test/@.previous-1"}, nil); answer.Error != "" {
		t.Error(answer.Error)
	}
	if now := accessOf(t, filepath.FromSlash(dir+"a.test/@.previous-1")); !now.can(web, accessDeleteBelow|remove) {
		t.Errorf("the web process can't delete an @ that was taken for it\n%s", show(now.entries))
	}
	for _, path := range []string{"programs/bin/turbo.exe", "programs", "turbo.dev", "turbo.dev/panel.html", "turbo.config", "b.test", "b.test/@"} {
		if answer := server.do(rootRequest{Do: "take", Folder: dir + path}, nil); answer.Error == "" {
			t.Errorf("%s is taken", path)
		}
	}
	for _, path := range []string{dir, dir + "..", dir + "../data", "C:/Windows", dir + "a.test/../../data"} {
		if err := server.take(path); err == nil {
			t.Errorf("%s is taken", path)
		}
		if _, err := server.give(rootRequest{Site: "a.test", Folder: path}); err == nil {
			t.Errorf("%s is given", path)
		}
	}
	outsideFolder := filepath.ToSlash(t.TempDir())
	os.Mkdir(outsideFolder+"/@", 0700)
	kept := accessOf(t, filepath.FromSlash(outsideFolder+"/@"))
	linkFolder(t, outsideFolder, dir+"link.test")
	os.Mkdir(dir+"c.test", 0700)
	linkFolder(t, outsideFolder+"/@", dir+"c.test/@")
	for i, site := range []string{"link.test", "c.test"} {
		server.users.list.Users[site], server.users.made[site] = siteUser{Name: "tb-link", ID: uint32(4006 + i)}, true
		if _, err := server.give(rootRequest{Site: site, Folder: dir + site + "/@"}); err == nil || !strings.Contains(err.Error(), "link") {
			t.Errorf("%s, through a link, is given: %v", site, err)
		}
	}
	// Only the @ of the site, or an upload of it, whatever is asked
	for _, folder := range []string{dir, dir + "a.test", dir + "a.test/@/uploads", dir + "b.test/@", dir + "a.test/shop/@", dir + "a.test/@.upload-1/x"} {
		if _, err := server.give(rootRequest{Site: "a.test", Folder: folder, Writable: []string{wholePublicFolder}}); err == nil {
			t.Errorf("%s is given to a.test", folder)
		}
	}
	if now := accessOf(t, filepath.FromSlash(outsideFolder+"/@")); !slices.Equal(now.entries, kept.entries) {
		t.Errorf("what a link leads to has now\n%s", show(now.entries))
	}
}

// A user that can write in all its @ could empty it and make it a junction, to another site or to the whole sites
// directory, which the web process would answer with. A file that it can't delete keeps it from being empty.
func TestAtThatCantBeEmptied(t *testing.T) {
	server, dir := testRootServer(t, map[string]uint32{"a.test": 4001})
	os.MkdirAll(dir+"a.test/@/uploads", 0700)
	if problem := server.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	account, public, kept := testAccount(4001), dir+"a.test/@", dir+"a.test/@/"+keptFileName
	check := func(when string) {
		t.Helper()
		if now := accessOf(t, filepath.FromSlash(public)); now.can(account, accessDeleteBelow) || now.can(account, accessDelete) {
			t.Errorf("%s, the user can delete the @ or what it has whatever its list is\n%s", when, show(now.entries))
		}
		if info, err := os.Lstat(kept); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("%s, there is no %s: %v", when, keptFileName, err)
		}
		if now := accessOf(t, filepath.FromSlash(kept)); !now.can(account, accessRead) || now.can(account, accessDelete) || now.can(account, 0x2) || now.can(account, accessWriteList) || !now.can(server.web.id, accessDelete) {
			t.Errorf("%s, %s has\n%s", when, keptFileName, show(now.entries))
		}
	}
	server.mustGive(t, dir, "a.test", wholePublicFolder)
	check("given")
	server.mustGive(t, dir, "a.test", wholePublicFolder)
	check("given again")
	if !writableGiven(public, wholePublicFolder) {
		t.Error("given, but it says it isn't")
	}
	os.Remove(kept) // By someone who can, as an administrator
	if writableGiven(public, wholePublicFolder) {
		t.Errorf("without %s it says it is given: Turbo wouldn't put it back", keptFileName)
	}
	if err := os.WriteFile(kept, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if now := accessOf(t, filepath.FromSlash(kept)); !now.can(account, accessDelete) {
		t.Fatalf("a file made there can't be deleted by the user, so the test says nothing\n%s", show(now.entries))
	}
	server.mustGive(t, dir, "a.test", wholePublicFolder)
	check("made by someone else")
	outside := filepath.ToSlash(t.TempDir())
	os.WriteFile(outside+"/data", nil, 0600)
	os.Remove(kept)
	linkFolder(t, outside, kept)
	server.mustGive(t, dir, "a.test", wholePublicFolder)
	check("made a junction")
	if _, err := os.Stat(outside + "/data"); err != nil {
		t.Errorf("what the junction led to was deleted: %v", err)
	}
	server.mustGive(t, dir, "a.test", "uploads")
	if now := accessOf(t, filepath.FromSlash(kept)); now.can(account, accessDelete) || now.can(account, 0x2) {
		t.Errorf("once it can't write in all of it, %s has\n%s", keptFileName, show(now.entries))
	}
}

// The user of a site may empty its home folder and make it a junction, to a folder whose content the administrator
// process would delete with its rights.
func TestHomeMadeAJunction(t *testing.T) {
	server, _ := testRootServer(t, map[string]uint32{"a.test": 4001})
	home, account := server.users.home("a.test"), siteUser{ID: 4001}
	old := time.Now().Add(-2 * temporariesAge)
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(home+"/temporary", nil, 0600)
	if err := server.accountTask(account, "a.test", "empty"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(home + "/temporary"); err == nil {
		t.Error("a home folder isn't emptied")
	}
	victim := filepath.ToSlash(t.TempDir())
	os.WriteFile(victim+"/data", nil, 0600)
	os.Chtimes(victim+"/data", old, old)
	os.Remove(home)
	linkFolder(t, victim, home)
	for _, task := range []string{"clean", "empty"} {
		if err := server.accountTask(account, "a.test", task); err == nil {
			t.Errorf("%s goes on through a junction", task)
		}
	}
	if _, err := os.Stat(victim + "/data"); err != nil {
		t.Errorf("what a junction leads to was deleted: %v", err)
	}
}

// Certbot on Windows reads C:\Certbot\cli.ini, whose hooks it runs, and any user can make C:\Certbot.
func TestCertbotDefaultsFolder(t *testing.T) {
	trusted := []securityID{systemID, administratorsID, ownID()}
	base := filepath.FromSlash(t.TempDir())
	folder := base + `\Certbot`
	if problem := certbotDefaultsProblem(folder, trusted); problem != "" {
		t.Fatal(problem)
	}
	if now := accessOf(t, folder); now.can(testAccount(5000), 0x2) || !now.protected {
		t.Errorf("made for others than the trusted\n%s", show(now.entries))
	}
	closed := accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, allBelow)}}
	open := accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll, allBelow), allow(testAccount(5000), accessModify, allBelow)}}
	setAccess(t, folder, open)
	if certbotDefaultsProblem(folder, trusted) == "" {
		t.Error("another user can put a cli.ini there")
	}
	setAccess(t, folder, closed)
	if err := os.WriteFile(folder+`\cli.ini`, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if problem := certbotDefaultsProblem(folder, trusted); problem != "" {
		t.Error(problem)
	}
	setAccess(t, folder+`\cli.ini`, open)
	if certbotDefaultsProblem(folder, trusted) == "" {
		t.Error("another user can change cli.ini")
	}
	if certbotDefaultsProblem(folder, []securityID{systemID, administratorsID}) == "" {
		t.Error("someone that isn't an administrator can change what Certbot reads")
	}
	other := filepath.FromSlash(t.TempDir())
	linkFolder(t, other, base+`\linked`)
	if certbotDefaultsProblem(base+`\linked`, trusted) == "" {
		t.Error("a junction is taken for the folder")
	}
}

// Which folders can be the sites directory.
func TestDirAllowed(t *testing.T) {
	server, dir := testRootServer(t, nil)
	base := strings.TrimSuffix(dir, "sites/")
	for _, test := range []struct {
		what, things string
		chosen       bool
		given        bool
		refused      string
	}{
		{"with a turbo.config", "turbo.config notes.txt", true, false, ""},
		{"only with sites", "a.test/@/ turbo.visits", true, false, ""}, {"empty", "", true, false, ""},
		{"with something else", "a.test/@/ notes.txt", true, false, "notes.txt"},
		{"named by the web process", "turbo.config", false, false, "icacls"},
		{"given, and named by the web process", "notes.txt", false, true, ""},
	} {
		folder := base + strings.ReplaceAll(test.what, " ", "-") + "/"
		os.Mkdir(folder, 0700)
		for _, thing := range strings.Fields(test.things) {
			os.MkdirAll(filepath.Dir(folder+thing), 0700)
			if !strings.HasSuffix(thing, "/") {
				os.WriteFile(folder+thing, nil, 0600)
			}
		}
		if test.given { // As the order that Turbo says does
			list := accessOf(t, filepath.FromSlash(folder))
			setAccess(t, filepath.FromSlash(folder), accessList{entries: append([]accessEntry{allow(server.web.id, accessAll, allBelow)}, list.entries...)})
		}
		before := accessOf(t, filepath.FromSlash(folder))
		if server.startDir = base; test.chosen {
			server.startDir = folder
		}
		problem := server.useDir(folder)
		if (problem == "") != (test.refused == "") || !strings.Contains(problem, test.refused) {
			t.Errorf("%s: %q; expected %q", test.what, problem, test.refused)
		}
		if after := accessOf(t, filepath.FromSlash(folder)); problem != "" && !slices.Equal(after.entries, before.entries) {
			t.Errorf("%s: refused, it has now\n%s", test.what, show(after.entries))
		} else if problem == "" && (!after.givenTo(server.web.id) || !after.protected) {
			t.Errorf("%s: taken, it has\n%s", test.what, show(after.entries))
		}
	}
	if problem := server.useDir("//server/share/sites"); !strings.Contains(problem, "network") {
		t.Errorf("a folder of another machine: %q", problem)
	}
	programs, profile := filepath.ToSlash(os.Getenv("ProgramFiles")), filepath.ToSlash(os.Getenv("USERPROFILE"))
	for folder, never := range map[string]bool{"C:/Windows": true, "c:/windows/system32/": true, "C:/": true, programs: true, programs + "/Turbo": false, "C:/ProgramData": true, "C:/ProgramData/Turbo": true, "C:/ProgramData/Turbo/sites/": false, "C:/ProgramData/Turbo/web": true,
		profile: true, filepath.ToSlash(filepath.Dir(profile)): true, profile + "/sites": false, "D:/sites": false, "C:/WindowsSites": false,
		filepath.ToSlash(filepath.Dir(profile)) + "/someone-else/": true, filepath.ToSlash(filepath.Dir(profile)) + "/someone-else/sites": false} {
		if why := neverSites(folder, "C:/ProgramData/Turbo"); (why != "") != never {
			t.Errorf("%s: %q; expected it to be refused: %v", folder, why, never)
		}
	}
	for folder, network := range map[string]bool{`\\server\share\x`: true, "//server/share": true, `\\?\C:\x`: false, "C:/x": false, base: false,
		`\\?\UNC\server\share\x`: true, `\\.\UNC\server\share`: true, `\\?\GLOBALROOT\Device\Mup\server\share`: true} {
		if onNetwork(folder) != network {
			t.Errorf("%s: expected it to be of the network: %v", folder, network)
		}
	}
}

// The list of a sites directory keeps who has it by name, and comes out the same from itself.
func TestClosedList(t *testing.T) {
	server, _ := testRootServer(t, map[string]uint32{"a.test": 4001})
	named, web, a := testAccount(1234).String(), server.web.id.String(), testAccount(4001).String()
	now := listOf(t, "O:"+named+"D:(D;OICI;0x10000;;;"+named+")(A;OICI;FA;;;"+web+")(A;OICI;FA;;;"+a+")(A;OICI;GRGX;;;BU)(A;OICI;FA;;;AU)(A;OICI;0x1200a9;;;WD)(A;OICIIO;GA;;;CO)(A;OICI;FA;;;BA)")
	closed := server.closedList(now)
	if !closed.protected || closed.owner != "" || !closed.givenTo(server.web.id) || slices.ContainsFunc(closed.entries, func(entry accessEntry) bool { return entry.forMany() || entry.who == testAccount(4001) }) {
		t.Errorf("it is\n%s", show(closed.entries))
	}
	if !closed.has(accessEntry{kind: entryDeny, flags: allBelow, mask: accessDelete, who: testAccount(1234)}, allow(testAccount(1234), accessAll, allBelow), throughForAll) {
		t.Errorf("without who had it by name:\n%s", show(closed.entries))
	}
	closed.owner = now.owner
	if again := server.closedList(closed); !slices.Equal(again.entries, closed.entries) {
		t.Errorf("from itself it is\n%s\nand not\n%s", show(again.entries), show(closed.entries))
	}
}

// The data folder isn't used if someone else made it, and its folders have who they are for.
func TestReadyFolders(t *testing.T) {
	base := t.TempDir()
	data := filepath.ToSlash(base) + "/data"
	if err := readyDataFolder(data); err == nil && !isAdministrator() {
		t.Error("a data folder of someone who isn't an administrator is used")
	} else if err != nil && isAdministrator() {
		t.Error(err)
	}
	folder := filepath.ToSlash(base) + "/folder"
	os.Mkdir(folder, 0700)
	os.WriteFile(folder+"/file", nil, 0600)
	entry := allow(testAccount(4000), accessRead, allBelow)
	for range 2 {
		if err := readyFolder(folder, entry); err != nil {
			t.Fatal(err)
		}
		if now := accessOf(t, filepath.FromSlash(folder+"/file")); !now.can(testAccount(4000), accessRead) || now.can(testAccount(4000), 0x2) {
			t.Errorf("what it has inside\n%s", show(now.entries))
		}
	}
	linkFolder(t, folder, filepath.ToSlash(base)+"/link")
	if err := readyFolder(filepath.ToSlash(base)+"/link", entry); err == nil {
		t.Error("a link is taken for a folder")
	}
}

// ---------------------------------------------------------------- Programs

// asOwnUser has the sites of a test started with the account of this process: without an administrator, it is the only
// one that there is.
func (server *rootServer) asOwnUser(t *testing.T) {
	t.Helper()
	token, err := userToken()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := syscall.GetCurrentProcess()
	server.webProcess = self
	server.program = filepath.FromSlash(builtTurbo(t))
	for site := range server.users.list.Users {
		server.users.sessions[site] = &accountSession{user: systemUser{name: "own", id: ownID()}, token: syscall.Handle(token), asUser: true}
	}
}

// runProgram runs a program for a site through the two processes, both in this one, and returns what it writes.
func runProgram(t *testing.T, web *rootConnection, site string, program customNetHttp.TurboProgram, input string) string {
	t.Helper()
	stdin, toStdin, _ := os.Pipe()
	fromStdout, stdout, _ := os.Pipe()
	program.Stdin, program.Stdout, program.Stderr = stdin, stdout, stdout
	started, err := web.run(site, program)
	stdin.Close()
	stdout.Close()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		io.WriteString(toStdin, input)
		toStdin.Close()
	}()
	output := make(chan string, 1)
	go func() {
		content, _ := io.ReadAll(fromStdout)
		output <- string(content)
	}()
	defer started.Release()
	select {
	case content := <-output:
		select {
		case <-started.Exited():
		case <-time.After(10 * time.Second):
			t.Error("it closes its output and doesn't end")
			started.Kill()
		}
		return content
	case <-time.After(20 * time.Second):
		started.Kill()
		t.Fatal("it doesn't end")
	}
	return ""
}

// A program of a site runs with its input, its output, its variables and its folder, also if its order or its variables
// are too long for the function that starts it.
func TestProgramsOfSites(t *testing.T) {
	server, dir := testRootServer(t, map[string]uint32{"a.test": 4001})
	server.asOwnUser(t)
	web, linked := testRootPair(t, func(linked *rootServer) {
		linked.web, linked.users = server.web, server.users
		linked.rootServerSystem.data, linked.startDir, linked.webProcess, linked.program = server.data, server.startDir, server.webProcess, server.program
	})
	if problem := web.useDir(dir); problem != "" {
		t.Fatal(problem)
	}
	t.Cleanup(func() { syscall.CloseHandle(linked.folder.handle) })
	home := filepath.FromSlash(server.users.home("a.test"))
	os.Mkdir(home, 0700)
	system := []string{"SystemRoot=" + os.Getenv("SystemRoot")}
	for what, test := range map[string]struct {
		long  string // Of a variable
		order []string
	}{"short": {"value", nil}, "with long variables": {strings.Repeat("v", 30_000), nil}, "with an order of more than 1,024 characters": {"value", []string{strings.Repeat("a", 1500), `with "quotes" and \`}}} {
		program := customNetHttp.TurboProgram{Path: filepath.FromSlash(toolPath("cgiecho")), Dir: filepath.FromSlash(dir + "a.test/@"), Args: append([]string{"cgiecho"}, test.order...),
			Env: append([]string{"QUERY_STRING=env=LONG,TMP,USERPROFILE,CGIECHO_ARGS,CGIECHO_DIR", "LONG=" + test.long, "TMP=C:/elsewhere", "Tmp=C:/elsewhere"}, system...)}
		output := runProgram(t, web, "a.test", program, "a body of 21 bytes...")
		for _, wanted := range []string{"LONG=" + test.long + "\n", "TMP=" + home + "\n", "USERPROFILE=" + home + "\n", "BODY_BYTES=21\n"} {
			if !strings.Contains(output, wanted) {
				t.Errorf("%s: without %.60q:\n%.2000s", what, wanted, output)
			}
		}
	}
	web.mutex.Lock()
	if len(web.programs) != 0 {
		t.Errorf("%d programs are still waited for", len(web.programs))
	}
	web.mutex.Unlock()

	// Killed, it ends with what it started
	mark := filepath.ToSlash(t.TempDir()) + "/mark"
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	for _, order := range [][]string{{"cgiecho"}, {"cgiecho", strings.Repeat("a", 1500)}} {
		read, write, _ := os.Pipe()
		started, err := web.run("a.test", customNetHttp.TurboProgram{Path: filepath.FromSlash(toolPath("cgiecho")), Args: order, Stdin: null, Stdout: write, Stderr: write, Dir: dir,
			Env: append([]string{"QUERY_STRING=early=1&child=1500&childmark=" + mark + "&sleep=20000"}, system...)})
		write.Close()
		if err != nil {
			t.Fatal(err)
		}
		read.Read(make([]byte, 100)) // It has started
		started.Kill()
		select {
		case <-started.Exited():
		case <-time.After(5 * time.Second):
			t.Error("killed, it goes on")
		}
		started.Release()
		read.Close()
	}
	time.Sleep(2 * time.Second)
	if fileExists(mark) {
		t.Error("what a killed program started goes on")
	}
	for _, missing := range []string{dir + "missing.exe", dir + "turbo.config"} {
		if started, err := web.run("a.test", customNetHttp.TurboProgram{Path: missing, Args: []string{"x"}}); err == nil {
			t.Errorf("%s runs: %v", missing, started)
		}
	}
	for _, program := range []customNetHttp.TurboProgram{{Path: `\\server\share\x.exe`, Dir: dir}, {Path: filepath.FromSlash(toolPath("cgiecho")), Dir: "//server/share"}} {
		program.Args = []string{"x"}
		if started, err := web.run("a.test", program); err == nil || !strings.Contains(err.Error(), "network") {
			t.Errorf("%s in %s, of another machine: %v %v", program.Path, program.Dir, started, err)
		}
	}
}

// Someone who had taken over the web process gets nothing with the numbers that stand for the process or the thread of
// who asks, nor with those that aren't of a file.
func TestTakeFile(t *testing.T) {
	self, _ := syscall.GetCurrentProcess()
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	taken, err := takeFile(self, uint64(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	taken.Close()
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	minus := func(number int64) uint64 { return uint64(number) }
	for _, number := range []uint64{0, minus(-1), minus(-2), minus(-3), minus(-4), minus(-5), minus(-6), 0xffffffff, 0xfffffffe, 0xfffffffa, 1 << 40, 0x7ffffff0, uint64(token)} {
		if file, err := takeFile(self, number); err == nil {
			t.Errorf("%x is taken: %v", number, file.Fd())
		}
	}
}

// ---------------------------------------------------------------- The two processes

// startTwoProcesses starts a real web process with an administrator process that is this test: only the accounts aren't
// real.
func startTwoProcesses(t *testing.T, sites map[string]uint32, config string) (server *rootServer, web *webProcess, dir string, base string, log *syncBuffer) {
	t.Helper()
	server, dir = testRootServer(t, sites)
	server.asOwnUser(t)
	os.WriteFile(dir+configFileName, []byte(config), 0600)
	for site := range sites {
		os.WriteFile(dir+site+"/@/index.html", []byte("hello from "+site), 0600)
		os.WriteFile(dir+site+"/@/x.cgi", []byte("the source"), 0600)
	}
	if err := server.takeDir(dir); err != nil {
		t.Fatal(err)
	}
	certificates := server.data + "/" + issuedName
	if err := readyFolder(certificates, allow(server.web.id, accessRead, allBelow)); err != nil {
		t.Fatal(err)
	}
	previous, previousOutputs := certificatesOfRoot, rootOutputs
	log = &syncBuffer{}
	certificatesOfRoot, rootOutputs = certificates, [2]io.Writer{log, log}
	address := "127.0.0.1:" + freePort(t)
	variables := append(webVariables("turbo", server.data), "TURBO_HTTP_ADDR="+address, "TURBO_HTTPS_ADDR=127.0.0.1:"+freePort(t), "TURBO_DIR="+dir)
	web, err := server.startWebProcess(&accountSession{user: server.web, token: server.users.sessions["localhost"].token, asUser: true}, dir, variables, certificates)
	if err != nil {
		t.Fatal(err)
	}
	go server.serve()
	t.Cleanup(func() {
		select {
		case <-web.ended:
		default:
			syscall.TerminateProcess(server.webProcess, 1)
			<-web.ended
		}
		server.endRuns()
		web.waitOutput()
		server.channel.Close()
		certificatesOfRoot, rootOutputs = previous, previousOutputs
	})
	base = "http://" + address
	for start := time.Now(); time.Since(start) < 15*time.Second; time.Sleep(50 * time.Millisecond) {
		if response, _, err := rawGet(base, "localhost", "/"); err == nil && response.StatusCode == 200 {
			return server, web, dir, base, log
		}
	}
	t.Fatalf("the web process doesn't answer\n%s", log.String())
	return
}

func scriptAnswer(t *testing.T, base string, host string, path string, log *syncBuffer) string {
	t.Helper()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		response, body, err := rawGet(base, host, path)
		if err == nil && response.StatusCode == 200 {
			return body
		}
		if err != nil || response.StatusCode != 503 || time.Since(start) > 10*time.Second {
			t.Fatalf("%s: %v %v %q\n%s", path, err, response, body, log.String())
		}
	}
}

func TestTwoProcesses(t *testing.T) {
	config := `{"^":{"v":"2"},"localhost":{"":{"?":{"cgi":"` + toolPath("cgiecho") + `"},"-":{"index.html":"1"},"!":{"D":"uploads"}}},"b.test":{"":{"-":{"index.html":"1"}}}}`
	server, web, dir, base, log := startTwoProcesses(t, map[string]uint32{"localhost": 4001, "b.test": 4002}, config)
	home := server.users.home("localhost")
	os.Mkdir(home, 0700)
	body := scriptAnswer(t, base, "localhost", "/x.cgi?env=TMP,USERPROFILE,TURBO_DIR,PROCESSOR_ARCHITECTURE", log)
	for _, wanted := range []string{"TMP=" + filepath.FromSlash(home) + "\n", "USERPROFILE=" + filepath.FromSlash(home) + "\n", "TURBO_DIR=\n", "HTTP_HOST=localhost\n"} {
		if !strings.Contains(body, wanted) {
			t.Errorf("a script, without %q:\n%s", wanted, body)
		}
	}
	if now := accessOf(t, filepath.FromSlash(dir+"localhost/@/index.html")); !now.can(testAccount(4001), accessRead) || now.can(testAccount(4001), 2) || now.can(testAccount(4002), 1) {
		t.Errorf("a site has\n%s", show(now.entries))
	}
	if response, body, err := rawGet(base, "b.test", "/"); err != nil || body != "hello from b.test" {
		t.Errorf("another site: %v %v %q", response, err, body)
	}

	// A file moved there from elsewhere, which the web process can't read
	moved := filepath.FromSlash(server.data + "/moved.html")
	os.WriteFile(moved, []byte("moved"), 0600)
	setAccess(t, moved, accessList{protected: true, entries: []accessEntry{allow(ownID(), accessAll&^0x8, 0)}}) // This process can still change its permissions, but not read it
	if err := os.Rename(moved, dir+"localhost/@/moved.html"); err != nil {
		t.Fatal(err)
	}
	if body := scriptAnswer(t, base, "localhost", "/moved.html", log); body != "moved" {
		t.Errorf("a file moved from elsewhere: %q", body)
	}

	text := log.String()
	if !strings.Contains(text, "Per-user isolation of sites and subdomains") || strings.Count(text, "msg=Starting") != 1 || !strings.Contains(text, "its permissions are set again") {
		t.Errorf("the log:\n%s", text)
	}
	server.send(rootMessage{Stop: int(syscall.SIGTERM)})
	select {
	case <-web.ended:
		web.waitOutput()
		if web.code != 0 || !strings.Contains(log.String(), "msg=Stopped") {
			t.Errorf("asked to stop, it ends with %d:\n%s", web.code, log.String())
		}
	case <-time.After(10 * time.Second):
		t.Errorf("asked to stop, the web process goes on\n%s", log.String())
	}
}

// Without its administrator process, the web process ends; and a script with it.
func TestWebProcessWithoutTheOther(t *testing.T) {
	config := `{"^":{"v":"2"},"localhost":{"":{"?":{"cgi":"` + toolPath("cgiecho") + `"},"-":{"index.html":"1"}}}}`
	server, web, _, _, log := startTwoProcesses(t, map[string]uint32{"localhost": 4001}, config)
	server.channel.(*pipeChannel).to.Close()
	select {
	case <-web.ended:
	case <-time.After(10 * time.Second):
		t.Errorf("it goes on")
	}
	if web.waitOutput(); !strings.Contains(log.String(), "The root process has ended") {
		t.Errorf("the log:\n%s", log.String())
	}
}

// ---------------------------------------------------------------- What the system says

func TestConnectionProcess(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0", "[::]:0"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Logf("%s: %v", address, err)
			continue
		}
		defer listener.Close()
		_, port, _ := net.SplitHostPort(listener.Addr().String())
		target := strings.TrimSuffix(address, "0") + port
		if address == "[::]:0" { // As Turbo listens
			target = "127.0.0.1:" + port
		}
		client, err := net.Dial("tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer accepted.Close()
		from, to := netip.MustParseAddrPort(accepted.RemoteAddr().String()), netip.MustParseAddrPort(accepted.LocalAddr().String())
		if number, err := connectionProcess(from, to); err != nil || number != uint32(os.Getpid()) {
			t.Errorf("%s: %d %v; expected %d", target, number, err, os.Getpid())
		}
	}
	if number, err := connectionProcess(netip.MustParseAddrPort("127.0.0.1:1"), netip.MustParseAddrPort("127.0.0.1:2")); err == nil {
		t.Errorf("one that isn't there is of %d", number)
	}
	owners, err := processOwners()
	if err != nil || owners[uint32(os.Getpid())] != ownID() {
		t.Errorf("this process is of %v, %v; expected %v", owners[uint32(os.Getpid())], err, ownID())
	}
}

func TestPasswordsKept(t *testing.T) {
	for _, password := range []string{"a", "ñandú and spaces \u20ac", strings.Repeat("x", 64)} {
		kept, err := encryptForMachine(password)
		if err != nil || strings.Contains(kept, password) && len(password) > 1 {
			t.Fatal(kept, err)
		}
		if got, err := decryptForMachine(kept); err != nil || got != password {
			t.Errorf("%q is read as %q, %v", password, got, err)
		}
	}
	for _, wrong := range []string{"", "!", "AAAA"} {
		if got, err := decryptForMachine(wrong); err == nil {
			t.Errorf("%q is read as %q", wrong, got)
		}
	}
	if one, other := randomPassword(), randomPassword(); one == other || len(one) != 36 {
		t.Errorf("random passwords: %q %q", one, other)
	}
}

func TestAccountsOfTheSystem(t *testing.T) {
	name := ownName()
	if name == "" {
		t.Fatal("this process has no name")
	}
	if id, err := accountID(name); err == nil && id != ownID() { // One of a domain isn't of this machine
		t.Errorf("%s is %v; expected %v", name, id, ownID())
	}
	if !nameInSystem("Guests") && !nameInSystem("Invitados") && !nameInSystem(name) {
		t.Error("neither the groups nor the accounts of the system are found")
	}
	if nameInSystem("tb-that-nobody-has") {
		t.Error("a name that nobody has is found")
	}
	if name, found, err := accountName(testAccount(987654321)); found || err != nil {
		t.Errorf("an account that isn't there is %q, %v", name, err)
	}
	if name, found, err := accountName(systemID); !found || name == "" || err != nil {
		t.Errorf("the system is %q, %v", name, err)
	}
	for text, account := range map[string]bool{"S-1-5-18": false, "S-1-1-0": false, "S-1-5-32-545": false, "S-1-5-11": false} {
		for _, id := range []securityID{systemID, everyoneID, usersID, authenticatedID} {
			if id.String() == text && id.ofAccount() != account {
				t.Errorf("%s: expected it to be of an account: %v", text, account)
			}
		}
	}
	if !ownID().ofAccount() || testAccount(513).ofAccount() || securityID("").ofAccount() || securityID("abc").valid() {
		t.Error("what is of an account")
	}
}

func TestVariablesOfWindows(t *testing.T) {
	got := lastOfEach([]string{"A=1", "=C:=C:\\x", "b=2", "a=3", "=D:=D:\\y", "C", "B=4"})
	if wanted := []string{"a=3", "=C:=C:\\x", "B=4", "=D:=D:\\y", "C"}; !slices.Equal(got, wanted) {
		t.Errorf("%q; expected %q", got, wanted)
	}
	t.Setenv("UserProfile", `C:\Users\someone`)
	t.Setenv("TURBO_PASSWORD", "kept")
	variables := webVariables("turbo", "C:/ProgramData/Turbo/web")
	for _, wanted := range []string{`USERPROFILE=C:\ProgramData\Turbo\web`, `HOMEDRIVE=C:`, `HOMEPATH=\ProgramData\Turbo\web`, "USERNAME=turbo", "TURBO_PASSWORD=kept"} {
		if !slices.Contains(variables, wanted) {
			t.Errorf("without %s: %q", wanted, variables)
		}
	}
	for _, variable := range variables {
		if strings.Contains(variable, "someone") {
			t.Errorf("of who started Turbo: %s", variable)
		}
	}
}

func TestEventLogLines(t *testing.T) {
	for line, level := range map[string]string{
		`time=2026-12-31T10:00:00.000-05:00 level=INFO msg="level=ERROR "`: "INFO", `time=2026-12-31T10:00:00.000-05:00 level=WARN msg=x`: "WARN", `time=2026-12-31T10:00:00.000-05:00 level=ERROR msg=" level=INFO "`: "ERROR",
		"panic: something": "ERROR", "": "ERROR",
	} {
		if got := levelOfLine(line).String(); got != level {
			t.Errorf("%s: %s; expected %s", line, got, level)
		}
	}
	log := &eventLog{}
	for text, rest := range map[string]string{"one\ntwo\nthree": "three", " and more\n": "", strings.Repeat("x", 1<<17): ""} {
		log.rest = nil
		if n, err := log.Write([]byte(text)); n != len(text) || err != nil || string(log.rest) != rest {
			t.Errorf("%.20q: %d %v, left %.20q; expected %q", text, n, err, log.rest, rest)
		}
	}
}

// Not started by Windows as one, Turbo isn't a service.
func TestNotAService(t *testing.T) {
	ran := 0
	code := asServiceOrNot(func(stop chan os.Signal, started func()) int {
		ran++
		started()
		stop <- syscall.SIGTERM
		return 7
	})
	if ran != 1 || code != 7 {
		t.Errorf("run %d times, with %d", ran, code)
	}
	service := &windowsService{}
	for _, step := range []struct{ asked, is uint32 }{{serviceStartPending, serviceStartPending}, {serviceRunning, serviceRunning}, {serviceStopPending, serviceStopPending}, {serviceRunning, serviceStopPending}, {serviceStartPending, serviceStopPending}, {serviceStopPending, serviceStopPending}, {serviceStopped, serviceStopped}} {
		if service.set(step.asked, 0); service.status.state != step.is {
			t.Errorf("said %d, it is %d; expected %d", step.asked, service.status.state, step.is)
		}
	}
}

// Certbot is only run by the administrator process from where only administrators can change it.
func TestProgramThatOthersCanChange(t *testing.T) {
	server, _ := testRootServer(t, map[string]uint32{"a.test": 4001})
	folder := t.TempDir()
	program := folder + `\certbot.exe`
	os.WriteFile(program, nil, 0600)
	own := allow(ownID(), accessAll, allBelow)
	for what, test := range map[string]struct {
		folder, file []accessEntry
		refused      bool
	}{
		"only its owner":                      {[]accessEntry{own}, []accessEntry{own}, false},
		"which everyone can run":              {[]accessEntry{own, allow(usersID, accessRead, allBelow)}, []accessEntry{own, allow(usersID, accessRead, 0)}, false},
		"in a folder that everyone can write": {[]accessEntry{own, allow(authenticatedID, accessModify, allBelow)}, []accessEntry{own}, true},
		"in one where a user makes things":    {[]accessEntry{own, allow(usersID, 0x2, 0)}, []accessEntry{own}, true},
		"that everyone can write":             {[]accessEntry{own}, []accessEntry{own, allow(everyoneID, accessModify, 0)}, true},
		"that the web process can":            {[]accessEntry{own}, []accessEntry{own, allow(server.web.id, accessModify, 0)}, true},
		"that a site can":                     {[]accessEntry{own}, []accessEntry{own, allow(testAccount(4001), accessModify, 0)}, true},
	} {
		setAccess(t, folder, accessList{protected: true, entries: test.folder})
		setAccess(t, program, accessList{protected: true, entries: test.file})
		if why := server.changedByOthers(program); (why != "") != test.refused {
			t.Errorf("%s: %q; expected it to be refused: %v", what, why, test.refused)
		}
	}
	if why := server.changedByOthers(folder + `\missing.exe`); why == "" {
		t.Error("one that isn't there")
	}
	// This same program: what matters is whether another one can be put in its place, by its own path or by a folder
	onDisk := programOnDisk
	t.Cleanup(func() { programOnDisk = onDisk })
	os.MkdirAll(folder+`\made\bin`, 0700)
	program = folder + `\made\bin\turbo.exe`
	os.WriteFile(program, nil, 0600)
	programOnDisk = func() string { return filepath.ToSlash(program) }
	closed := accessList{protected: true, entries: []accessEntry{own, allow(usersID, accessRead, allBelow)}}
	app := securityIDOf(15, 3, 1024)
	for what, test := range map[string]struct {
		path    string
		other   accessEntry
		changed string // What programOfOthers says, and changedByOthers for a program that isn't this one
		added   string
	}{
		"nothing":                          {folder, own, "", ""},
		"a folder made by hand, as in C:":  {folder + `\made`, allow(authenticatedID, accessModify, allBelow), folder + `\made`, folder + `\made`},
		"a folder that can be renamed":     {folder + `\made\bin`, allow(server.web.id, accessDelete, 0), folder + `\made\bin`, folder + `\made\bin`},
		"what a folder has can be deleted": {folder, allow(everyoneID, accessDeleteBelow, 0), folder, folder},
		"the program can be written":       {program, allow(testAccount(4001), 0x2, 0), program, program},
		"something can be added":           {folder + `\made\bin`, allow(usersID, accessAdd, 0), "", folder + `\made\bin`},
		"something, but not next to it":    {folder + `\made`, allow(usersID, accessAdd, 0), "", ""},
		"an app":                           {folder + `\made`, allow(app, accessAll, 0), "", ""},
		"only what is made in it":          {folder + `\made`, allow(usersID, accessAll, allBelow|onlyBelow), "", ""},
	} {
		for _, path := range []string{folder, folder + `\made`, folder + `\made\bin`, program} {
			setAccess(t, path, closed)
		}
		setAccess(t, test.path, accessList{protected: true, entries: append([]accessEntry{test.other}, closed.entries...)})
		// Above the folder of the test there may be anything
		if path := server.programOfOthers(); path != test.changed && (test.changed != "" || strings.HasPrefix(path, folder)) {
			t.Errorf("%s: %q; expected %q", what, path, test.changed)
		}
		if why := server.changedByOthers(program); test.added != "" && !strings.HasSuffix(why, " "+test.added) || test.added == "" && strings.Contains(why, folder) {
			t.Errorf("%s: %q; expected %q", what, why, test.added)
		}
	}
	if program, err := exec.LookPath("cmd"); err == nil {
		if why := server.changedByOthers(program); why != "" {
			t.Errorf("%s: %s", program, why)
		}
	}
}

// The web process has the administrator process run Certbot, and puts the certificate in place.
func TestCertbotThroughRoot(t *testing.T) {
	dir := initForTest(t)
	useFakeCertbot(t, "ok")
	server, _ := testRootServer(t, map[string]uint32{"localhost": 4001})
	web, _ := testRootPair(t, func(linked *rootServer) { linked.web, linked.users = server.web, server.users })
	previousRoot, previousFolder, previousProgram := rootProcess, certificatesOfRoot, certbotProgram
	t.Cleanup(func() {
		rootProcess, certificatesOfRoot, certbotOfRoot, certbotProgram = previousRoot, previousFolder, nil, previousProgram
	})
	rootProcess, certificatesOfRoot, certbotOfRoot = web, server.data+"/"+issuedName, askForCertbot
	os.Mkdir(certificatesOfRoot, 0700)
	job := certbotJob{names: []string{"localhost"}, email: "a@b.co", webroot: sitesWebroot(), certDir: certificatesFolder() + "localhost", destDir: dir + "localhost/", site: true}
	if status := runCertbot(t.Context(), job); status != true {
		t.Fatal(status)
	}
	if _, err := diskCertificate(dir + "localhost/"); err != nil {
		t.Error(err)
	}
	if entries, err := os.ReadDir(certificatesOfRoot + "/localhost"); err != nil || len(entries) == 0 || dirExists(dir+certificatesDirName) {
		t.Errorf("Certbot's folder: %v %v", entries, err)
	}
	t.Setenv("FAKE_CERTBOT_MODE", "silent")
	if status, isText := runCertbot(t.Context(), job).(string); !isText || !strings.Contains(status, "wrote nothing") {
		t.Errorf("one that fails: %v", status)
	}
	job.destDir = dir + "missing/"
	if status, isText := runCertbot(t.Context(), job).(string); !isText || !strings.Contains(status, "wasn't asked for") {
		t.Errorf("without a place for the certificate: %v", status)
	}

	// What an earlier version issued in the sites directory counts as issued by Turbo
	os.MkdirAll(dir+certificatesDirName+"/old.test", 0700)
	for folder, issued := range map[string]bool{"localhost": true, "old.test": true, "new.test": false} {
		if issuedByTurbo(certificatesFolder()+folder) != issued {
			t.Errorf("%s: expected it to be issued by Turbo: %v", folder, issued)
		}
	}
}

func TestFilesOfTheWebProcessByHand(t *testing.T) {
	for _, input := range []string{"", "\x02\x00\x00\x00{}", "\x0d\x00\x00\x00{\"answers\":0}"} {
		command := turboCommand(builtTurbo(t))
		command.Args = append(command.Args, webProcessArgument)
		command.Dir, command.Env, command.Stdin = t.TempDir(), testEnviron(), strings.NewReader(input)
		output, err := command.CombinedOutput()
		if command.ProcessState == nil || command.ProcessState.ExitCode() != 1 || !strings.Contains(string(output), "only for Turbo itself") {
			t.Errorf("with %q: %v %s", input, err, output)
		}
	}
	command := turboCommand(builtTurbo(t))
	command.Args = append(command.Args, siteAccountArgument)
	command.Dir, command.Stdin = t.TempDir(), strings.NewReader("not a program")
	if output, _ := command.CombinedOutput(); command.ProcessState == nil || command.ProcessState.ExitCode() != 1 || !strings.Contains(string(output), "only for Turbo itself") {
		t.Errorf("%s by hand: %s", siteAccountArgument, output)
	}
}
