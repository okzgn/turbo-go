//go:build linux

package server

import (
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// Who opened a connection from this machine, over IPv4 and IPv6, is found among those of the system.
func TestConnectionUser(t *testing.T) {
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
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		if number, err := connectionUser(server.RemoteAddr().String(), server.LocalAddr().String()); err != nil || number != ownNumber() {
			t.Errorf("%s: %d %v; expected %d", target, number, err, ownNumber())
		}
	}
	if number, err := connectionUser("127.0.0.1:1", "127.0.0.1:2"); err == nil {
		t.Errorf("one that isn't there is of %d", number)
	}
	for text, expected := range map[string]string{"0100007F:0050": "127.0.0.1:80", "00000000000000000000000001000000:01BB": "[::1]:443", "0000000000000000FFFF00000100007F:0050": "[::ffff:127.0.0.1]:80"} {
		if got, err := procAddress(text); err != nil || got != netip.MustParseAddrPort(expected) {
			t.Errorf("%s: %v %v; expected %s", text, got, err, expected)
		}
	}
	for _, wrong := range []string{"", ":", "0100007F", "0100007F:", "0100007:0050", "0100007F01:0050", "sl:0050"} {
		if got, err := procAddress(wrong); err == nil {
			t.Errorf("%q is %v", wrong, got)
		}
	}
}

// What is in an @ gets the usual permissions, without following links.
func TestUsualPermissions(t *testing.T) {
	folder, outside := t.TempDir(), t.TempDir()+"/outside"
	os.WriteFile(outside, nil, 0600)
	os.MkdirAll(folder+"/closed/inside", 0755)
	os.WriteFile(folder+"/closed/inside/file", nil, 0666)
	os.Chmod(folder+"/closed/inside/file", 0666)
	os.WriteFile(folder+"/program", nil, 0700)
	os.WriteFile(folder+"/secret", nil, 0600)
	os.Chmod(folder+"/closed/inside", 0777|fs.ModeSetgid)
	os.Chmod(folder+"/closed", 0)
	os.Mkdir(folder+"/caf\xe9", 0700) // Not UTF-8
	os.WriteFile(folder+"/caf\xe9/men\xfa", nil, 0600)
	os.Symlink(outside, folder+"/link")
	inside, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	if err := usualPermissions(inside); err != nil {
		t.Error(err)
	}
	for name, expected := range map[string]fs.FileMode{"/closed": 0755 | fs.ModeDir, "/closed/inside": 0755 | fs.ModeDir, "/closed/inside/file": 0644, "/program": 0755, "/secret": 0644, "/caf\xe9": 0755 | fs.ModeDir, "/caf\xe9/men\xfa": 0644} {
		if info, err := os.Lstat(folder + name); err != nil || info.Mode() != expected {
			t.Errorf("%s: %v %v; expected %v", name, info.Mode(), err, expected)
		}
	}
	if info, _ := os.Stat(outside); info.Mode() != 0600 {
		t.Errorf("a file outside, through a link: %v", info.Mode())
	}
}

// What Turbo has next to the sites is closed, and what someone else keeps there is named.
func TestKeepSitesClosed(t *testing.T) {
	dir := initForTest(t)
	captured := captureLog(t)
	for _, folder := range []string{"localhost/@", "localhost/notes", "turbo.certificates", "turbo.panel", "turbo.dev", "backup/old", "turbo.example.com/@",
		"old_copy/@", "copies/example.com/@", "kept.test/@"} { // turbo.example.com and kept.test are sites that were closed
		os.MkdirAll(dir+folder, 0755)
	}
	os.Chmod(dir+"turbo.example.com/@", 0750)
	os.Chmod(dir+"kept.test/@", 0750)
	for _, file := range []string{"turbo.config", "turbo.visits", "copy.zip", "localhost/privkey.pem", "localhost/fullchain.pem"} {
		os.WriteFile(dir+file, nil, 0644)
	}
	os.WriteFile(dir+"closed.txt", nil, 0600)
	os.WriteFile(dir+"turbo.sh", nil, 0755)
	keepSitesClosed(dir)
	keepSiteFolderClosed(dir, "localhost")
	for name, expected := range map[string]fs.FileMode{"": 0711, "turbo.sh": 0700, "turbo.config": 0600, "turbo.visits": 0600, "turbo.certificates": 0700, "turbo.panel": 0700, "turbo.dev": 0755,
		"localhost": 0711, "localhost/privkey.pem": 0600, "localhost/fullchain.pem": 0644, "copy.zip": 0644, "turbo.example.com": 0755} {
		if info, err := os.Stat(dir + name); err != nil || info.Mode().Perm() != expected {
			t.Errorf("%q: %v %v; expected %v", name, info.Mode().Perm(), err, expected)
		}
	}
	log := captured.String()
	for _, named := range []string{"copy.zip", "localhost/notes", dir + "backup", dir + "old_copy", dir + "copies"} {
		if !strings.Contains(log, named) {
			t.Errorf("%s isn't named:\n%s", named, log)
		}
	}
	for _, unnamed := range []string{"closed.txt", "turbo.dev", "fullchain", "backup/old", "turbo.example.com", "kept.test"} {
		if strings.Contains(log, unnamed) {
			t.Errorf("%s is named:\n%s", unnamed, log)
		}
	}
}

// The keys and the settings put in the sites directory by hand are closed on the next review, not only at the start.
func TestSecretsPutByHand(t *testing.T) {
	dir := initForTest(t)
	os.MkdirAll(dir+"localhost/@", 0750)
	os.Chmod(dir+"localhost/@", 0750)
	savedRoot, savedState := rootProcess, isolationInUse.Load()
	rootProcess = &rootConnection{}
	isolationInUse.Store(&isolationState{scripts: true})
	siteAccesses.Lock()
	siteAccesses.dir, siteAccesses.sites = dir, map[string]*siteAccess{"localhost": {account: siteUser{ID: uint32(os.Getegid())}, set: true}}
	siteAccesses.Unlock()
	t.Cleanup(func() {
		rootProcess = savedRoot
		isolationInUse.Store(savedState)
		siteAccesses.Lock()
		siteAccesses.sites = map[string]*siteAccess{}
		siteAccesses.Unlock()
	})
	secrets := []string{"turbo.config", "privkey.pem", "localhost/privkey.pem", "localhost/privkey.pem.old", "localhost/privkey2.pem", "old/privkey.pem", "old/shop/privkey-old.pem"}
	os.MkdirAll(dir+"old/shop", 0755)
	for _, name := range append(slices.Clone(secrets), "localhost/fullchain.pem") {
		os.WriteFile(dir+name, nil, 0644)
		os.Chmod(dir+name, 0644)
	}
	reviewSites()
	for _, name := range append(secrets, "localhost/fullchain.pem") {
		wanted := map[bool]fs.FileMode{true: 0644, false: 0600}[name == "localhost/fullchain.pem"]
		if info, err := os.Stat(dir + name); err != nil || info.Mode().Perm() != wanted {
			t.Errorf("%s: %v %v; expected %v", name, info.Mode().Perm(), err, wanted)
		}
	}
}

// A script can leave folders inside others as deep as it wants: the time that they take is that of what they are, and
// what no path reaches isn't followed, neither to delete it.
func TestFoldersTooDeep(t *testing.T) {
	folder := t.TempDir() + "/site"
	os.Mkdir(folder, 0755)
	deepest, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	name, levels := strings.Repeat("d", 15), 0
	for ; levels < 3000; levels++ {
		deepest.Mkdir(name, 0700)
		next, err := deepest.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		deepest.Close()
		deepest = next
	}
	deepest.Close()
	t.Cleanup(func() { exec.Command("rm", "-rf", folder).Run() })
	inside, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	seen, started := 0, time.Now()
	walk := &folderWalk{see: func(*os.Root, string, string, fs.FileInfo) bool { seen++; return true }}
	walk.inside(inside, "")
	if seen != syscall.PathMax/(len(name)+1)+1 || walk.failure != errTooDeep || time.Since(started) > time.Second {
		t.Errorf("%d folders of %d seen in %s: %v", seen, levels, time.Since(started), walk.failure)
	}
	pretendRootProcess(t, func(rootRequest) rootMessage { return rootMessage{} })
	started = time.Now()
	if err := removeTree(folder); err == nil || !strings.HasSuffix(err.Error(), "sudo rm -rf "+folder) || time.Since(started) > time.Second {
		t.Errorf("deleted in %s: %v", time.Since(started), err)
	}
}

// A folder is opened without links, also one that a script puts in its way meanwhile.
func TestOpenWithoutLinksWhileItChanges(t *testing.T) {
	exchange := map[string]uintptr{"amd64": 316, "arm64": 276}[runtime.GOARCH] // renameat2
	if exchange == 0 {
		t.Skip("without the number of renameat2")
	}
	public := t.TempDir()
	os.MkdirAll(public+"/wp-content/uploads", 0755)
	os.MkdirAll(public+"/wp-content/private", 0755)
	os.Symlink("private", public+"/wp-content/swap")
	inside, err := os.OpenRoot(public)
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	wanted, err := os.Stat(public + "/wp-content/uploads")
	if err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { // Exchanges uploads with the link to private, as fast as it can
		defer close(done)
		from, _ := syscall.BytePtrFromString(public + "/wp-content/uploads")
		to, _ := syscall.BytePtrFromString(public + "/wp-content/swap")
		here := -100 // AT_FDCWD
		for {
			select {
			case <-stop:
				return
			default:
				syscall.Syscall6(exchange, uintptr(here), uintptr(unsafe.Pointer(from)), uintptr(here), uintptr(unsafe.Pointer(to)), 2 /*RENAME_EXCHANGE*/, 0)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	refused := 0
	for range 20000 {
		opened, err := openWithoutLinks(inside, "wp-content/uploads")
		if err != nil {
			refused++
			continue
		}
		info, err := opened.Stat(".")
		opened.Close()
		if err != nil || !os.SameFile(info, wanted) {
			t.Fatalf("another folder was opened: %v", err)
		}
	}
	t.Logf("%d of 20000 refused, as a link was there", refused)
}

// The root process gives and takes back folders of the sites directory, and none that leads to it, above it or to what
// Turbo keeps there.
func TestOpenFolderOfSites(t *testing.T) {
	base := t.TempDir()
	dir := base + "/sites/"
	for _, folder := range []string{"sites/a.test/@", "sites/" + certificatesDirName, "elsewhere"} {
		os.MkdirAll(base+"/"+folder, 0755)
	}
	os.Symlink(base+"/elsewhere", dir+"deployed.test") // Also a site that is elsewhere
	os.Symlink(dir, dir+"a.test/all")
	os.Symlink(base, dir+"above")
	os.Symlink(dir+certificatesDirName, dir+"keys")
	server := &rootServer{web: systemUser{name: "me", uid: ownNumber(), gid: uint32(os.Getegid())}}
	server.dir.Set(dir)
	for folder, allowed := range map[string]bool{dir + "a.test/@": true, dir + "deployed.test": true, base + "/sites/../elsewhere": false,
		base + "/elsewhere": false, dir: false, dir + "a.test/all": false, dir + "above": false, dir + "keys": false, dir + certificatesDirName: false} {
		inside, err := server.openFolder(folder)
		if (err == nil) != allowed {
			t.Errorf("%s: %v; expected it to be allowed: %v", folder, err, allowed)
		}
		if inside != nil {
			inside.Close()
		}
	}
}

// The numbers that the @ of the sites belong to, also those of subdomains and of sites deployed through a link.
func TestNumbersOfFolders(t *testing.T) {
	base := t.TempDir()
	dir := base + "/sites/"
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	other := -1 // A group of ours that no folder has but the one given to it
	for _, group := range groups {
		if group != os.Getegid() {
			other = group
		}
	}
	if other < 0 {
		t.Skip("needs a second group")
	}
	os.MkdirAll(dir+"a.test/shop/@", 0750)
	os.MkdirAll(base+"/deployed/@", 0750)
	os.Symlink(base+"/deployed", dir+"b.test")
	for _, folder := range []string{dir + "a.test/shop/@", base + "/deployed/@"} {
		if numbers := numbersOfFolders(dir); numbers[uint32(other)] {
			t.Fatalf("the number of no folder: %v", numbers)
		}
		if err := os.Chown(folder, -1, other); err != nil {
			t.Fatal(err)
		}
		if numbers := numbersOfFolders(dir); !numbers[uint32(other)] || !numbers[ownNumber()] {
			t.Errorf("%s: %v; expected its group %d", folder, numbers, other)
		}
		os.Chown(folder, -1, os.Getegid())
	}
	if numbers := numbersOfFolders(""); len(numbers) != 0 {
		t.Errorf("without a sites directory: %v", numbers)
	}
}

// The numbers of the accounts and the groups of the system are taken, that of no one isn't.
func TestNumberTaken(t *testing.T) {
	for number, taken := range map[uint32]bool{0: true, ownNumber(): true, highestSiteNumber - 1: false} {
		if numberTaken("passwd", number) != taken {
			t.Errorf("the account %d: expected taken %v", number, taken)
		}
	}
	if !numberTaken("group", 0) || numberTaken("group", highestSiteNumber-1) {
		t.Error("the groups")
	}
}

// The panel says why a preprocessor that is in a folder closed to Turbo can't be used.
func TestPreprocessorThatTurboCantReach(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reaches everything")
	}
	initForTest(t)
	base := startServer(t)
	token := login(t, base)
	folder := t.TempDir() + "/closed"
	os.Mkdir(folder, 0700)
	os.WriteFile(folder+"/program", nil, 0755)
	add := func(program string) string {
		t.Helper()
		_, body, _ := post(base, "/admin:inside:addPreprocessor?"+url.Values{"s": {"localhost"}, "d": {""}, "a": {"x"}, "b": {program}, "c": {"Admin"}}.Encode(), token)
		return body
	}
	os.Chmod(folder, 0)
	t.Cleanup(func() { os.Chmod(folder, 0700) })
	if got := add(folder + "/program"); !strings.Contains(got, "Preprocessor not found. The user that Turbo runs as can't look at it") {
		t.Errorf("in a closed folder: %q", got)
	}
	os.Chmod(folder, 0700)
	if got := add(folder + "/missing"); !strings.Contains(got, "Preprocessor not found") || strings.Contains(got, "can't look at it") {
		t.Errorf("one that isn't there: %q", got)
	}
}

// A folder above an @ that its user can't go through is found.
func TestClosedAbove(t *testing.T) {
	dir := initForTest(t)
	os.MkdirAll(dir+"real.test/@", 0755)
	os.Mkdir(dir+"same.test", 0755)
	os.Symlink("../real.test/@", dir+"same.test/@")
	if got := closedAbove(dir+"same.test/@", systemUser{uid: ownNumber(), gid: uint32(os.Getegid())}); got != "" {
		t.Errorf("closed to its owner: %s", got)
	}
	os.Chmod(filepath.Clean(dir), 0700)
	if got := closedAbove(dir+"same.test/@", systemUser{uid: 70000, gid: 70000}); got == "" {
		t.Error("a closed folder isn't found")
	}
}
