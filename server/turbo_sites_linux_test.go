//go:build linux

package server

import (
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"turbo/customNetHttp"
)

// A program goes whole to the root process: its arguments and variables, empty ones and line breaks included.
func TestProgramDescription(t *testing.T) {
	for _, program := range []customNetHttp.TurboProgram{
		{Path: "/usr/bin/php-cgi", Args: []string{"php-cgi"}, Dir: "/usr/bin", Env: []string{"A=1", "B=", "C=two\nlines", "D=ñ\xff"}},
		{Path: "/bin/dx", Args: []string{"dx", "", "-x"}, Worker: true},
	} {
		description, err := describeProgram(program)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseProgram(description)
		if len(got.Env) == 0 {
			got.Env = nil
		}
		if err != nil || !reflect.DeepEqual(got, program) {
			t.Errorf("%+v %v; expected %+v", got, err, program)
		}
	}
	if _, err := describeProgram(customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}, Env: []string{"A=1\x00B=2"}}); err == nil {
		t.Error("a variable with a zero byte would become two")
	}
	if _, err := describeProgram(customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}, Env: []string{strings.Repeat("a", maxProgram)}}); err == nil {
		t.Error("a description without an end is taken")
	}
	for _, wrong := range []string{"", "\x00", "0\x00/bin/true\x00\x001\x00true", "2\x00/bin/true\x00\x001\x00true\x00", "0\x00\x00\x001\x00true\x00", "0\x00/bin/true\x00\x000\x00",
		"0\x00/bin/true\x00\x002\x00true\x00", "0\x00/bin/true\x00\x00-1\x00true\x00", "0\x00/bin/true\x00\x0099999999999999999999\x00true\x00"} {
		if program, err := parseProgram([]byte(wrong)); err == nil {
			t.Errorf("%q is taken as %+v", wrong, program)
		}
	}
}

func FuzzProgramDescription(f *testing.F) {
	f.Add([]byte("0\x00/bin/true\x00\x001\x00true\x00A=1\x00"))
	f.Add([]byte("1\x00a\x00b\x003\x00c\x00\x00d\x00"))
	f.Fuzz(func(t *testing.T, description []byte) {
		program, err := parseProgram(description)
		if err != nil {
			return
		}
		if program.Path == "" || len(program.Args) == 0 {
			t.Fatalf("%q is taken as %+v", description, program)
		}
		if again, err := describeProgram(program); err != nil {
			t.Fatal(err)
		} else if other, err := parseProgram(again); err != nil || !reflect.DeepEqual(other, program) {
			t.Fatalf("%+v becomes %+v", program, other)
		}
	})
}

// A root process without users for the sites says why, and does nothing for them.
func TestRootProcessWithoutUsers(t *testing.T) {
	web, server := testRootPair(t)
	server.withoutUsers = "the reason"
	if problem := web.useDir(t.TempDir()); !strings.Contains(problem, "the reason") {
		t.Errorf("the sites directory: %q", problem)
	}
	for _, request := range []rootRequest{{Do: "user", Site: "a.test"}, {Do: "rename", Site: "a.test"}, {Do: "password", Site: "a.test"},
		{Do: "give", Site: "a.test", Folder: t.TempDir()}, {Do: "take", Folder: t.TempDir()}, {Do: "end", Site: "a.test"}} {
		if _, err := web.ask(request); err == nil {
			t.Errorf("%+v is done", request)
		}
	}
	if process, err := web.run("a.test", customNetHttp.TurboProgram{Path: "/bin/true", Args: []string{"true"}}); err == nil || process != nil {
		t.Errorf("a program runs: %v %v", process, err)
	}
	if len(web.programs) != 0 || len(web.waiting) != 0 {
		t.Errorf("%d programs and %d answers are still waited for", len(web.programs), len(web.waiting))
	}
}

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
	os.Symlink(outside, folder+"/link")
	inside, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	usualPermissions(inside)
	for name, expected := range map[string]fs.FileMode{"/closed": 0755 | fs.ModeDir, "/closed/inside": 0755 | fs.ModeDir, "/closed/inside/file": 0644, "/program": 0755, "/secret": 0644} {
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
	for _, folder := range []string{"localhost/@", "localhost/notes", "turbo.certificates", "turbo.panel", "turbo.dev", "backup/old", "turbo.example.com/@"} {
		os.MkdirAll(dir+folder, 0755)
	}
	for _, file := range []string{"turbo.config", "turbo.visits", "copy.zip", "localhost/privkey.pem", "localhost/fullchain.pem"} {
		os.WriteFile(dir+file, nil, 0644)
	}
	os.WriteFile(dir+"closed.txt", nil, 0600)
	keepSitesClosed(dir)
	keepSiteFolderClosed(dir, "localhost")
	for name, expected := range map[string]fs.FileMode{"": 0711, "turbo.config": 0600, "turbo.visits": 0600, "turbo.certificates": 0700, "turbo.panel": 0700, "turbo.dev": 0755,
		"localhost": 0711, "localhost/privkey.pem": 0600, "localhost/fullchain.pem": 0644, "copy.zip": 0644, "turbo.example.com": 0755} {
		if info, err := os.Stat(dir + name); err != nil || info.Mode().Perm() != expected {
			t.Errorf("%q: %v %v; expected %v", name, info.Mode().Perm(), err, expected)
		}
	}
	log := captured.String()
	for _, named := range []string{"copy.zip", "localhost/notes", dir + "backup"} {
		if !strings.Contains(log, named) {
			t.Errorf("%s isn't named:\n%s", named, log)
		}
	}
	for _, unnamed := range []string{"closed.txt", "turbo.dev", "fullchain", "backup/old", "turbo.example.com"} {
		if strings.Contains(log, unnamed) {
			t.Errorf("%s is named:\n%s", unnamed, log)
		}
	}
}

// Two sites whose @ is the same folder, or one inside the other, have the user of one of them, the same for both.
func TestSharedPublicFolder(t *testing.T) {
	dir := initForTest(t)
	outside := t.TempDir()
	os.MkdirAll(dir+"real.test/@/app/public", 0755)
	os.MkdirAll(outside+"/site/@", 0755)
	for _, site := range []string{"same.test", "inside.test", "one.test", "two.test", "alone.test"} {
		os.MkdirAll(dir+site, 0755)
	}
	os.Symlink(dir+"real.test/@", dir+"same.test/@")
	os.Symlink("../real.test/@/app/public", dir+"inside.test/@")
	os.Symlink(outside+"/site", dir+"one.test/@")
	os.Symlink(outside+"/site", dir+"two.test/@")
	os.Symlink(outside, dir+"alone.test/@")
	os.Symlink(outside+"/site", dir+"linked.test")
	checkSitesTwice(t)
	for site, expected := range map[string]string{"real.test": "", "same.test": "real.test", "inside.test": "real.test", "one.test": "alone.test", "two.test": "alone.test", "alone.test": "", "linked.test": "alone.test", "localhost": ""} {
		if got := sharedPublicFolder(dir, site); got != expected {
			t.Errorf("%s: %q; expected %q", site, got, expected)
		}
	}
	os.Remove(dir + "alone.test/@")
	for site, expected := range map[string]string{"one.test": "", "two.test": "one.test", "linked.test": "one.test"} {
		if got := sharedPublicFolder(dir, site); got != expected {
			t.Errorf("without the outer one, %s: %q; expected %q", site, got, expected)
		}
	}
	if got := closedAbove(dir+"same.test/@", systemUser{uid: ownNumber(), gid: uint32(os.Getegid())}); got != "" {
		t.Errorf("closed to its owner: %s", got)
	}
	os.Chmod(filepath.Clean(dir), 0700)
	if got := closedAbove(dir+"same.test/@", systemUser{uid: 70000, gid: 70000}); got == "" {
		t.Error("a closed folder isn't found")
	}
}
