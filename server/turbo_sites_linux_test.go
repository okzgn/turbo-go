//go:build linux

package server

import (
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
