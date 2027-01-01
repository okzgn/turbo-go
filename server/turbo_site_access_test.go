//go:build linux || windows

package server

// What the web process asks for so that each site has its permissions: a.turbo.main.sites.users.go.

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// accessNow is what is known of a site.
func accessNow(dir string, site string) siteAccess {
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	return *accessLocked(dir, site)
}

// Sites whose permissions take too long, as while a script holds their files, leave their turns to the others.
func TestTurnsOfThePermissions(t *testing.T) {
	dir := initForTest(t)
	turn := accessTurnTime
	t.Cleanup(func() { accessTurnTime = turn })
	accessTurnTime = 200 * time.Millisecond
	release := make(chan struct{})
	pretendRootProcess(t, func(request rootRequest) rootMessage {
		if request.Site != "quick.test" {
			<-release
		}
		return rootMessage{Error: "no users here"}
	})
	var slow []string
	for i := range cap(accessTurns) {
		slow = append(slow, fmt.Sprintf("slow%d.test", i))
	}
	for _, site := range append(slow, "quick.test") {
		if err := os.MkdirAll(dir+site+"/@", 0750); err != nil {
			t.Fatal(err)
		}
	}
	for _, site := range slow {
		readySite(site, "")
	}
	if !eventually(3*time.Second, func() bool { return len(accessTurns) == cap(accessTurns) }) {
		t.Fatalf("%d turns are taken", len(accessTurns))
	}
	readySite("quick.test", "")
	if !eventually(3*time.Second, func() bool { return accessNow(dir, "quick.test").problem != "" }) {
		t.Error("the slow ones keep every turn")
	}
	if now := accessNow(dir, slow[0]); !now.setting {
		t.Errorf("a slow one: %+v", now)
	}
	close(release)
	if !eventually(3*time.Second, func() bool { return accessNow(dir, slow[0]).problem != "" && len(accessTurns) == 0 }) {
		t.Errorf("%d turns are left taken: %+v", len(accessTurns), accessNow(dir, slow[0]))
	}
}

// The permissions of an upload are for the "D" that its site had: with another one meanwhile, they are set again.
func TestUploadWhileItsFoldersChange(t *testing.T) {
	u := r255UploadsSite(t)
	pretendRootProcess(t, func(rootRequest) rootMessage { return rootMessage{} })
	before := beforeUploadSwap
	t.Cleanup(func() { beforeUploadSwap = before })
	for writable, again := range map[string]bool{"": false, "cache": true} {
		siteAccesses.Lock()
		siteAccesses.sites = map[string]*siteAccess{}
		siteAccesses.Unlock()
		beforeUploadSwap = func() {
			if writable == "" {
				return
			}
			if code, body, err := post(u.base, "/admin:inside:cfgD?s=localhost&d=&a="+writable+"&b=Admin", u.token); err != nil || code != 200 {
				t.Errorf("cfgD: %d %q %v", code, body, err)
			}
			eventually(3*time.Second, func() bool { return !accessNow(sitesDir.Get(), "localhost").setting })
			siteAccesses.Lock()
			*accessLocked(sitesDir.Get(), "localhost") = siteAccess{set: true, writable: writable} // As they would be by now
			siteAccesses.Unlock()
		}
		if code, body := u.upload("index.html", "cache/page.html"); code != http.StatusOK {
			t.Fatalf("%d %q", code, body)
		}
		if now := accessNow(sitesDir.Get(), "localhost"); now.again != again || again && now.set {
			t.Errorf("with %q meanwhile: %+v", writable, now)
		}
	}
}

// Those asked for again are set also if they seem right, and once more if that is asked for meanwhile.
func TestPermissionsAskedForAgain(t *testing.T) {
	dir := initForTest(t)
	os.Chmod(dir+"localhost/@", 0750)
	var given atomic.Int32
	pretendRootProcess(t, func(request rootRequest) rootMessage {
		if request.Do != "give" {
			return rootMessage{User: "turbo-localhost", Number: uint32(os.Getegid()), Of: "localhost", Known: true}
		}
		if given.Add(1) == 1 {
			resetSiteAccess("localhost")
		}
		return rootMessage{}
	})
	settle := func(when string, wanted int32) {
		t.Helper()
		if problem := settleSite("localhost"); problem != "" {
			t.Skipf("%s, the permissions can't be set here%s", when, problem)
		}
		if got := given.Load(); got != wanted {
			t.Errorf("%s: set %d times; expected %d", when, got, wanted)
		}
	}
	settle("at first, as they are", 0)
	resetSiteAccess("localhost")
	settle("again, and once more meanwhile", 2)
	settle("nothing asked for", 2)
}
