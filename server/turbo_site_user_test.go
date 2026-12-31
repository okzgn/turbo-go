//go:build linux || windows

package server

import (
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The user of each site in the panel: what it shows, its name (cfgU) and its password (cfgK). The root process here is
// a pretended one: the accounts of the system are tested as root and as administrator (TestPanelUsersAsRoot,
// TestAdministratorPanelUsers).

// pretendedRoot answers as a root process whose sites have users, without giving them anything.
type pretendedRoot struct {
	mutex sync.Mutex
	users map[string]siteUser // By the folder of their site
	next  uint32
	asked []rootRequest // Only "rename" and "password"
}

func (root *pretendedRoot) answer(request rootRequest) (answer rootMessage) {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	parent, _, isSubdomain := strings.Cut(request.Site, "/")
	owner := request.Site
	if _, own := root.users[owner]; !own && isSubdomain {
		owner = parent
	}
	switch request.Do {
	case "user":
		account := root.users[owner]
		return rootMessage{User: account.Name, Number: account.ID, Of: owner, Password: account.Password != ""}
	case "rename", "password":
		root.asked = append(root.asked, request)
	}
	account := root.users[owner]
	switch request.Do {
	case "rename":
		for _, other := range root.users {
			if other.Name == request.Name {
				return rootMessage{Error: errUserNameTaken.Error()}
			}
		}
		switch {
		case request.Name == "" && isSubdomain:
			delete(root.users, request.Site)
			return answer
		case request.Name == "":
			request.Name = "tb-default"
		case owner != request.Site:
			root.next++
			account = siteUser{ID: root.next}
		}
		account.Name = request.Name
		root.users[request.Site] = account
	case "password":
		if len(request.Password) == 13 {
			return rootMessage{Error: "the system refuses this password"}
		}
		account.Password = request.Password
		root.users[owner] = account
	}
	return answer
}

// pretendRoot has the sites of the test with users that a pretended root process gives.
func pretendRoot(t *testing.T, users map[string]siteUser) *pretendedRoot {
	t.Helper()
	root := &pretendedRoot{users: users, next: 90000}
	ofRoot, ofWeb := testChannels(t)
	web := newRootConnection(ofWeb)
	web.stops.sendTo(make(chan os.Signal, 5))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			message, files, err := ofRoot.receive()
			if err != nil {
				return
			}
			closeAll(files...)
			var request rootRequest
			if json.Unmarshal(message, &request) != nil {
				return
			}
			answer := root.answer(request)
			answer.ID = request.ID
			encoded, _ := json.Marshal(answer)
			ofRoot.send(encoded, nil)
		}
	}()
	go web.read()
	rootBefore, stateBefore := rootProcess, isolationInUse.Load()
	rootProcess = web
	isolationInUse.Store(&isolationState{scripts: true})
	t.Cleanup(func() {
		for busy := true; busy; time.Sleep(5 * time.Millisecond) { // What sets the permissions still asks
			siteAccesses.Lock()
			busy = false
			for _, access := range siteAccesses.sites {
				busy = busy || access.setting
			}
			if !busy {
				siteAccesses.sites = map[string]*siteAccess{}
			}
			siteAccesses.Unlock()
		}
		rootProcess = rootBefore
		isolationInUse.Store(stateBefore)
		ofRoot.Close()
		ofWeb.Close()
		<-done
	})
	return root
}

// usersInPanel are "U", "UI" and "UK" of a site and its subdomains, as the panel gets them.
func usersInPanel(t *testing.T, base string, token string, domain string) map[string]string {
	t.Helper()
	code, body, err := post(base, "/admin:inside:subdomains?s="+url.QueryEscape(domain), token)
	var sites map[string]map[string]map[string]string
	if err != nil || code != 200 || json.Unmarshal([]byte(body), &sites) != nil {
		t.Fatalf("the subdomains of %s: %d %q %v", domain, code, body, err)
	}
	users := map[string]string{}
	for subdomain, members := range sites {
		settings := members["!"]
		of, _ := url.QueryUnescape(settings["UI"])
		users[subdomain] = settings["U"] + "|" + of + "|" + settings["UK"]
	}
	return users
}

// hostOf is the name with which the site of a folder is visited: "shop.a.test", of "a.test/shop".
func hostOf(site string) string {
	if domain, subdomain, isSubdomain := strings.Cut(site, "/"); isSubdomain {
		return subdomain + "." + domain
	}
	return site
}

func TestUsersInThePanel(t *testing.T) {
	dir := initForTest(t)
	os.MkdirAll(dir+"a.test/@", 0755)
	os.MkdirAll(dir+"a.test/shop/@", 0755)
	os.MkdirAll(dir+"#.wild.test/@", 0755)
	os.MkdirAll(dir+"#.wild.test/x/@", 0755)
	checkSitesTwice(t)
	serverRequestLimits.CII.Store(10000)
	base := startServer(t)
	token := login(t, base)
	act := func(action string) (int, string) {
		t.Helper()
		code, body, err := post(base, "/admin:inside:"+action, token)
		if err != nil {
			t.Fatal(err)
		}
		return code, body
	}
	for _, action := range []string{"cfgU", "cfgK"} { // Without isolation, or with something missing
		for form, expected := range map[string]string{
			"s=a.test&d=&a=&b=Admin": msgNoIsolation, "s=a.test&d=&a=": msgMissingData, "s=a.test&a=&b=Admin": msgMissingData, "s=a.test&d=&b=Admin": msgMissingData,
			"s=none.test&d=&a=&b=Admin": "Site not found", "s=a.test&d=none&a=&b=Admin": "Subdomain not found",
		} {
			if code, body := act(action + "?" + form); code != 400 || !strings.HasPrefix(body, expected) {
				t.Errorf("%s %s: %d %q; expected 400 %q", action, form, code, body, expected)
			}
		}
	}
	if users := usersInPanel(t, base, token, "a.test"); users[""] != "||0" || users["shop"] != "||0" {
		t.Errorf("without isolation: %v", users)
	}

	root := pretendRoot(t, map[string]siteUser{"a.test": {Name: "tb-first", ID: 90000}, "#.wild.test": {Name: "tb-wild", ID: 80000}})
	reviewSites()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		if users := usersInPanel(t, base, token, "a.test"); users[""] == "tb-first||0" && users["shop"] == "tb-first|a.test|0" {
			break
		} else if time.Since(start) > 5*time.Second {
			t.Fatalf("the users that the root process says: %v", users)
		}
	}
	settleSite("#.wild.test/x")
	if users := usersInPanel(t, base, token, "*.wild.test"); users["x"] != "tb-wild|*.wild.test|0" {
		t.Errorf("a subdomain of a wildcard: %v", users)
	}
	for _, test := range []struct {
		action   string
		code     int
		answer   string
		of, shop string
	}{
		{"cfgU?s=a.test&d=&a=root&b=Admin", 400, "Invalid user name", "tb-first||0", "tb-first|a.test|0"},
		{"cfgU?s=a.test&d=&a=tb-UPPER&b=Admin", 400, "Invalid user name", "tb-first||0", "tb-first|a.test|0"},
		{"cfgU?s=a.test&d=&a=tb-wild&b=Admin", 400, "User name taken", "tb-first||0", "tb-first|a.test|0"},
		{"cfgU?s=a.test&d=shop&a=&b=Admin", 400, "User name unchanged", "tb-first||0", "tb-first|a.test|0"},
		{"cfgU?s=a.test&d=&a=tb-a&b=Admin", 200, "User renamed", "tb-a||0", "tb-a|a.test|0"},
		{"cfgK?s=a.test&d=shop&a=a-long-password&b=Admin", 400, "This subdomain uses the user of its site", "tb-a||0", "tb-a|a.test|0"},
		{"cfgK?s=a.test&d=&a=refused-by-it&b=Admin", 400, "The system refuses this password", "tb-a||0", "tb-a|a.test|0"},
		{"cfgK?s=a.test&d=&a=a-long+%2B-password&b=Admin", 200, "Password saved", "tb-a||1", "tb-a|a.test|1"},
		{"cfgU?s=a.test&d=shop&a=tb-shop&b=Admin", 200, "The subdomain has its own user now", "tb-a||1", "tb-shop||0"},
		{"cfgU?s=a.test&d=shop&a=tb-shop2&b=Admin", 200, "User renamed", "tb-a||1", "tb-shop2||0"},
		{"cfgK?s=a.test&d=&a=&b=Admin", 200, "Password removed", "tb-a||0", "tb-shop2||0"},
		{"cfgU?s=a.test&d=shop&a=&b=Admin", 200, "The subdomain uses the user of its site", "tb-a||0", "tb-a|a.test|0"},
	} {
		code, body := act(test.action)
		if code != test.code || !strings.HasPrefix(body, test.answer) {
			t.Errorf("%s: %d %q; expected %d %q", test.action, code, body, test.code, test.answer)
		}
		if users := usersInPanel(t, base, token, "a.test"); users[""] != test.of || users["shop"] != test.shop {
			t.Errorf("after %s: %v; expected %q and %q", test.action, users, test.of, test.shop)
		}
	}
	root.mutex.Lock()
	var passwords []string
	for _, request := range root.asked {
		if request.Do == "password" {
			passwords = append(passwords, request.Password)
		}
	}
	asked := len(root.asked)
	root.mutex.Unlock()
	if strings.Join(passwords, "|") != "refused-by-it|a-long +-password|" {
		t.Errorf("the passwords asked for: %q", passwords)
	}
	withReadLock(func() {
		if config := createDefaultConfig(true, false, true); strings.Contains(config, `"UK"`) || strings.Contains(config, "tb-") {
			t.Errorf("turbo.config has the users: %s", config)
		}
	})

	// A session that ends before the action is applied changes nothing
	applied := beforeActionApplied
	defer func() { beforeActionApplied = applied }()
	beforeActionApplied = func() { withGlobalLock(closeSessionsLocked) }
	for _, action := range []string{"cfgU?s=a.test&d=&a=tb-late&b=Admin", "cfgK?s=a.test&d=&a=another-password&b=Admin"} {
		token = login(t, base)
		if _, body := act(action); strings.HasPrefix(body, "User renamed") || strings.HasPrefix(body, "Password saved") {
			t.Errorf("%s is applied without a session: %q", action, body)
		}
	}
	root.mutex.Lock()
	defer root.mutex.Unlock()
	if len(root.asked) != asked {
		t.Errorf("without a session, the root process is asked for %+v", root.asked[asked:])
	}
}

// While a subdomain goes from a user to another, its scripts wait: they would start with one, on what is of the other.
func TestScriptsWaitForTheUser(t *testing.T) {
	dir := initForTest(t)
	os.MkdirAll(dir+"a.test/shop/@", 0755)
	os.MkdirAll(dir+"a.test/@", 0755)
	checkSitesTwice(t)
	pretendRoot(t, map[string]siteUser{"a.test": {Name: "tb-first", ID: 90000}})
	release, held := holdSite("a.test/shop")
	if !held {
		t.Fatal("it isn't held")
	}
	if _, _, ready := siteScripts("a.test/shop", ""); ready {
		t.Error("a script starts meanwhile")
	}
	siteAccesses.Lock()
	setting := siteAccesses.sites["a.test/shop"].setting
	siteAccesses.Unlock()
	if !setting {
		t.Error("something else can set its permissions meanwhile")
	}
	release()
	siteAccesses.Lock()
	access := siteAccesses.sites["a.test/shop"]
	if access.setting || access.set {
		t.Errorf("once released: %+v; expected its permissions to be set again", access)
	}
	access.setting = true // They are being
	siteAccesses.Unlock()
	release() // As renameSiteUser does when it returns
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	if !access.setting {
		t.Error("released twice, it says that they aren't being set")
	}
	access.setting = false
}
