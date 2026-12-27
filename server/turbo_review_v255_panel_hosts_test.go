package server

// The tests of I26 of the review of v2.5.5: a host where the panel answers, which no site served, went to the wildcard of
// another site once the one that it was under was deleted, or its folder went, and nothing said so until the next start: the
// pages of that site shared the panel's origin.

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
)

// r255PanelAt is a server whose panel answers on a host of its own (PA), with the sites of some folders.
type r255PanelAt struct {
	t                      *testing.T
	dir, base, host, token string
	logs                   *syncBuffer
}

// r255PanelOn makes the folders of the sites and has the panel answer only on host: with pa in PA, set from there. A folder
// of a subdomain alone is that of a domain whose own @ went.
func r255PanelOn(t *testing.T, host string, pa string, folders ...string) *r255PanelAt {
	t.Helper()
	r255QuickPasswords(t)
	p := &r255PanelAt{t: t, dir: initForTest(t), host: host}
	if err := os.RemoveAll(p.dir + "localhost"); err != nil { // The site of every test
		t.Fatal(err)
	}
	r255SiteFolders(t, p.dir, "/index.html", folders...)
	for _, folder := range folders {
		if domain, _, isSubdomain := strings.Cut(folder, "/"); isSubdomain && !slices.Contains(folders, domain) {
			r255SiteFolders(t, p.dir, "/index.html", domain)
			defer func() {
				if err := errors.Join(os.RemoveAll(p.dir+domain+"/@"), updateSettings(true)); err != nil {
					t.Fatal(err)
				}
				p.logs.Reset()
			}()
		}
	}
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	p.base = startServer(t)
	serverRequestLimits.CII.Store(1 << 40) // It asks more at once than a client may
	p.token = login(t, p.base)             // On localhost: elsewhere, the default password doesn't sign in
	p.logs = captureLog(t)
	if pa != "" {
		p.ask(200, "Panel hosts and networks saved", "setPA", "a", pa, "b", "Admin")
	}
	return p
}

// ask asks the panel for an action, and checks the code of its answer and that it has text.
func (p *r255PanelAt) ask(code int, text string, action string, values ...string) {
	p.t.Helper()
	form := url.Values{}
	for i := 0; i < len(values); i += 2 {
		form.Set(values[i], values[i+1])
	}
	if got, answer := postHost(p.t, p.base, p.host, "/admin:inside:"+action+"?"+form.Encode(), p.token); got != code || !strings.Contains(answer, text) {
		p.t.Errorf("%s %q: %d %q; expected %d with %q", action, values, got, answer, code, text)
	}
}

// sharing are the warnings in the log of a site on a host where the panel answers, since the last call.
func (p *r255PanelAt) sharing() (warned []string) {
	for _, line := range strings.Split(p.logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, "where the panel answers") {
			warned = append(warned, line)
		}
	}
	p.logs.Reset()
	return warned
}

// I26: a site isn't deleted from the panel while another would then serve a host where the panel answers. Refused, it stays
// as it was, with its files; and it is deleted once the panel has another host, or if no site would take that one.
func TestR255_I26_WhatIsDeleted(t *testing.T) {
	for _, c := range []struct {
		host, pa        string
		folders         []string
		site, subdomain string // The one deleted
		taker           string // Who would serve host without it, if anyone
	}{
		{"panel.b.example.com", "panel.b.example.com", []string{"b.example.com", "example.com", "example.com/#"}, "b.example.com", "", "*.example.com"},
		{"panel.b.example.com", "10.0.0.0/8,panel.b.example.com,127.0.0.0/8", []string{"b.example.com", "example.com/#"}, "b.example.com", "", "*.example.com"},
		{"admin.example.com", "admin.example.com", []string{"example.com", "example.com/www", "#", "#/#"}, "example.com", "", "*.*"},
		{"admin.example.com", "admin.example.com", []string{"example.com/www", "#/#"}, "example.com", "www", "*.*"}, // The last one of its domain
		{"x.y.example.com", "x.y.example.com", []string{"#.example.com", "#/#"}, "*.example.com", "", "*.*"},
		{"localhost", "127.0.0.0/8", []string{"localhost/www", "#"}, "localhost", "www", "*"}, // PA of networks: the panel is on localhost
		{"admin.example.com", "admin.example.com", []string{"example.com/www", "example.com/shop", "#/#"}, "example.com", "www", ""},
		{"admin.example.com", "admin.example.com", []string{"example.com", "#", "#.test"}, "example.com", "", ""}, // Names of one label only, and of another domain
		{"admin.example.com", "admin.example.com", []string{"example.com", "other.test", "#/#"}, "other.test", "", ""},
		{"admin.example.com", "admin.example.com", []string{"example.com", "#", "#/#"}, "*", "", ""},
		{"admin.example.com", "", []string{"example.com", "#/#"}, "example.com", "", ""}, // Without PA it is on every host
		{"localhost", "", []string{"localhost/www", "#"}, "localhost", "www", ""},
		{"admin.example.com", "127.0.0.0/8,admin.example.com", []string{"example.com", "localhost/www", "#"}, "localhost", "www", ""}, // With a host, only there
	} {
		p := r255PanelOn(t, c.host, c.pa, c.folders...)
		p.sharing() // With PA of networks, a site * has the IP addresses of the panel from the start
		if answers := r255Answers(t, p.base, "/", c.host); answers != c.host+": 404\n" {
			t.Fatalf("%q: a site serves the panel's host: %s", c.folders, answers)
		}
		name := joinedSite(c.subdomain, c.site)
		asked := strings.ReplaceAll(name, "*", "any")
		before := r255Answers(t, p.base, "/", asked)
		if c.taker != "" {
			p.ask(400, "Without "+name+", the site "+c.taker+" would serve "+c.host+", where the panel answers", "delSite", "s", c.site, "d", c.subdomain, "b", "Admin")
			if after := r255Answers(t, p.base, "/", asked, c.host); after != before+c.host+": 404\n" || strings.Contains(before, "404") {
				t.Errorf("%q, %s not deleted:\n%swas:\n%s", c.folders, name, after, before)
			}
			if state := r255Site(c.site, c.subdomain); state != "active" {
				t.Errorf("%q, %s not deleted, and it is %s", c.folders, name, state)
			}
			continue
		}
		p.ask(200, "deleted", "delSite", "s", c.site, "d", c.subdomain, "b", "Admin")
		if state := r255Site(c.site, c.subdomain); state != "none" {
			t.Errorf("%q, %s deleted, and it is %s", c.folders, name, state)
		}
		if answers := r255Answers(t, p.base, "/", c.host); c.pa != "" && answers != c.host+": 404\n" {
			t.Errorf("%q, %s deleted: a site serves the panel's host: %s", c.folders, name, answers)
		}
		if warned := p.sharing(); warned != nil {
			t.Errorf("%q, %s deleted: %q", c.folders, name, warned)
		}
	}
}

// I26: with another host for the panel, or without the wildcard that would take it, the site is deleted.
func TestR255_I26_HowItIsDeletedThen(t *testing.T) {
	p := r255PanelOn(t, "admin.example.com", "admin.example.com", "example.com", "other.test", "#", "#/#")
	remove := []string{"s", "example.com", "d", "", "b", "Admin"}
	p.ask(400, "use another host for the panel (PA) first", "delSite", remove...)
	p.ask(200, "Panel hosts and networks saved", "setPA", "a", "admin.example.com,panel.other.test", "b", "Admin")
	p.ask(400, "would serve admin.example.com", "delSite", remove...)
	p.host = "panel.other.test"
	p.ask(200, "Panel hosts and networks saved", "setPA", "a", "panel.other.test", "b", "Admin")
	p.ask(200, "Site deleted", "delSite", remove...)
	if answers := r255Answers(t, p.base, "/", "admin.example.com"); answers != "admin.example.com: #/#\n" {
		t.Errorf("without example.com: %s", answers)
	}

	p = r255PanelOn(t, "admin.example.com", "admin.example.com", "example.com", "#", "#/#")
	p.ask(400, "the site *.* would serve admin.example.com", "delSite", remove...)
	p.ask(200, "Site deleted", "delSite", "s", "*", "d", "", "b", "Admin")
	p.ask(200, "Site deleted", "delSite", remove...)
	if warned := p.sharing(); warned != nil {
		t.Errorf("%q", warned)
	}
}

// I26: a site that serves a host where the panel answers, as turbo.config or the disk may have it, is deleted: that is how
// it is put right. If another one takes that host, the log says so.
func TestR255_I26_OneThatSharesItAlready(t *testing.T) {
	p := r255PanelOn(t, "panel.test", "panel.test", "other.test")
	r255SiteFolders(t, p.dir, "/index.html", "panel.test", "#.test")
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	if warned := p.sharing(); warned != nil {
		t.Errorf("of the sites that come, the reload says it another way (warnPanelOrigin), and this too: %q", warned)
	}
	p.ask(200, "Site deleted", "delSite", "s", "other.test", "d", "", "b", "Admin")
	if warned := p.sharing(); warned != nil {
		t.Errorf("other.test deleted, and panel.test has its host as before: %q", warned)
	}
	p.ask(200, "Site deleted", "delSite", "s", "panel.test", "d", "", "b", "Admin")
	if warned := p.sharing(); len(warned) != 1 || !strings.Contains(warned[0], "The site *.test now serves panel.test") {
		t.Errorf("panel.test deleted, and *.test has its host: %q", warned)
	}
	p.ask(200, "Site deleted", "delSite", "s", "*.test", "d", "", "b", "Admin")
	if answers := r255Answers(t, p.base, "/", "panel.test"); answers != "panel.test: 404\n" {
		t.Errorf("without any of them: %s", answers)
	}
	if warned := p.sharing(); warned != nil {
		t.Errorf("without any of them: %q", warned)
	}
}

// I26: a site only kept, without its @, is forgotten once its folder is gone, with the subdomains that Turbo hasn't missed
// yet: not while they keep a host where the panel answers from another site.
func TestR255_I26_OneOnlyKept(t *testing.T) {
	p := r255PanelOn(t, "admin.example.com", "admin.example.com", "example.com/www", "#/#")
	if err := os.RemoveAll(p.dir + "example.com"); err != nil {
		t.Fatal(err)
	}
	remove := []string{"s", "example.com", "d", "", "b", "Admin"}
	p.ask(400, "Without example.com, the site *.* would serve admin.example.com, where the panel answers", "delSite", remove...)
	if root, www := r255Site("example.com", ""), r255Site("example.com", "www"); root != "kept" || www != "active" {
		t.Errorf("not deleted, example.com is %s and its www, %s", root, www)
	}
	if warned := p.sharing(); warned != nil {
		t.Errorf("not deleted: %q", warned)
	}
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	if warned := p.sharing(); len(warned) != 1 || !strings.Contains(warned[0], "The site *.* now serves admin.example.com") {
		t.Errorf("once Turbo misses its folder: %q", warned)
	}
	p.ask(200, "Site deleted: Turbo forgets the settings it kept for it", "delSite", remove...)
	if warned := p.sharing(); warned != nil {
		t.Errorf("deleted then: %q", warned)
	}
}

// I26: the panel may be given, while a site is being deleted, a host that this one keeps from another: the log says it.
func TestR255_I26_AHostSetMeanwhile(t *testing.T) {
	p := r255PanelOn(t, "panel.other.test", "panel.other.test", "example.com", "other.test", "#/#")
	rename := renameFile
	t.Cleanup(func() { renameFile = rename })
	renameFile = func(from, to string) error {
		p.ask(200, "Panel hosts and networks saved", "setPA", "a", "panel.other.test,admin.example.com", "b", "Admin")
		return rename(from, to)
	}
	p.ask(200, "Site deleted", "delSite", "s", "example.com", "d", "", "b", "Admin")
	if warned := p.sharing(); len(warned) != 1 || !strings.Contains(warned[0], "The site *.* now serves admin.example.com") {
		t.Errorf("%q", warned)
	}
}

// I26: nothing refuses that the folder of a site goes: the log says then, once, which site has the panel's host.
func TestR255_I26_AFolderThatGoes(t *testing.T) {
	p := r255PanelOn(t, "admin.example.com", "admin.example.com", "example.com", "example.com/www", "other.test", "#/#")
	look := func(when string, warnings int) {
		t.Helper()
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
		warned := p.sharing()
		if len(warned) != warnings || warnings == 1 && !strings.Contains(warned[0], "The site *.* now serves admin.example.com") {
			t.Errorf("%s: %q; expected %d", when, warned, warnings)
		}
	}
	away := p.dir + "away/"
	if err := os.Mkdir(away, 0755); err != nil {
		t.Fatal(err)
	}
	look("with every folder there", 0)
	r255Move(t, p.dir+"other.test", away+"other.test")
	look("without that of another site", 0)
	r255Move(t, p.dir+"example.com/@", away+"@")
	look("without its @, with its subdomain there", 0)
	r255Move(t, p.dir+"example.com", away+"example.com")
	look("without its folder", 1)
	if answers := r255Answers(t, p.base, "/", "admin.example.com"); answers != "admin.example.com: #/#\n" {
		t.Errorf("without its folder: %s", answers)
	}
	look("still without it", 0)
	r255Move(t, away+"example.com", p.dir+"example.com")
	look("with its folder back", 0)
	if answers := r255Answers(t, p.base, "/", "admin.example.com"); answers != "admin.example.com: 404\n" {
		t.Errorf("with its folder back: %s", answers)
	}
	r255Move(t, p.dir+"example.com", away+"example.com")
	look("without it again", 1)
	r255Move(t, away+"example.com", p.dir+"example.com")
	look("with its folder back again", 0)
	r255Move(t, p.dir+"example.com", away+"example.com")
	r255SiteFolders(t, p.dir, "/index.html", "#.example.com/admin", "x.admin.example.com")
	look("with other sites near it instead", 1)
}

// I26: which site has the panel's host is looked at once the reload is done: one that comes may keep it as the one that goes.
func TestR255_I26_AFolderForAnother(t *testing.T) {
	p := r255PanelOn(t, "panel.b.example.com", "panel.b.example.com", "b.example.com", "#/#")
	r255Move(t, p.dir+"b.example.com", p.dir+"example.com")
	if err := updateSettings(true); err != nil {
		t.Fatal(err)
	}
	if answers := r255Answers(t, p.base, "/", "example.com", "b.example.com", "panel.b.example.com"); answers != "example.com: b.example.com\nb.example.com: 404\npanel.b.example.com: 404\n" {
		t.Errorf("with example.com instead of b.example.com:\n%s", answers)
	}
	if warned := p.sharing(); warned != nil {
		t.Errorf("%q", warned)
	}
}

// I26: www.<site>, redirected to the site, goes to a wildcard that covers it once it isn't redirected: with the panel on
// that name, it stays redirected.
func TestR255_I26_TheRedirectionOfWWW(t *testing.T) {
	p := r255PanelOn(t, "www.example.com", "", "example.com", "#.example.com", "b.example.com", "b.example.com/www")
	redirected := func(site, value string) []string { return []string{"s", site, "d", "", "a", value} }
	for _, site := range []string{"example.com", "b.example.com"} {
		p.ask(200, "Redirect to root enabled", "cfgR", redirected(site, "1")...)
	}
	p.ask(200, "Panel hosts and networks saved", "setPA", "a", "www.example.com", "b", "Admin")
	p.ask(400, "the site *.example.com would serve www.example.com, where the panel answers", "cfgR", redirected("example.com", "0")...)
	p.ask(400, "the site *.example.com would serve www.example.com, where the panel answers", "delSite", "s", "example.com", "d", "", "b", "Admin")
	p.ask(200, "Redirect to root disabled", "cfgR", redirected("b.example.com", "0")...)
	expected := "example.com: example.com\nwww.example.com: to http://example.com/\nwww.b.example.com: b.example.com/www\n"
	if answers := r255Answers(t, p.base, "/", "example.com", "www.example.com", "www.b.example.com"); answers != expected {
		t.Errorf("%sexpected:\n%s", answers, expected)
	}
	withGlobalLock(func() { // As turbo.config says it: nothing in it is refused for this, the log warns
		if applied, message := siteSSLSettingCheckers["R"](true, "0", "example.com", ""); !applied {
			t.Fatal("from turbo.config:", message)
		}
		siteSSLConfig["example.com"].wwwToRoot = true
	})
	p.ask(200, "Site deleted", "delSite", "s", "*.example.com", "d", "", "b", "Admin")
	p.ask(200, "Redirect to root disabled", "cfgR", redirected("example.com", "0")...)
	if warned := p.sharing(); warned != nil {
		t.Errorf("%q", warned)
	}
}

// I26: what the panel says before it deletes a site, or the redirection of its www, is what happens then, in many
// configurations at random: whether a host of the panel that no site served has one, and which. And saying it changes
// nothing.
func TestR255_I26_WhatItSaysIsWhatHappens(t *testing.T) {
	initForTest(t)
	t.Cleanup(func() { panelAccess.Store(&panelAccessList{}) })
	random := rand.New(rand.NewPCG(255, 26))
	name := func(most int) string {
		labels := make([]string, 1+random.IntN(most))
		for i := range labels {
			labels[i] = []string{"a", "b", "www", "localhost"}[random.IntN(4)]
		}
		return strings.Join(labels, ".")
	}
	anyName := func() string {
		if random.IntN(2) != 0 {
			return name(3)
		} else if random.IntN(3) != 0 {
			return "*." + name(2)
		}
		return "*"
	}
	state := func() string { return fmt.Sprint(sitesMap, domainAliases, len(siteSSLConfig)) }
	outcomes := make(map[string]int)
	for round := 0; round < 4000 && !t.Failed(); round++ {
		withGlobalLock(func() {
			for site := range sitesMap {
				deleteSiteLocked(site, "")
			}
			var all []r255Name
			for left := 2 + random.IntN(5); left > 0; left-- {
				site := r255Name{anyName(), ""}
				if len(all) != 0 && random.IntN(2) == 0 { // The wildcard of one that there is
					site.site = "*." + strings.TrimPrefix(all[random.IntN(len(all))].site, "*.")
				}
				if random.IntN(3) == 0 {
					site.subdomain = []string{"*", anyName()}[random.IntN(2)]
				}
				if siteExists(site.site, site.subdomain) || siteNameProblem(site.site, site.subdomain) != "" {
					continue
				}
				constructSiteLocked(site.site, site.subdomain)
				all = append(all, site)
				if site.subdomain == "" && site.site != "*" {
					siteSSLConfig[site.site].wwwToRoot = random.IntN(2) == 0
				}
				if alias := name(4); random.IntN(4) == 0 && !hostServedBySite(alias) {
					domainAliases[alias] = joinedSite(site.subdomain, site.site)
				}
			}
			gone := all[random.IntN(len(all))]
			setting := "127.0.0.0/8"
			for hosts := random.IntN(4); hosts > 0; hosts-- {
				hostName := name(5)
				if random.IntN(4) != 0 { // One under its name
					hostName = []string{"www", name(2)}[random.IntN(2)] + "." + strings.ReplaceAll(gone.site, "*", name(1))
				}
				setting += "," + hostName
			}
			list, problem := parsePanelAccess(setting)
			if list == nil {
				t.Fatal(setting, problem)
			}
			panelAccess.Store(list)

			what, was, before := joinedSite(gone.subdomain, gone.site), state(), panelHostSites()
			said, kind, take := "", "site", func() { deleteSiteLocked(gone.site, gone.subdomain) }
			if settings := siteSSLConfig[gone.site]; gone.subdomain == "" && settings.wwwToRoot && random.IntN(2) == 0 {
				what, kind, take = "that redirection", "redirection", func() { settings.wwwToRoot = false }
				if applied, message := siteSSLSettingCheckers["R"](false, "0", gone.site, ""); !applied {
					said = message
				}
				if settings.wwwToRoot != (said != "") {
					t.Errorf("%q, redirected: %v", said, settings.wwwToRoot)
				}
			} else {
				said = deletionProblem(gone.site, gone.subdomain)
			}
			if other := deletionProblem("only.kept", ""); other != "" {
				t.Errorf("of one that has no host, it said %q", other)
			}
			if state() != was || !maps.Equal(panelHostSites(), before) && (kind == "site" || said != "") {
				t.Errorf("saying it (%q) changed something: %s was %s", said, state(), was)
			}
			take()
			outcome, happened := "none", ""
			for hostName, site := range panelHostSites() {
				if site != "" && before[hostName] == "" {
					outcome = "taken"
					if happened = "Without " + what + ", the site " + site + " would serve " + hostName + ", where the panel answers: "; strings.HasPrefix(said, happened) {
						break
					}
				} else if site != before[hostName] && outcome == "none" {
					outcome = "from another"
				}
			}
			if !strings.HasPrefix(said, happened) || happened == "" && said != "" {
				t.Errorf("without %s of %v, PA=%s: said %q; and it happened: %q", what, all, setting, said, happened)
			}
			outcomes[outcome+", "+kind]++
		})
	}
	for _, outcome := range []string{"none, site", "taken, site", "from another, site", "none, redirection", "taken, redirection"} {
		if outcomes[outcome] < 20 {
			t.Errorf("%q, %d times: too few to compare: %v", outcome, outcomes[outcome], outcomes)
		}
	}
	t.Log(outcomes)
}
