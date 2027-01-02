package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"turbo/internal/autocert"
	"turbo/internal/testtools/fakeacme"
)

// automaticSetup starts Turbo with those sites ("example.com", "example.com/shop"), its HTTP and HTTPS, and a CA that
// finds every name there. The work isn't started: a test runs each pass.
func automaticSetup(t *testing.T, sites ...string) (dir string, ca *fakeacme.Authority) {
	t.Helper()
	ca = fakeacme.New()
	t.Cleanup(ca.Close)
	directory, poll, lookup, interval := autoDirectory, autoPollInterval, autoLookup, autoInterval
	t.Cleanup(func() { autoDirectory, autoPollInterval, autoLookup, autoInterval = directory, poll, lookup, interval })
	autoDirectory, autoPollInterval, autoInterval = ca.URL, 5*time.Millisecond, time.Hour
	autoLookup = func(context.Context, string) error { return nil }
	previousAddr, previousServer := httpsAddr, servers[0]
	httpsAddr = "127.0.0.1:" + freePort(t)
	dir = initForTest(t)
	for _, site := range sites {
		if err := os.MkdirAll(dir+site+"/@", 0755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(dir+site+"/@/index.html", []byte("this is "+site), 0644)
	}
	updateSettings(true)
	withGlobalLock(func() { servers[0] = createSafeServer(tlsConfig) })
	t.Cleanup(func() {
		server := servers[0]
		_ = server.Close()
		for i := 0; i < 100 && httpsListening.Load(); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		withGlobalLock(func() { httpsAddr, servers[0] = previousAddr, previousServer })
	})
	ca.HTTPAddr, ca.TLSAddr = strings.TrimPrefix(startServer(t), "http://"), httpsAddr
	return dir, ca
}

// automaticOn accepts the terms, as the panel does.
func automaticOn(t *testing.T) {
	t.Helper()
	withGlobalLock(func() {
		if done, message := changeAutoMode(modeAuto, "admin@example.com", true, true); !done {
			t.Error(message)
		}
	})
}

// servedFor is the certificate served for a name, or nil.
func servedFor(name string) *x509.Certificate { return certificateLeaf(certificateFor(name)) }

func wantOrders(t *testing.T, ca *fakeacme.Authority, want ...string) {
	t.Helper()
	ca.Lock()
	defer ca.Unlock()
	var asked []string
	for _, order := range ca.Orders {
		asked = append(asked, strings.Join(order.Names, ","))
	}
	if !slices.Equal(asked, want) {
		t.Errorf("orders %q; expected %q", asked, want)
	}
}

func TestAutomaticCertificatesDoNothingUntilTheTermsAreAccepted(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	autoPass(t.Context())
	wantOrders(t, ca)
	withReadLock(func() {
		if siteIsAuto("example.com", "") {
			t.Error("the site is in the automatic mode")
		}
		if config := createDefaultConfig(true, false, true); strings.Contains(config, `"CM"`) || strings.Contains(config, `"CT"`) || strings.Contains(config, `"M":"a`) {
			t.Errorf("the file has settings that nobody chose: %s", config)
		}
	})
}

func TestAutomaticCertificateOfADomainWithItsSubdomainsAndAliases(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com", "example.com/shop", "example.com/#", "other.com")
	withGlobalLock(func() { domainAliases["alias.org"] = "shop.example.com" })
	automaticOn(t)
	autoPass(t.Context())
	wantOrders(t, ca, "alias.org,example.com,shop.example.com", "other.com")
	for _, name := range []string{"example.com", "shop.example.com", "alias.org", "other.com"} {
		if servedFor(name) == nil {
			t.Errorf("%s has no certificate", name)
		}
	}
	connection, err := tls.Dial("tcp", httpsAddr, &tls.Config{ServerName: "shop.example.com", InsecureSkipVerify: true}) // #nosec G402 -- the test's CA
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	fmt.Fprintf(connection, "GET / HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n")
	answer := make([]byte, 4096)
	size, _ := connection.Read(answer)
	if !strings.HasPrefix(string(answer[:size]), "HTTP/1.1 200") {
		t.Errorf("%q", answer[:size])
	}

	// After a restart, the store has them: nothing is asked for again
	withGlobalLock(func() { autoCertificates, autoLoaded, autoAccountKnown = nil, false, false; publishCertificates() })
	if servedFor("example.com") != nil {
		t.Fatal("it is still served: the test proves nothing")
	}
	autoPass(t.Context())
	wantOrders(t, ca, "alias.org,example.com,shop.example.com", "other.com")
	if servedFor("example.com") == nil || !autoAccountKnown {
		t.Error("the certificates of the store aren't in use")
	}
	entries, _ := os.ReadDir(dir + certificatesDirName + "/" + autoFolderName)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name()[:4])
	}
	if !slices.Equal(names, []string{"acco", "cert", "cert", "stat"}) {
		t.Errorf("the store has %q", names)
	}
}

func TestAutomaticCertificateWithABadNameAndByTLS(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "example.com/bad", "example.com/lost")
	ca.Refused["bad.example.com"] = true
	ca.HTTPAddr = "127.0.0.1:1" // Nothing answers by HTTP: TLS-ALPN-01
	autoLookup = func(_ context.Context, name string) error {
		if name == "lost.example.com" {
			return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return nil
	}
	automaticOn(t)
	autoPass(t.Context())
	if servedFor("example.com") == nil || servedFor("bad.example.com") != nil {
		t.Error("the good name has to have a certificate, and the bad one none")
	}
	withReadLock(func() {
		for name, want := range map[string]string{"": autoStateActive, "bad": autoStateFailed, "lost": autoStateFailed} {
			if status := autoStatus("example.com", autoNamesOf("example.com", name, nil), time.Now()); status.state != want {
				t.Errorf("%q: %+v; expected %s", name, status, want)
			}
		}
		if reason := autoState.Names["lost.example.com"].Reason; reason != "the DNS doesn't have this name" {
			t.Error(reason)
		}
	})
	before := len(ca.Orders)
	autoPass(t.Context())
	if len(ca.Orders) != before {
		t.Error("a name that failed was asked for again at once")
	}
}

func TestAutomaticCertificateRespectsTheOneOfTheFolderUntilItIsDue(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com", "example.com/shop")
	writeTestCertificate(t, dir+"example.com/", 80*24*time.Hour, "example.com", "*.example.com")
	withGlobalLock(func() {
		if done, message := siteSSLSettingCheckers["S"](false, "1", "example.com", ""); !done { // Only with it the one of the folder is used
			t.Error(message)
		}
	})
	automaticOn(t)
	autoPass(t.Context())
	wantOrders(t, ca)
	own := servedFor("example.com")
	if own == nil || servedFor("shop.example.com") != own {
		t.Fatal("the certificate of the folder isn't in use")
	}
	writeAgedTestCertificate(t, dir+"example.com/", 70*24*time.Hour, 20*24*time.Hour, "example.com", "*.example.com") // Due
	withGlobalLock(func() {
		if err := loadSiteCertificate("example.com", dir+"example.com/"); err != nil {
			t.Error(err)
		}
	})
	autoPass(t.Context())
	wantOrders(t, ca, "example.com") // shop waits: the one of its domain isn't about to expire
	if leaf := servedFor("example.com"); leaf == nil || leaf.Issuer.CommonName != "Fake ACME" {
		t.Errorf("the one of the folder is due, and still in use: %v", leaf)
	}
	if leaf := servedFor("shop.example.com"); leaf == nil || leaf.Issuer.CommonName == "Fake ACME" {
		t.Error("shop has lost the wildcard")
	}
}

func TestAutomaticCertificateOfThePanel(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	setPA := func(value string) {
		withGlobalLock(func() {
			if done, message := defaultSettingValidators["."]["PA"](value, internalAuth); !done {
				t.Error(message)
			}
		})
	}
	setPA("panel.example.net,example.com,203.0.113.5")
	if err := os.MkdirAll(dir+panelCertDirName, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, dir+panelCertDirName+"/", 80*24*time.Hour, "panel.example.net", "example.com")
	updateSettings(true)
	automaticOn(t)
	autoPass(t.Context())
	wantOrders(t, ca) // That of the folder covers both
	if err := os.RemoveAll(dir + panelCertDirName); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { panelCertificate, panelCertificateStamp = nil, ""; publishCertificates() })
	autoPass(t.Context())
	wantOrders(t, ca, "example.com", "panel.example.net") // The site has its own group
	withGlobalLock(func() {
		if done, message := changePanelMode(modeManual); !done || panelCertEmail != "admin@example.com" {
			t.Errorf("%s, with the e-mail %q", message, panelCertEmail)
		}
	})
	if servedFor("panel.example.net") == nil {
		t.Error("the panel lost its HTTPS when it changed to the manual mode")
	}
}

func TestAnAliasThatComesBackKeepsItsAutomaticCertificate(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	alias := func(there bool) {
		withGlobalLock(func() {
			if delete(domainAliases, "alias.org"); there {
				domainAliases["alias.org"] = "example.com"
			}
		})
	}
	alias(true)
	automaticOn(t)
	autoPass(t.Context())
	alias(false)
	withGlobalLock(publishCertificates)
	if servedFor("alias.org") != nil {
		t.Fatal("it is still served: the test proves nothing")
	}
	alias(true)
	autoPass(t.Context())
	wantOrders(t, ca, "alias.org,example.com")
	if servedFor("alias.org") == nil {
		t.Error("the store has its certificate, and it isn't in use")
	}
}

func TestANameThatIsNotInTheDNSIsLookedForEvery15Minutes(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	missing := true
	autoLookup = func(_ context.Context, name string) error {
		if missing {
			return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return nil
	}
	automaticOn(t)
	for range 3 {
		before := time.Now()
		autoPass(t.Context())
		withGlobalLock(func() {
			failure := autoState.Names["example.com"]
			if failure.Count != 0 || failure.Next.Before(before.Add(dnsWait)) || failure.Next.After(time.Now().Add(dnsWait)) {
				t.Errorf("%+v", failure)
			}
			failure.Next = time.Now() // As if the time had passed
			autoState = autocert.State{Names: map[string]autocert.Failure{"example.com": failure}}
		})
	}
	wantOrders(t, ca)
	missing = false
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
}

func TestModesOfTheCertificateOfASite(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "example.com/a", "example.com/b", "example.com/c", "example.com/#", "intranet.local")
	withGlobalLock(func() {
		siteSSLConfig["a.example.com"].mode = modeManual
		siteSSLConfig["b.example.com"].adapter = "dns-route53"
		siteSSLConfig["c.example.com"].adapter, siteSSLConfig["c.example.com"].mode = "dns-route53", modeAuto
	})
	autoTerms = true
	autoPass(t.Context())
	wantOrders(t, ca, "c.example.com,example.com")
	withGlobalLock(func() {
		if done, message := setSiteMode(false, modeAuto, "intranet.local", ""); done || !strings.Contains(message, "isn't a public name") {
			t.Error(message)
		}
		if done, message := setSiteMode(false, modeAuto, "example.com", "*"); done || !strings.Contains(message, "wildcard") {
			t.Error(message)
		}
		// Every site follows the new mode, also those whose folder isn't there
		setDormantLocked("away.com", "", `{"!":{"E":"x%40y.com","M":"manual","S":"0"}}`)
		if done, message := changeAutoMode(modeAuto, "", false, false); !done {
			t.Error(message)
		}
		if siteSSLConfig["a.example.com"].mode != "" || strings.Contains(dormantSites["away.com"][""], `"M"`) || !strings.Contains(dormantSites["away.com"][""], "x%40y.com") {
			t.Errorf("%q %s", siteSSLConfig["a.example.com"].mode, dormantSites["away.com"][""])
		}
	})
}

func TestAutomaticCertificateOfASiteThatGoesBackToManual(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "example.com/shop")
	automaticOn(t)
	withGlobalLock(func() {
		for _, subdomain := range []string{"", "shop"} {
			if done, message := siteSSLSettingCheckers["S"](false, "1", "example.com", subdomain); subdomain == "shop" && (!done || message != "HTTPS redirect enabled") {
				t.Error(message)
			}
		}
	})
	autoPass(t.Context())
	withGlobalLock(func() {
		siteSSLConfig["shop.example.com"].https = false
		if done, message := changeAutoMode(modeManual, "", false, false); !done {
			t.Error(message)
		}
		if siteSSLConfig["example.com"].email != "admin@example.com" {
			t.Errorf("Certbot has no e-mail to renew with: %q", siteSSLConfig["example.com"].email)
		}
	})
	if servedFor("example.com") == nil {
		t.Error("a valid certificate was taken out of a site with HTTPS on")
	}
	if servedFor("shop.example.com") != nil {
		t.Error("a site in the manual mode with HTTPS off is served by HTTPS")
	}
	ca.Lifetime = time.Hour
	before := len(ca.Orders)
	autoPass(t.Context())
	if len(ca.Orders) != before {
		t.Error("a certificate was asked for in the manual mode")
	}
}

func TestCertbotTakesOverTheAutomaticCertificateOfAManualSite(t *testing.T) {
	log := useFakeCertbot(t, "ok")
	dir, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	ca.Lifetime = 40 * 24 * time.Hour
	autoPass(t.Context())
	withGlobalLock(func() {
		siteSSLConfig["example.com"].https = true
		changeAutoMode(modeManual, "", false, false)
	})
	renewCertificates()
	waitIdle()
	if content, _ := os.ReadFile(log); len(content) != 0 {
		t.Errorf("Certbot ran for a certificate that isn't due: %s", content)
	}
	withGlobalLock(func() { // As if its time had come
		certificate := *autoCertificates[0]
		leaf := *certificate.Leaf
		leaf.NotBefore, leaf.NotAfter = time.Now().Add(-80*24*time.Hour), time.Now().Add(10*24*time.Hour)
		changed := *certificate.TLS
		certificate.Leaf, changed.Leaf = &leaf, &leaf
		certificate.TLS = &changed
		autoCertificates = []*autocert.Certificate{&certificate}
		publishCertificates()
	})
	renewCertificates()
	waitIdle()
	if content, _ := os.ReadFile(log); !strings.Contains(string(content), "example.com") {
		t.Errorf("Certbot wasn't asked for it: %q", content)
	}
	if leaf := servedFor("example.com"); leaf == nil || leaf.Issuer.CommonName == "Fake ACME" || !fileExists(dir+"example.com/"+certFileName) {
		t.Errorf("the one of Certbot isn't in use: %v", leaf)
	}
}

func TestCertbotRenewsWhatTheAutomaticModeCannot(t *testing.T) {
	log := useFakeCertbot(t, "ok")
	dir, ca := automaticSetup(t, "example.com")
	ca.Refused["example.com"] = true
	withGlobalLock(func() { siteSSLConfig["example.com"].email = "a@example.com" })
	os.MkdirAll(dir+certificatesDirName+"/example.com", 0700)
	automaticOn(t)
	for _, step := range []struct {
		left time.Duration
		runs bool
	}{{20 * 24 * time.Hour, false}, {5 * 24 * time.Hour, true}} {
		writeAgedTestCertificate(t, dir+"example.com/", 90*24*time.Hour-step.left, step.left, "example.com")
		withGlobalLock(func() { _ = loadSiteCertificate("example.com", dir+"example.com/") })
		autoPass(t.Context())
		renewCertificates()
		waitIdle()
		if content, _ := os.ReadFile(log); (len(content) != 0) != step.runs {
			t.Errorf("with %v left: %q", step.left, content)
		}
	}
}

func TestChallengesAreAnsweredWhateverTheLimitOfRequests(t *testing.T) {
	var sites []string
	for i := range 40 {
		sites = append(sites, fmt.Sprintf("example.com/s%d", i))
	}
	_, ca := automaticSetup(t, append(sites, "example.com")...)
	serverRequestLimits.CII.Store(5)
	automaticOn(t)
	autoPass(t.Context())
	if leaf := servedFor("s39.example.com"); leaf == nil || len(leaf.DNSNames) != 41 {
		t.Errorf("%+v", autoState)
	}
	for name, times := range ca.Validations {
		if times != 1 || !strings.HasSuffix(name, "http-01") {
			t.Errorf("%s: %d", name, times)
		}
	}
}

func TestAutomaticStoreThatCannotBeReadIsNotEmpty(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	store := dir + certificatesDirName + "/" + autoFolderName
	if err := os.Rename(store, store+"2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store, nil, 0600); err != nil { // Neither a folder nor missing
		t.Fatal(err)
	}
	log := captureLog(t)
	withGlobalLock(func() { autoLoaded, autoCertificates = false, nil })
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
	if !strings.Contains(log.String(), "can't be") {
		t.Errorf("nothing says it: %s", log)
	}
	_ = os.Remove(store)
	_ = os.Rename(store+"2", store)
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
	if servedFor("example.com") == nil {
		t.Error("its certificate isn't in use once it can be read")
	}
}

func TestTheSitesDirectoryChangesWhileACertificateIsAskedFor(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	other := filepath.ToSlash(t.TempDir()) + "/"
	os.MkdirAll(other+"example.org/@", 0755)
	automaticOn(t)
	autoLookup = func(context.Context, string) error {
		autoLookup = func(context.Context, string) error { return nil }
		if done, message := setSitesDir(other, ""); !done {
			t.Error(message)
		}
		return nil
	}
	autoPass(t.Context())
	withReadLock(func() {
		for _, certificate := range autoCertificates {
			if slices.Contains(certificate.Leaf.DNSNames, "example.com") {
				t.Error("the certificate of the directory of before is in use")
			}
		}
	})
	if siteFound := siteKnown("example.org", ""); !siteFound {
		t.Error("the other directory isn't in use: the test proves nothing")
	}
	stored, _ := filepath.Glob(other + certificatesDirName + "/" + autoFolderName + "/" + autoCertPrefix + "*")
	for _, file := range stored {
		if content, _ := os.ReadFile(file); strings.Contains(string(content), `"group":"example.com"`) {
			t.Error("the certificate went to the other directory")
		}
	}
	if ca.Orders[0].Names[0] != "example.com" {
		t.Error("nothing was asked for: the test proves nothing")
	}
}

func TestActionsOfTheAutomaticCertificates(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com")
	password := useTestPassword(t)
	const client = "198.51.100.7"
	token := newSession(t, client)
	ask := func(action string, form string) (int, string) {
		t.Helper()
		rec := apiFrom(serverHandlerFn(false), client, token, "/admin:inside:"+action+"?"+strings.ReplaceAll(form, "PW", url.QueryEscape(password)))
		return rec.code, rec.body.String()
	}
	for _, step := range []struct {
		action, form string
		code         int
		says         string
	}{
		{"cfgN", "s=example.com&d=&a=1", 400, "are off here"},
		{"cfgAC", "a=auto&t=1", 400, "the current password"},
		{"cfgAC", "a=auto&b=PW", 400, "must be accepted"},
		{"cfgAC", "a=other&t=1&b=PW", 400, "auto, manual or nothing"},
		{"cfgAC", "a=auto&t=1&z=nothing&b=PW", 400, "mail"},
		{"cfgAC", "a=auto&t=1&z=me%40example.com&b=PW", 200, "Save the configuration"},
		{"cfgN", "s=example.com&d=&a=0", 202, "in process"},
		{"cfgN", "s=example.com&a=0", 400, msgMissingData},
		{"cfgN", "s=none.com&d=&a=0", 400, ""},
		{"cfgM", "s=example.com&d=&a=manual", 400, "the current password"},
		{"cfgM", "s=example.com&d=&a=manual&b=PW", 200, "off"},
		{"cfgM", "s=example.com&d=&a=auto", 200, "on"},
		{"cfgPM", "a=auto", 400, "no host of its own"},
		{"cfgPN", "a=1", 400, "are off here"},
	} {
		if code, body := ask(step.action, step.form); code != step.code || !strings.Contains(body, step.says) {
			t.Errorf("%s?%s: %d %q; expected %d with %q", step.action, step.form, code, body, step.code, step.says)
		}
	}
	autoPass(t.Context())
	if code, body := ask("cfgN", "s=example.com&d=&a=0"); code != 200 || !strings.Contains(body, "in use until") {
		t.Errorf("%d %q", code, body)
	}
	code, body := ask("sites", "")
	var sites map[string]map[string]any
	if err := json.Unmarshal([]byte(body), &sites); err != nil || code != 200 {
		t.Fatalf("%d %v %s", code, err, body)
	}
	if general := sites["."]; general["CAA"] != "1" || general["CE"] != "me@example.com" || general["PMM"] != modeManual {
		t.Errorf("%v", general)
	}
	code, body = ask("subdomainData", "s=example.com&d=")
	if code != 200 || !strings.Contains(body, `"MM":"auto"`) || !strings.Contains(body, `"MS":"active"`) || !strings.Contains(body, `"MU":"`) {
		t.Errorf("%d %s", code, body)
	}
	// Saved and read again
	if code, body = ask("setC", "a=&b=PW"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	content, _ := os.ReadFile(dir + configFileName)
	if !strings.Contains(string(content), `"CT":"1"`) || !strings.Contains(string(content), `"M":"auto"`) || strings.Contains(string(content), `"MM"`) || strings.Contains(string(content), `"CAA"`) {
		t.Errorf("%s", content)
	}
	withGlobalLock(func() { autoTerms, autoEmail, configFileStamp = false, "", configStamp{} })
	updateSettings(true)
	withReadLock(func() {
		if !autoTerms || autoEmail != "me@example.com" || siteSSLConfig["example.com"].mode != modeAuto {
			t.Errorf("%v %q %q", autoTerms, autoEmail, siteSSLConfig["example.com"].mode)
		}
	})
}

func TestWorkOfTheAutomaticCertificatesStartsAndStops(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	startAutoCertificates()
	automaticOn(t) // Wakes it
	for i := 0; i < 200 && servedFor("example.com") == nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if servedFor("example.com") == nil {
		t.Error("no certificate")
	}
	autoStop()
	waitAutoCertificates(5 * time.Second)
	select {
	case <-autoStopped:
	default:
		t.Error("it goes on")
	}
	_ = ca
}

func TestNamesOfTheAutomaticCertificates(t *testing.T) {
	automaticSetup(t, "example.com", "other.com", "other.com/www", "example.org", "example.org/#")
	withGlobalLock(func() {
		autoTerms = true
		siteSSLConfig["example.com"].wwwToRoot, siteSSLConfig["other.com"].wwwToRoot = true, true
		domainAliases["alias.net"], domainAliases["here.local"] = "*.example.org", "example.com"
		want := map[string]autoHost{
			"example.com": {"example.com", "example.com"}, "www.example.com": {"example.com", "example.com"}, // Redirected to it
			"other.com": {"other.com", "other.com"}, "www.other.com": {"www.other.com", "other.com"}, // A subdomain of its own
			"example.org": {"example.org", "example.org"}, "alias.net": {"*.example.org", "example.org"}, // Of a wildcard, which can't have one
		}
		if hosts := autoHosts(); !maps.Equal(hosts, want) {
			t.Errorf("%v; expected %v", hosts, want)
		}
	})
	for name, valid := range map[string]bool{"example.com": true, "xn--bcher-kva.example": false, "localhost": false, "10.0.0.1": false, "*.example.com": false, "nas.lan": false, "a.b.example.com": true} {
		if problem := autoNameProblem(name); (problem == "") != valid {
			t.Errorf("%s: %q", name, problem)
		}
	}
}

func TestSettingsOfTheAutomaticCertificatesThatCannotBeUsed(t *testing.T) {
	initForTest(t)
	log := captureLog(t)
	withGlobalLock(func() {
		loadAutoSettings(map[string]interface{}{"CM": "both", "CE": "nobody", "CT": "yes", "PCM": true})
		if autoGlobalMode != modeAuto || autoEmail != "" || autoTerms || autoPanelMode != "" {
			t.Errorf("%q %q %v %q", autoGlobalMode, autoEmail, autoTerms, autoPanelMode)
		}
		loadAutoSettings(map[string]interface{}{"CM": "manual", "CE": "me@example.com", "CT": float64(1), "PCM": "auto"})
		if autoGlobalMode != modeManual || autoEmail != "me@example.com" || !autoTerms || autoPanelMode != modeAuto {
			t.Errorf("%q %q %v %q", autoGlobalMode, autoEmail, autoTerms, autoPanelMode)
		}
		loadAutoSettings(nil) // Taken out of the file
		if autoGlobalMode != modeAuto || autoEmail != "" || autoTerms || autoPanelMode != "" {
			t.Errorf("%q %q %v %q", autoGlobalMode, autoEmail, autoTerms, autoPanelMode)
		}
	})
	for _, key := range []string{"key=CM", "key=CE", "key=CT", "key=PCM"} {
		if !strings.Contains(log.String(), key) {
			t.Errorf("nothing says that %s was discarded", key)
		}
	}
}

func TestNothingIsAskedForIfItCannotBeSaved(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	create := createTempFile
	t.Cleanup(func() { createTempFile = create })
	createTempFile = func(string, string) (*os.File, error) { return nil, errors.New("no space left") }
	autoPass(t.Context())
	wantOrders(t, ca)
	withReadLock(func() {
		if failure := autoState.Shards["example.com/0"]; !strings.Contains(failure.Reason, "no space left") || failure.Count != 1 {
			t.Errorf("%+v", failure)
		}
	})
}

func TestACertificateOfTheStoreThatIsCutIsAskedForAgain(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	stored, _ := filepath.Glob(dir + certificatesDirName + "/" + autoFolderName + "/" + autoCertPrefix + "*")
	if len(stored) != 1 {
		t.Fatalf("%q", stored)
	}
	if err := os.Truncate(stored[0], 100); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { autoLoaded = false })
	autoPass(t.Context())
	wantOrders(t, ca, "example.com", "example.com")
	if servedFor("example.com") == nil {
		t.Error("no certificate")
	}
}

func TestTheLimitOfTheAuthorityStopsWhatHasNoCertificate(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "other.com")
	ca.Limited = true
	automaticOn(t)
	autoPass(t.Context())
	wantOrders(t, ca, "example.com") // The next one isn't even asked for
	withReadLock(func() {
		if wait := time.Until(autoState.PausedUntil); wait < 50*time.Minute || wait > time.Hour {
			t.Errorf("paused for %v", wait)
		}
		if status := autoStatus("other.com", []string{"other.com"}, time.Now()); status.state != autoStateFailed || !strings.Contains(status.reason, "asked to wait") {
			t.Errorf("%+v", status)
		}
	})
}

func TestANameThatIsNotInTheDNSDoesNotLookInProcess(t *testing.T) {
	automaticSetup(t, "example.com", "example.com/lost", "other.com")
	working := false
	autoLookup = func(_ context.Context, name string) error {
		if name == "lost.example.com" {
			return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		if name == "other.com" { // The next certificate, which may take minutes
			withReadLock(func() { working = autoWorking["lost.example.com"] })
		}
		return nil
	}
	automaticOn(t)
	autoPass(t.Context())
	if working {
		t.Error("it is still in process after it failed")
	}
}

func TestNothingIsSaidToBeAskedForWithoutANewName(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() { domainAliases["lost.org"] = "example.com" })
	autoLookup = func(_ context.Context, name string) error {
		if name == "lost.org" {
			return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		return nil
	}
	log := captureLog(t)
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
	if strings.Contains(log.String(), "Asking for") {
		t.Errorf("%s", log)
	}
	withReadLock(func() {
		if autoState.Names["lost.org"].Reason != notInDNS {
			t.Error("it wasn't looked for: the test proves nothing")
		}
	})
}

func TestTheLimitOfNewAccountsStopsTheOthers(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "other.com")
	ca.NoAccounts = true
	automaticOn(t)
	autoPass(t.Context())
	withReadLock(func() {
		if len(autoState.Shards) != 1 || autoState.PausedUntil.IsZero() {
			t.Errorf("%+v", autoState)
		}
	})
}

func TestOnlyTheLastCertificateIsAskedWhenToRenew(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() { domainAliases["alias.org"] = "example.com" })
	autoPass(t.Context())
	withGlobalLock(func() {
		for i, certificate := range autoCertificates {
			changed := *certificate
			changed.CheckAt = time.Time{}
			autoCertificates[i] = &changed
		}
	})
	ca.Lock()
	ca.RenewalsAsked = 0
	ca.Unlock()
	autoPass(t.Context())
	if len(autoCertificates) != 2 || ca.RenewalsAsked != 1 {
		t.Errorf("%d certificates, asked for %d", len(autoCertificates), ca.RenewalsAsked)
	}
}

func TestARenewalThatFailsIsSeenBeforeItExpires(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() {
		certificate := *autoCertificates[0]
		leaf := *certificate.Leaf
		leaf.NotBefore, leaf.NotAfter = time.Now().Add(-85*24*time.Hour), time.Now().Add(5*24*time.Hour)
		changed := *certificate.TLS
		certificate.Leaf, changed.Leaf, certificate.Issued = &leaf, &leaf, leaf.NotBefore
		certificate.TLS = &changed
		autoCertificates = []*autocert.Certificate{&certificate}
		publishCertificates()
	})
	ca.Limited = true
	autoPass(t.Context())
	withGlobalLock(func() {
		if status := autoStatus("example.com", []string{"example.com"}, time.Now()); status.state != autoStateEnding || !strings.HasPrefix(status.reason, "The certificate in use expires on ") || !strings.Contains(status.reason, "renewed: asking for the certificate: too many new orders") {
			t.Errorf("%+v", status)
		}
		if done, message := tryAutoNow(true, true, "example.com", []string{"example.com"}); done || !isCertificateWait(message) {
			t.Errorf("%v %q", done, message)
		}
	})
	ca.Lock()
	ca.Limited = false
	ca.Unlock()
	autoPass(t.Context())
	withReadLock(func() {
		if status := autoStatus("example.com", []string{"example.com"}, time.Now()); status.state != autoStateActive {
			t.Errorf("%+v", status)
		}
	})
}

func TestCertificatesOfAnotherAuthorityAreSaid(t *testing.T) {
	automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	autoDirectory = "https://other.example.com/directory"
	log := captureLog(t)
	withGlobalLock(func() { autoLoaded = false })
	loadAutoStore()
	if !strings.Contains(log.String(), "another authority") {
		t.Errorf("nothing says it: %s", log)
	}
}

func TestTheHostOfThePanelChanges(t *testing.T) {
	automaticSetup(t, "example.com")
	setPA := func(value string) {
		withGlobalLock(func() { defaultSettingValidators["."]["PA"](value, internalAuth) })
	}
	setPA("panel.example.net")
	automaticOn(t)
	autoPass(t.Context())
	setPA("admin.example.net")
	autoPass(t.Context())
	if servedFor("admin.example.net") == nil {
		t.Errorf("the new host has no certificate: %+v", autoState)
	}
}

func TestARenewalAfterTheAuthorityForgetsTheAccount(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() {
		certificate := *autoCertificates[0]
		certificate.Issued, certificate.RenewAt = time.Now().Add(-61*24*time.Hour), time.Now().Add(-time.Hour)
		autoCertificates = []*autocert.Certificate{&certificate}
	})
	ca.Lock()
	ca.Forgotten = true
	ca.Unlock()
	autoPass(t.Context())
	if len(ca.Issued) != 2 {
		t.Errorf("it wasn't renewed: %+v", autoState)
	}
}

func TestAnAliasThatTheAuthorityRefuses(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	withGlobalLock(func() { domainAliases["intranet.corp"] = "example.com" })
	ca.Rejected["intranet.corp"] = true
	automaticOn(t)
	autoPass(t.Context())
	if servedFor("example.com") == nil || autoState.Names["intranet.corp"].Count != 1 {
		t.Errorf("%+v", autoState)
	}
}

func TestANameTriedTooManyTimesDoesNotStopTheOthers(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "other.com")
	ca.Refused["bad.org"] = true
	automaticOn(t)
	withGlobalLock(func() { // After automaticOn, which forgets the modes
		siteSSLConfig["other.com"].mode = modeManual
		domainAliases["bad.org"] = "example.com"
	})
	for range 3 {
		autoPass(t.Context())
		withGlobalLock(func() { tryAutoNow(true, true, "example.com", []string{"example.com", "bad.org"}) })
	}
	autoPass(t.Context())
	withGlobalLock(func() {
		siteSSLConfig["other.com"].mode = ""
		domainAliases["good.org"] = "example.com"
		tryAutoNow(true, true, "example.com", []string{"example.com", "bad.org", "good.org"})
	})
	autoPass(t.Context())
	if servedFor("other.com") == nil || servedFor("good.org") == nil || !strings.Contains(autoState.Names["bad.org"].Reason, "too many") {
		t.Errorf("the others wait: %+v", autoState)
	}
}

func TestANewNameWaitsWhileTheAuthorityAskedTo(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() {
		autoState.PausedUntil = time.Now().Add(time.Hour)
		domainAliases["alias.org"] = "example.com"
	})
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
}

// turbo.config, edited by hand, leads to another directory during an order of this one: its sites have HTTPS at once.
func TestFollowingAnotherDirectoryWhileACertificateIsAskedFor(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	other, made := filepath.ToSlash(t.TempDir())+"/", t.TempDir()+"/"
	store := other + certificatesDirName + "/" + autoFolderName + "/"
	os.MkdirAll(other+"moved.com/@", 0755)
	os.MkdirAll(store, 0700)
	os.WriteFile(other+configFileName, []byte(`{"^":{"v":"2"},".":{"CT":"1"},"moved.com":{"":{"!":{"S":"1"}}}}`), 0600)
	writeTestCertificate(t, made, 90*24*time.Hour, "moved.com")
	chain, _ := os.ReadFile(made + certFileName)
	key, _ := os.ReadFile(made + keyFileName)
	now := time.Now()
	if err := saveAutoFile(store, "cert-a.json", autocert.Certificate{Group: "moved.com", CA: autoDirectory, PEM: string(key) + string(chain), Issued: now, RenewAt: now.Add(1000 * time.Hour), CheckAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { domainAliases["slow.org"] = "example.com" })
	asking, goOn, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
	autoLookup = func(_ context.Context, name string) error {
		if name == "slow.org" {
			close(asking)
			<-goOn
		}
		return nil
	}
	go func() { defer close(ended); autoPass(t.Context()) }()
	<-asking
	pointer, _ := json.Marshal(map[string]any{".": map[string]string{"M": other}})
	os.WriteFile(dir+configFileName, pointer, 0600)
	updateSettings(true)
	if !siteKnown("moved.com", "") || servedFor("moved.com") == nil {
		t.Error("the sites of the other directory have no HTTPS")
	}
	close(goOn)
	<-ended
}

// A certificate issued while the clock was ahead isn't the last one for ever: each pass would ask for another one.
func TestRenewalOfACertificateIssuedWithTheClockAhead(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	first := servedFor("example.com")
	withGlobalLock(func() {
		ahead := *autoCertificates[0]
		ahead.Issued, ahead.RenewAt = time.Now().AddDate(1, 0, 0), time.Now().Add(-time.Hour)
		autoCertificates = []*autocert.Certificate{&ahead}
	})
	for range 3 {
		autoPass(t.Context())
	}
	wantOrders(t, ca, "example.com", "example.com")
	withGlobalLock(func() { autoCertificates, autoLoaded = nil, false })
	autoPass(t.Context())
	wantOrders(t, ca, "example.com", "example.com")
	if served := servedFor("example.com"); served == nil || served.Equal(first) {
		t.Error("the new one isn't in use")
	}
}

// The e-mail is changed in the account that there is, once, and not in each order.
func TestTheEmailOfTheAccountChanges(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com", "other.com")
	automaticOn(t)
	autoPass(t.Context())
	account := func() (saved autoAccount) {
		content, _ := os.ReadFile(dir + certificatesDirName + "/" + autoFolderName + "/" + autoAccountFile)
		_ = json.Unmarshal(content, &saved)
		return saved
	}
	before := account()
	if ca.Contact != "mailto:admin@example.com" || before.Email != "admin@example.com" {
		t.Errorf("%q %+v", ca.Contact, before)
	}
	withGlobalLock(func() {
		if done, message := changeAutoMode("", "new@example.com", true, false); !done || autoEmail != "new@example.com" || autoGlobalMode != modeAuto {
			t.Error(message)
		}
		domainAliases["alias.org"] = "example.com" // Something to ask for
	})
	autoPass(t.Context())
	if after := account(); ca.Contact != "mailto:new@example.com" || after.Email != "new@example.com" || after.Location != before.Location || after.Key != before.Key {
		t.Errorf("%q %+v", ca.Contact, after)
	}
	if servedFor("alias.org") == nil {
		t.Error("no certificate with the account changed")
	}
	ca.Contact = ""
	withGlobalLock(func() { domainAliases["another.org"] = "example.com" })
	autoPass(t.Context())
	if ca.Contact != "" || servedFor("another.org") == nil {
		t.Errorf("said again: %q", ca.Contact)
	}
}

func TestExpiredCertificatesLeaveTheStore(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	folder := dir + certificatesDirName + "/" + autoFolderName + "/"
	kept := autoCertificates[0]
	withGlobalLock(func() {
		for id, days := range map[string]int{"cert-old.json": -31, "cert-recent.json": -29} {
			leaf := *kept.Leaf
			leaf.NotBefore, leaf.NotAfter = time.Now().AddDate(0, 0, days-90), time.Now().AddDate(0, 0, days)
			pair := *kept.TLS
			pair.Leaf = &leaf
			autoCertificates = append(autoCertificates, &autocert.Certificate{ID: id, Group: "example.com", CA: kept.CA, Issued: leaf.NotBefore, Leaf: &leaf, TLS: &pair})
			os.WriteFile(folder+id, nil, 0600)
		}
	})
	autoPass(t.Context())
	var left []string
	for _, file := range []string{kept.ID, "cert-old.json", "cert-recent.json"} {
		if _, err := os.Stat(folder + file); err == nil {
			left = append(left, file)
		}
	}
	if !slices.Equal(left, []string{kept.ID, "cert-recent.json"}) || len(autoCertificates) != 2 {
		t.Errorf("%q, %d in use", left, len(autoCertificates))
	}
	if served := servedFor("example.com"); served == nil || !served.Equal(kept.Leaf) {
		t.Error("the good one isn't served")
	}
}

// The disk fills up between the check and the end of the order: the certificate is used all the same, and not asked for again.
func TestACertificateThatCannotBeSavedIsUsed(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	log := captureLog(t)
	create := createTempFile
	t.Cleanup(func() { createTempFile = create })
	createTempFile = func(folder string, pattern string) (*os.File, error) {
		ca.Lock()
		defer ca.Unlock()
		if len(ca.Issued) > 0 {
			return nil, errors.New("no space left")
		}
		return create(folder, pattern)
	}
	autoPass(t.Context())
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
	if servedFor("example.com") == nil || !strings.Contains(log.String(), "An automatic certificate can't be saved") {
		t.Errorf("%s", log)
	}
}

// A state that can't be understood is an empty one: everything is tried again.
func TestAStateThatIsCutIsEmpty(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	ca.Refused["example.com"] = true
	automaticOn(t)
	autoPass(t.Context())
	ca.Refused["example.com"] = false
	if err := os.WriteFile(dir+certificatesDirName+"/"+autoFolderName+"/"+autoStateFile, []byte(`{"names":{"exam`), 0600); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { autoLoaded, autoState = false, autocert.State{} })
	autoPass(t.Context())
	if servedFor("example.com") == nil {
		t.Errorf("%+v", autoState)
	}
}

// What is chosen is in the file, and comes back from it.
func TestTheModesAreSavedAndReadAgain(t *testing.T) {
	automaticSetup(t, "example.com")
	withGlobalLock(func() {
		autoGlobalMode, autoPanelMode, autoEmail, autoTerms = modeManual, modeAuto, `me+"<b>@example.com`, true
		var config map[string]map[string]any
		if err := json.Unmarshal([]byte(createDefaultConfig(true, false, true)), &config); err != nil {
			t.Fatal(err)
		}
		autoGlobalMode, autoPanelMode, autoEmail, autoTerms = "", "", "", false
		if general := config["."]; general["CM"] != modeManual || general["PCM"] != modeAuto || general["CE"] != `me+"<b>@example.com` || general["CT"] != "1" {
			t.Errorf("%v", general)
		}
		config["."]["CE"] = "me@example.com"
		loadAutoSettings(config["."])
		if autoGlobalMode != modeManual || autoPanelMode != modeAuto || autoEmail != "me@example.com" || !autoTerms {
			t.Errorf("%q %q %q %v", autoGlobalMode, autoPanelMode, autoEmail, autoTerms)
		}
	})
}

// Of two certificates with the same name, the last one is used, also once the store is read, whatever their files are called.
func TestTheLastCertificateOfTheStoreIsUsed(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() { domainAliases["alias.org"] = "example.com" })
	autoPass(t.Context())
	folder := dir + certificatesDirName + "/" + autoFolderName + "/"
	last, first := autoCertificates[0], autoCertificates[1]
	for _, names := range [][2]string{{"cert-1.json", "cert-2.json"}, {"cert-2.json", "cert-1.json"}} {
		if os.Rename(folder+last.ID, folder+"last") != nil || os.Rename(folder+first.ID, folder+"first") != nil || os.Rename(folder+"last", folder+names[0]) != nil || os.Rename(folder+"first", folder+names[1]) != nil {
			t.Fatal("not renamed")
		}
		last, first = &autocert.Certificate{ID: names[0], Leaf: last.Leaf}, &autocert.Certificate{ID: names[1], Leaf: first.Leaf}
		withGlobalLock(func() { autoCertificates, autoLoaded = nil, false })
		loadAutoStore()
		if served := servedFor("example.com"); len(autoCertificates) != 2 || served == nil || !served.Equal(last.Leaf) {
			t.Errorf("%q: the first one is served", names)
		}
	}
}

// The directory that is followed has certificates, and nothing opened HTTPS before.
func TestTheStoreOpensHTTPS(t *testing.T) {
	automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	_ = servers[0].Close()
	for i := 0; i < 100 && httpsListening.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	withGlobalLock(func() {
		autoCertificates, autoLoaded = nil, false
		servers[0] = createSafeServer(tlsConfig)
	})
	if httpsListening.Load() {
		t.Fatal("it is open: the test proves nothing")
	}
	loadAutoStore()
	if !httpsListening.Load() {
		t.Error("HTTPS is closed, and there is a certificate")
	}
}

// A wildcard has no automatic certificate, but its aliases do.
func TestTheModeOfAWildcardWithAnAlias(t *testing.T) {
	_, ca := automaticSetup(t, "example.org", "example.org/#")
	automaticOn(t)
	withGlobalLock(func() {
		if siteIsAuto("example.org", "*") {
			t.Error("automatic without an alias")
		}
		if done, message := setSiteMode(false, modeAuto, "example.org", "*"); done || !strings.Contains(message, "wildcard") {
			t.Errorf("%v %s", done, message)
		}
		if domainAliases["other.net"] = "other.org"; siteIsAuto("example.org", "*") {
			t.Error("automatic for the alias of another site")
		}
		if domainAliases["alias.net"] = "*.example.org"; !siteIsAuto("example.org", "*") {
			t.Error("manual with an alias")
		}
		if done, message := setSiteMode(false, modeAuto, "example.org", "*"); !done {
			t.Error(message)
		}
	})
	autoPass(t.Context())
	wantOrders(t, ca, "alias.net,example.org")
}

// The wildcard of a folder goes before an automatic certificate of the store until it is due.
func TestTheWildcardOfAFolderGoesFirst(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com", "example.com/shop")
	automaticOn(t)
	autoPass(t.Context())
	for _, step := range []struct {
		left time.Duration
		auto bool
	}{{80 * 24 * time.Hour, false}, {20 * 24 * time.Hour, true}} {
		writeAgedTestCertificate(t, dir+"example.com/", 90*24*time.Hour-step.left, step.left, "*.example.com", "example.com")
		withGlobalLock(func() {
			siteSSLConfig["example.com"].https = true
			if err := loadSiteCertificate("example.com", dir+"example.com/"); err != nil {
				t.Error(err)
			}
			publishCertificates()
		})
		if leaf := servedFor("shop.example.com"); leaf == nil || (leaf.Issuer.CommonName == "Fake ACME") != step.auto {
			t.Errorf("with %v left: %v", step.left, leaf)
		}
	}
}

// Certbot leaves alone what is of the automatic mode, unless it is about to expire and there is no automatic one for it.
func TestWhatTheAutomaticModeTakesCareOf(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	automaticSetup(t, "example.com")
	leaf := func(left time.Duration, names ...string) *x509.Certificate {
		return &x509.Certificate{DNSNames: names, NotBefore: now.Add(left - 90*day), NotAfter: now.Add(left)}
	}
	hosts := map[string]autoHost{"example.com": {"example.com", "example.com"}}
	for _, one := range []struct {
		name      string
		left      time.Duration
		automatic *x509.Certificate
		takes     bool
	}{
		{"manual.com", 20 * day, nil, false}, {"example.com", 20 * day, nil, true}, {"example.com", 5 * day, nil, false}, {"example.com", 5 * day, leaf(60*day, "example.com"), true},
		{"example.com", 5 * day, leaf(60*day, "other.com"), false}, {"example.com", 5 * day, leaf(4*day, "example.com"), false},
	} {
		withGlobalLock(func() {
			if autoCertificates = nil; one.automatic != nil {
				autoCertificates = []*autocert.Certificate{{Leaf: one.automatic}}
			}
			if takes := autoTakesCare(one.name, leaf(one.left, one.name), hosts, now); takes != one.takes {
				t.Errorf("%+v: %v", one, takes)
			}
			autoCertificates = nil
		})
	}
}

// After many failures, what has a certificate that expires tomorrow isn't left for tomorrow, and a success forgets them.
func TestTheNextTryComesBeforeTheCertificateExpires(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	before := autocert.Failure{Count: 9, At: time.Now().Add(-25 * time.Hour), Next: time.Now().Add(-time.Hour)}
	withGlobalLock(func() {
		certificate := *autoCertificates[0]
		leaf := *certificate.Leaf
		leaf.NotBefore, leaf.NotAfter = time.Now().AddDate(0, 0, -89), time.Now().AddDate(0, 0, 1)
		changed := *certificate.TLS
		certificate.Leaf, changed.Leaf = &leaf, &leaf
		certificate.TLS, certificate.Issued, certificate.RenewAt = &changed, leaf.NotBefore, leaf.NotBefore
		autoCertificates = []*autocert.Certificate{&certificate}
		autoState = autocert.State{Names: map[string]autocert.Failure{"example.com": before}}
		publishCertificates()
	})
	soon := func(what string, failure autocert.Failure) {
		t.Helper()
		if wait := time.Until(failure.Next); failure.Count != 10 || wait < 5*time.Hour || wait > 6*time.Hour {
			t.Errorf("%s waits %v: %+v", what, wait, failure)
		}
	}
	ca.Refused["example.com"], ca.OnlyOnce = true, true
	autoPass(t.Context())
	soon("the name", autoState.Names["example.com"])
	create := createTempFile
	t.Cleanup(func() { createTempFile = create })
	createTempFile = func(string, string) (*os.File, error) { return nil, errors.New("no space left") }
	withGlobalLock(func() { autoState = autocert.State{Shards: map[string]autocert.Failure{"example.com/0": before}} })
	autoPass(t.Context())
	soon("the certificate", autoState.Shards["example.com/0"])
	createTempFile = create
	ca.Refused["example.com"] = false
	withGlobalLock(func() { autoState = autocert.State{Names: map[string]autocert.Failure{"example.com": before}} })
	autoPass(t.Context())
	if len(autoState.Names)+len(autoState.Shards) != 0 || len(ca.Issued) != 2 {
		t.Errorf("%+v, %d issued", autoState, len(ca.Issued))
	}
}

// "Try now" while the authority asked to wait: it says so once it has looked, and not that it is in process for ever.
func TestTryNowWhileTheAuthorityAskedToWait(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	loadAutoStore()
	withGlobalLock(func() { autoState.PausedUntil = time.Now().Add(30 * time.Minute) })
	try := func(again bool) (message string) {
		withGlobalLock(func() { _, message = tryAutoNow(again, true, "example.com", []string{"example.com"}) })
		return message
	}
	if message := try(true); !isCertificateWait(message) {
		t.Errorf("%q", message)
	}
	autoPass(t.Context())
	if message := try(false); !strings.Contains(message, "asked to wait") {
		t.Errorf("%q", message)
	}
	wantOrders(t, ca)
}

// A domain that has all the certificates of the week waits alone: the others don't wait for it.
func TestTheLimitOfADomainStopsOnlyIt(t *testing.T) {
	_, ca := automaticSetup(t, "aaa.com", "bbb.com", "ccc.com")
	ca.Crowded["aaa.com"] = true
	automaticOn(t)
	autoPass(t.Context())
	wantOrders(t, ca, "aaa.com", "bbb.com", "ccc.com")
	if servedFor("bbb.com") == nil || servedFor("ccc.com") == nil || autoState.Paused(time.Now()) || !strings.Contains(autoState.Shards["aaa.com/0"].Reason, "too many certificates") {
		t.Errorf("%+v", autoState)
	}
}

// A full disk lets an empty file be made: what is written before the order takes more than a certificate.
func TestTheStoreIsCheckedWithAFileThatTakesSpace(t *testing.T) {
	automaticSetup(t, "example.com")
	folder := filepath.ToSlash(t.TempDir()) + "/"
	create := createTempFile
	t.Cleanup(func() { createTempFile = create })
	createTempFile = func(within string, pattern string) (*os.File, error) {
		file, err := create(within, pattern)
		if err == nil {
			err = os.Link(file.Name(), folder+"written") // Its content, once it is renamed and deleted
		}
		return file, err
	}
	if problem := autoFolderProblem(folder); problem != "" {
		t.Fatal(problem)
	}
	written, err := os.Stat(folder + "written")
	if err != nil || written.Size() < 32<<10 || fileExists(folder+"check") {
		t.Errorf("%v %v", written, err)
	}
}

// A site that goes back to the manual mode keeps the HTTPS of its aliases and of its www, which is redirected to it, while
// their certificate is valid. Certbot doesn't renew it for them: once it expires, they aren't redirected to it.
func TestASiteBackInTheManualModeKeepsItsOtherNames(t *testing.T) {
	automaticSetup(t, "example.com")
	withGlobalLock(func() {
		siteSSLConfig["example.com"].https, siteSSLConfig["example.com"].wwwToRoot = true, true
		domainAliases["alias.org"] = "example.com"
	})
	automaticOn(t)
	autoPass(t.Context())
	names := []string{"example.com", "www.example.com", "alias.org"}
	withGlobalLock(func() {
		if done, message := setSiteMode(false, modeManual, "example.com", ""); !done {
			t.Error(message)
		}
	})
	for _, name := range names {
		if servedFor(name) == nil {
			t.Errorf("%s lost its HTTPS", name)
		}
	}
	withGlobalLock(func() { // It expires, and nothing publishes the certificates
		changed := *autoCertificates[0]
		leaf := *changed.Leaf
		leaf.NotBefore, leaf.NotAfter = time.Now().AddDate(0, 0, -91), time.Now().Add(time.Second)
		pair := *changed.TLS
		changed.Leaf, pair.Leaf, changed.TLS = &leaf, &leaf, &pair
		autoCertificates = []*autocert.Certificate{&changed}
		publishCertificates()
	})
	if servedFor("alias.org") == nil {
		t.Fatal("it isn't served before it expires: the test proves nothing")
	}
	time.Sleep(1200 * time.Millisecond)
	autoPass(t.Context())
	for _, name := range names { // The site's own name goes on with it, as with one of its folder: Certbot tries every day
		if leaf := servedFor(name); (leaf != nil) != (name == "example.com") {
			t.Errorf("%s: %v", name, leaf)
		}
	}
}

// The folder of a site of the manual mode goes away and comes back: its automatic certificate does too.
func TestAManualSiteThatComesBackKeepsItsAutomaticCertificate(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com", "other.com")
	withGlobalLock(func() { siteSSLConfig["example.com"].https = true })
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() { setSiteMode(false, modeManual, "example.com", "") })
	if servedFor("example.com") == nil {
		t.Fatal("it has no HTTPS in the manual mode")
	}
	if err := os.Rename(dir+"example.com", dir+"_away"); err != nil {
		t.Fatal(err)
	}
	updateSettings(true)
	if servedFor("example.com") != nil {
		t.Fatal("it is still served: the test proves nothing")
	}
	if err := os.Rename(dir+"_away", dir+"example.com"); err != nil {
		t.Fatal(err)
	}
	updateSettings(true)
	autoPass(t.Context())
	if servedFor("example.com") == nil {
		t.Error("it came back without HTTPS")
	}
}

// R. HTTPS is turned on again in a site whose only certificate is the automatic one that it had.
func TestHTTPSIsTurnedOnAgainWithTheAutomaticCertificate(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "other.com")
	ca.Refused["other.com"] = true
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() {
		setSiteMode(false, modeManual, "example.com", "")
		setSiteMode(false, modeManual, "other.com", "")
	})
	if servedFor("example.com") != nil {
		t.Fatal("it is served without R. HTTPS: the test proves nothing")
	}
	withGlobalLock(func() {
		if done, message := siteSSLSettingCheckers["S"](false, "1", "example.com", ""); !done || !siteSSLConfig["example.com"].https {
			t.Error(message)
		}
		if done, _ := siteSSLSettingCheckers["S"](false, "1", "example.com", ""); done {
			t.Error("turned on twice")
		}
		if done, _ := siteSSLSettingCheckers["S"](false, "1", "other.com", ""); done {
			t.Error("turned on without a certificate")
		}
	})
	if servedFor("example.com") == nil {
		t.Error("R. HTTPS is on, and the certificate isn't used")
	}
}

// Without its DNS adapter, a site, or the panel, goes on in the manual mode that the adapter gave it: who empties it is
// asking Certbot for the certificate in another way.
func TestTheModeStaysWithoutTheAdapter(t *testing.T) {
	automaticSetup(t, "example.com", "other.com")
	withGlobalLock(func() {
		defaultSettingValidators["."]["PA"]("panel.example.net", internalAuth)
		siteSSLSettingCheckers["A"](false, "dns-route53", "example.com", "")
		panelCertAdapter = "dns-route53"
	})
	automaticOn(t)
	withGlobalLock(func() {
		if siteIsAuto("example.com", "") || panelMode() != modeManual {
			t.Fatal("automatic with an adapter")
		}
		siteSSLSettingCheckers["A"](false, "", "example.com", "")
		siteSSLSettingCheckers["A"](false, "", "other.com", "")
		panelCertificateAction("0", "", "", true)
		if siteIsAuto("example.com", "") || panelMode() != modeManual {
			t.Error("without the adapter, it changed to automatic")
		}
		if !siteIsAuto("other.com", "") {
			t.Error("other.com had no adapter, and it changed to manual")
		}
	})
}

// A site whose folder isn't there when the global mode changes to the manual one also gets the e-mail for Certbot.
func TestTheEmailForCertbotOfASiteThatIsAway(t *testing.T) {
	dir, _ := automaticSetup(t, "example.com", "manual.com", "other.com")
	withGlobalLock(func() {
		siteSSLConfig["manual.com"].mode, siteSSLConfig["example.com"].https = modeManual, true
		autoTerms, autoEmail = true, "admin@example.com"
	})
	for _, site := range []string{"example.com", "manual.com"} {
		if err := os.Rename(dir+site, dir+"_"+site); err != nil {
			t.Fatal(err)
		}
	}
	updateSettings(true)
	withGlobalLock(func() {
		if siteExists("example.com", "") || dormantSites["example.com"] == nil {
			t.Fatal("it isn't away: the test proves nothing")
		}
		changeAutoMode(modeManual, "", false, false)
	})
	for _, site := range []string{"example.com", "manual.com"} {
		if err := os.Rename(dir+"_"+site, dir+site); err != nil {
			t.Fatal(err)
		}
	}
	updateSettings(true)
	withGlobalLock(func() {
		if email := settingsOf("example.com").email; email != "admin@example.com" {
			t.Errorf("example.com has the e-mail %q", email)
		}
		if email := settingsOf("manual.com").email; email != "" {
			t.Errorf("manual.com wasn't automatic, and has the e-mail %q", email)
		}
	})
}

// The terms can be accepted without the automatic mode in every site: only the chosen ones ask for a certificate.
func TestTheAutomaticModeOnlyInTheChosenSites(t *testing.T) {
	_, ca := automaticSetup(t, "example.com", "other.com")
	withGlobalLock(func() {
		if done, message := changeAutoMode(modeManual, "", false, true); !done || !strings.Contains(message, "only in the sites that you choose") {
			t.Errorf("%v %s", done, message)
		}
	})
	autoPass(t.Context())
	wantOrders(t, ca)
	withGlobalLock(func() {
		if done, message := setSiteMode(false, modeAuto, "example.com", ""); !done {
			t.Error(message)
		}
	})
	autoPass(t.Context())
	wantOrders(t, ca, "example.com")
}

// The name of the site is marked with HTTPS in the panel, also while that of an alias fails.
func TestTheSiteIsSaidToHaveHTTPSWhileAnAliasFails(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	ca.Refused["alias.org"] = true
	withGlobalLock(func() { domainAliases["alias.org"] = "example.com" })
	automaticOn(t)
	said := func() (status string) {
		withReadLock(func() { status = autoStatusJSON("example.com", "", []string{"alias.org"}) })
		return status
	}
	if status := said(); !strings.Contains(status, `"MS":"waiting"`) || !strings.Contains(status, `"MH":"0"`) {
		t.Error(status)
	}
	autoPass(t.Context())
	if status := said(); !strings.Contains(status, `"MS":"failed"`) || !strings.Contains(status, `"MH":"1"`) {
		t.Error(status)
	}
	withGlobalLock(func() { setSiteMode(false, modeManual, "example.com", "") })
	if status := said(); !strings.Contains(status, `"MM":"manual"`) || !strings.Contains(status, `"MH":"0"`) {
		t.Error(status)
	}
}

// The authority brings the renewal forward, as when it has to revoke: Turbo learns it in its next question, keeps it on the
// disk, and renews the certificate then. An answer that fails changes nothing.
func TestTheRenewalIsWhenTheAuthoritySays(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	issued := autoCertificates[0]
	if wait := time.Until(issued.CheckAt); wait < 5*time.Hour || wait > 7*time.Hour || issued.WindowStart.IsZero() || issued.RenewAt.Before(issued.WindowStart) || issued.RenewAt.After(issued.WindowEnd) {
		t.Errorf("asked again in %v: %+v", wait, issued)
	}
	turn := func(ahead time.Duration) {
		withGlobalLock(func() {
			certificate := *autoCertificates[0]
			certificate.CheckAt = time.Now().Add(ahead)
			autoCertificates = []*autocert.Certificate{&certificate}
		})
	}
	ca.RenewalsAsked = 0
	autoPass(t.Context())
	if ca.RenewalsAsked != 0 {
		t.Error("asked before its turn")
	}
	start, end := time.Now().Add(20*24*time.Hour).UTC().Truncate(time.Second), time.Now().Add(21*24*time.Hour).UTC().Truncate(time.Second)
	ca.Window = func(*x509.Certificate) (time.Time, time.Time) { return start, end }
	turn(-time.Minute)
	autoPass(t.Context())
	moved := autoCertificates[0]
	if ca.RenewalsAsked != 1 || !moved.WindowStart.Equal(start) || !moved.WindowEnd.Equal(end) || moved.RenewAt.Before(start) || moved.RenewAt.After(end) || time.Until(moved.CheckAt) < time.Hour {
		t.Errorf("asked %d times: %+v", ca.RenewalsAsked, moved)
	}
	turn(48 * time.Hour) // Noted with the clock ahead
	autoPass(t.Context())
	if again := autoCertificates[0]; ca.RenewalsAsked != 2 || !again.RenewAt.Equal(moved.RenewAt) {
		t.Errorf("asked %d times: the moment changed from %v to %v with the same window", ca.RenewalsAsked, moved.RenewAt, again.RenewAt)
	}
	withGlobalLock(func() { autoCertificates, autoLoaded = nil, false })
	loadAutoStore()
	if saved := autoCertificates[0]; !saved.WindowStart.Equal(start) || !saved.RenewAt.Equal(moved.RenewAt) {
		t.Errorf("not saved: %+v", saved)
	}
	log := captureLog(t)
	known := ca.Issued
	ca.Lock()
	ca.Issued = nil // It doesn't know the certificate
	ca.Unlock()
	turn(-time.Minute)
	autoPass(t.Context())
	ca.Lock()
	ca.Issued = known
	ca.Unlock()
	if kept := autoCertificates[0]; !kept.RenewAt.Equal(moved.RenewAt) || time.Until(kept.CheckAt) < time.Hour || !strings.Contains(log.String(), "didn't say when to renew") {
		t.Errorf("%+v\n%s", kept, log)
	}
	wantOrders(t, ca, "example.com")
	ca.Window = func(*x509.Certificate) (time.Time, time.Time) {
		return time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)
	}
	withGlobalLock(func() { // Not just issued, which waits
		certificate := *autoCertificates[0]
		certificate.Issued, certificate.CheckAt = time.Now().AddDate(0, 0, -10), time.Now()
		autoCertificates = []*autocert.Certificate{&certificate}
	})
	autoPass(t.Context())
	wantOrders(t, ca, "example.com", "example.com")
	if ca.Orders[1].Replaces == "" || len(autoCertificates) != 2 {
		t.Errorf("%+v, %d certificates", ca.Orders, len(autoCertificates))
	}
}

// What the panel shows of several names is what expires first.
func TestTheDateOfSeveralCertificates(t *testing.T) {
	automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	withGlobalLock(func() { domainAliases["alias.org"] = "example.com" })
	now := time.Now()
	first, last := now.AddDate(0, 0, 50), now.AddDate(0, 0, 80)
	for _, dates := range [][2]time.Time{{first, last}, {last, first}} {
		withGlobalLock(func() {
			kept := autoCertificates[0]
			autoCertificates = nil
			for i, name := range []string{"example.com", "alias.org"} {
				leaf := *kept.Leaf
				leaf.DNSNames, leaf.NotBefore, leaf.NotAfter = []string{name}, now.AddDate(0, 0, -1), dates[i]
				pair := *kept.TLS
				pair.Leaf = &leaf
				autoCertificates = append(autoCertificates, &autocert.Certificate{ID: name, Group: "example.com", CA: kept.CA, Issued: now, Leaf: &leaf, TLS: &pair})
			}
			publishCertificates()
			if status := autoStatusJSON("example.com", "", []string{"alias.org"}); !strings.Contains(status, `"MS":"active","MU":"`+first.UTC().Format("2006-01-02")) {
				t.Error(status)
			}
		})
	}
}

// An automatic certificate that is about to expire is in the log every day, while it is in use.
func TestTheLogSaysThatAnAutomaticCertificateEnds(t *testing.T) {
	automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	said := func() bool {
		log := captureLog(t)
		warnAutoCertificatesEnding()
		return strings.Contains(log.String(), "expires soon, and it couldn't be renewed")
	}
	if said() {
		t.Error("said of a good one")
	}
	withGlobalLock(func() {
		certificate := *autoCertificates[0]
		leaf := *certificate.Leaf
		leaf.NotBefore, leaf.NotAfter = time.Now().AddDate(0, 0, -87), time.Now().AddDate(0, 0, 3)
		pair := *certificate.TLS
		certificate.Leaf, pair.Leaf, certificate.TLS = &leaf, &leaf, &pair
		autoCertificates = []*autocert.Certificate{&certificate}
		publishCertificates()
	})
	if !said() {
		t.Error("not said")
	}
	withGlobalLock(func() { setSiteMode(false, modeManual, "example.com", "") }) // Without R. HTTPS it isn't in use
	if said() {
		t.Error("said of one that isn't in use")
	}
}

// What the panel is told of where HTTPS is, and of the authority.
func TestWhatThePanelIsToldOfTheAutomaticMode(t *testing.T) {
	automaticSetup(t, "example.com")
	for address, reachable := range map[string]string{"127.0.0.1:443": "0", "localhost:443": "0", "[::1]:443": "0", ":443": "1", "0.0.0.0:443": "1", "192.0.2.1:443": "1"} {
		withGlobalLock(func() {
			previous := httpsAddr
			defer func() { httpsAddr = previous }()
			if httpsAddr = address; !strings.Contains(autoSettingsJSON(true), `"CAH":"`+reachable+`"`) {
				t.Errorf("%s: %s", address, autoSettingsJSON(true))
			}
		})
	}
	directory := autoDirectory
	withGlobalLock(func() {
		if !strings.Contains(autoSettingsJSON(true), `"CAU":"`+directory) || !strings.Contains(autoSettingsJSON(true), `"CAA":"0"`) {
			t.Error(autoSettingsJSON(true))
		}
		if autoDirectory = letsEncrypt; !strings.Contains(autoSettingsJSON(true), `"CAU":"https://letsencrypt.org/repository/"`) {
			t.Error(autoSettingsJSON(true))
		}
		autoDirectory = directory
	})
}

// Going back to the manual mode gives Certbot the e-mail only to who leaves the automatic one without its own.
func TestTheEmailForCertbotOfTheSiteThatLeaves(t *testing.T) {
	automaticSetup(t, "example.com", "own.com", "manual.com")
	automaticOn(t)
	withGlobalLock(func() {
		siteSSLConfig["own.com"].email, siteSSLConfig["manual.com"].mode = "own@example.com", modeManual
		for site, email := range map[string]string{"example.com": "admin@example.com", "own.com": "own@example.com", "manual.com": ""} {
			if done, message := setSiteMode(false, modeManual, site, ""); !done || siteSSLConfig[site].email != email {
				t.Errorf("%s: %q, %s", site, siteSSLConfig[site].email, message)
			}
		}
		setSiteMode(false, modeAuto, "manual.com", "")
		if siteSSLConfig["manual.com"].email != "" {
			t.Error("the e-mail of who enters the automatic mode changed")
		}
	})
}

// A good store is read without a word. A certificate that is cut is said, and another one is asked for.
func TestACertificateThatIsCutIsAskedForAgain(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	readAgain := func() string {
		log := captureLog(t)
		withGlobalLock(func() { autoCertificates, autoLoaded = nil, false })
		loadAutoStore()
		return log.String()
	}
	if log := readAgain(); strings.Contains(log, "WARN") || len(autoCertificates) != 1 {
		t.Errorf("%d certificates: %s", len(autoCertificates), log)
	}
	file := dir + certificatesDirName + "/" + autoFolderName + "/" + autoCertificates[0].ID
	content, _ := os.ReadFile(file)
	if err := os.WriteFile(file, content[:len(content)/2], 0600); err != nil {
		t.Fatal(err)
	}
	if log := readAgain(); !strings.Contains(log, "An automatic certificate can't be read") || len(autoCertificates) != 0 {
		t.Errorf("%d certificates: %s", len(autoCertificates), log)
	}
	autoPass(t.Context())
	wantOrders(t, ca, "example.com", "example.com")
	if servedFor("example.com") == nil {
		t.Error("not served")
	}
}

// While the certificate is being asked for, the panel says so, and "Try now" doesn't ask for it twice.
func TestTheStatusWhileItIsAskedFor(t *testing.T) {
	_, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	during := autoStatusOf{}
	autoLookup = func(context.Context, string) error {
		withGlobalLock(func() {
			during = autoStatus("example.com", []string{"example.com"}, time.Now())
			tryAutoNow(true, true, "example.com", []string{"example.com"})
		})
		return nil
	}
	autoPass(t.Context())
	autoPass(t.Context())
	if during.state != autoStateWorking {
		t.Errorf("%+v", during)
	}
	wantOrders(t, ca, "example.com")
}

// After a restart, the account and the certificates are those of the disk: the authority is asked when to renew, and the
// next order is of the same account.
func TestTheAccountOfTheDiskIsUsedAfterARestart(t *testing.T) {
	dir, ca := automaticSetup(t, "example.com")
	automaticOn(t)
	autoPass(t.Context())
	file := dir + certificatesDirName + "/" + autoFolderName + "/" + autoAccountFile
	before, _ := os.ReadFile(file)
	certificate := *autoCertificates[0]
	certificate.CheckAt = time.Now().Add(-time.Minute)
	if err := saveAutoFile(autoFolder(), certificate.ID, &certificate); err != nil {
		t.Fatal(err)
	}
	autoClient, autoAccountFor.PrivateKey, autoAccountFor.Location, autoAccountIn, autoAccountEmail = nil, nil, "", "", ""
	withGlobalLock(func() {
		autoCertificates, autoState, autoAccountKnown, autoLoaded = nil, autocert.State{}, false, false
	})
	ca.RenewalsAsked, ca.NoAccounts = 0, true // A new account would be refused
	autoPass(t.Context())
	if ca.RenewalsAsked != 1 || !autoAccountKnown || len(autoCertificates) != 1 {
		t.Errorf("asked %d times, account known: %v, %d certificates", ca.RenewalsAsked, autoAccountKnown, len(autoCertificates))
	}
	wantOrders(t, ca, "example.com")
	withGlobalLock(func() { domainAliases["alias.org"] = "example.com" })
	autoPass(t.Context())
	if after, _ := os.ReadFile(file); servedFor("alias.org") == nil || string(after) != string(before) {
		t.Errorf("%+v, the account changed: %v", autoState, string(after) != string(before))
	}
}

// What is changed in the panel is done at once, without waiting for the next look, and the e-mail for Certbot is only for
// who leaves the automatic mode.
func TestTheChangesOfThePanelWakeTheWork(t *testing.T) {
	automaticSetup(t, "example.com")
	withGlobalLock(func() { defaultSettingValidators["."]["PA"]("panel.example.net", internalAuth) })
	woken := func(what string, change func() (bool, string)) {
		t.Helper()
		select {
		case <-autoWake:
		default:
		}
		withGlobalLock(func() {
			if done, message := change(); !done && !isCertificateWait(message) {
				t.Errorf("%s: %s", what, message)
			}
		})
		select {
		case <-autoWake:
		default:
			t.Errorf("%s: it waits for the next look", what)
		}
	}
	emails := func(what string, site string, panel string) {
		t.Helper()
		if siteSSLConfig["example.com"].email != site || panelCertEmail != panel {
			t.Errorf("%s: %q and %q", what, siteSSLConfig["example.com"].email, panelCertEmail)
		}
	}
	tryPanel := func() (bool, string) {
		return tryAutoNow(true, autoActive() && panelMode() == modeAuto, panelCertDirName, autoPanelNames())
	}
	withGlobalLock(func() {
		if done, message := tryPanel(); done || !strings.Contains(message, "are off here") {
			t.Errorf("%v %s", done, message)
		}
	})
	woken("on", func() (bool, string) { return changeAutoMode(modeAuto, "admin@example.com", true, true) })
	woken("on again", func() (bool, string) { return changeAutoMode(modeAuto, "", false, false) })
	emails("automatic", "", "")
	woken("the e-mail", func() (bool, string) { return changeAutoMode("", "other@example.com", true, false) })
	woken("a site", func() (bool, string) { return setSiteMode(false, modeAuto, "example.com", "") })
	woken("none chosen for a site", func() (bool, string) { return setSiteMode(false, "", "example.com", "") })
	woken("the panel", func() (bool, string) { return changePanelMode(modeAuto) })
	woken("none chosen for the panel", func() (bool, string) { return changePanelMode("") })
	woken("try the panel", tryPanel)
	emails("still automatic", "", "")
	woken("off", func() (bool, string) { return changeAutoMode(modeManual, "", false, false) })
	emails("off", "other@example.com", "other@example.com")
}
