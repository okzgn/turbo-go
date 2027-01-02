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
		if status := autoStatus("example.com", []string{"example.com"}, time.Now()); status.state != autoStateEnding || !strings.HasPrefix(status.reason, "The certificate in use expires on ") || !strings.HasSuffix(status.reason, "renewed: asking for the certificate: too many certificates") {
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
