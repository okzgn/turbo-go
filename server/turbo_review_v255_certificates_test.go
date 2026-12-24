package server

// The tests of the findings about the certificates of the review of v2.5.5: each failed before its fix.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// r255Lines are the lines of the log that have every one of texts.
func r255Lines(logs *syncBuffer, texts ...string) (lines []string) {
	for _, line := range strings.Split(logs.String(), "\n") {
		found := line != ""
		for _, text := range texts {
			found = found && strings.Contains(line, text)
		}
		if found {
			lines = append(lines, line)
		}
	}
	return lines
}

// r255Issued are the certificates asked of the simulated Certbot, by its log.
func r255Issued(certbotLog string) int {
	calls, _ := os.ReadFile(certbotLog)
	return strings.Count(string(calls), `"certonly"`)
}

// r255Due leaves in dir two certificates that Turbo issued and that expire within validFor, so that they are due for
// their renewal: the one of the site localhost, with HTTPS on, and the panel's, of panel.test.
func r255Due(t *testing.T, dir string, validFor time.Duration) {
	t.Helper()
	for _, folder := range []string{panelCertDirName, certificatesDirName + "/localhost", certificatesDirName + "/" + panelCertDirName} {
		if err := os.MkdirAll(dir+folder, 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeAgedTestCertificate(t, dir+"localhost/", 65*24*time.Hour, validFor, "localhost")
	writeAgedTestCertificate(t, dir+panelCertDirName+"/", 65*24*time.Hour, validFor, "panel.test")
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"panel.test","PCE":"admin@example.org"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"1","E":"admin@example.org"}}}}`)
}

// r255PanelState is the "PCC" that the panel gets, on its host panel.test: true (its certificate is active), false (it
// offers to create it) or "WAIT".
func r255PanelState(t *testing.T, base string, token string) interface{} {
	t.Helper()
	_, body := postHost(t, base, "panel.test", "/admin:inside:sites", token)
	var data map[string]map[string]interface{}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		t.Fatalf("sites: %v in %q", err, body)
	}
	return data["."]["PCC"]
}

// r255State is the "C" that the panel gets of the site localhost: "1" (it offers "Delete SSL"), "0" ("Create SSL"), or why
// the last attempt failed.
func r255State(t *testing.T, base string, token string) string {
	t.Helper()
	_, body, err := post(base, "/admin:inside:subdomainData?s=localhost&d=", token)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Settings map[string]string `json:"!"`
	}
	if err := json.Unmarshal([]byte(body), &data); err != nil {
		t.Fatalf("subdomainData: %v in %q", err, body)
	}
	return data.Settings["C"]
}

// r255Mixed leaves in folder the chain of a certificate that is good for names with the key of another.
func r255Mixed(t *testing.T, folder string, names ...string) {
	t.Helper()
	writeAgedTestCertificate(t, folder, 24*time.Hour, 89*24*time.Hour, names...)
	key, err := os.ReadFile(folder + keyFileName)
	if err != nil {
		t.Fatal(err)
	}
	writeAgedTestCertificate(t, folder, 24*time.Hour, 89*24*time.Hour, names...)
	if err := os.WriteFile(folder+keyFileName, key, 0600); err != nil {
		t.Fatal(err)
	}
}

// V2.5.5 review M1: a renewal that fails is written in the log, the site's and the panel's: which one, how long the
// certificate in place has left, and why, in one line. Only "Renewing the certificate" was written, and the renewal
// could fail every day until the certificate expired.
func TestR255_M1_ARenewalThatFailsIsWritten(t *testing.T) {
	useFakeCertbot(t, "refused")
	dir := initForTest(t)
	r255Due(t, dir, 25*24*time.Hour+time.Hour)
	logs := captureLog(t)
	renewCertificates()
	waitIdle()
	for what, texts := range map[string][]string{
		"the site":  {`msg="Certificate not issued"`, "site=localhost"},
		"the panel": {`msg="Panel certificate not issued"`, "hosts=panel.test"},
	} {
		lines := r255Lines(logs, texts...)
		if len(lines) != 1 {
			t.Errorf("the renewal of %s failed: %d lines say so; expected one. Log:\n%s", what, len(lines), logs.String())
			continue
		}
		for _, text := range []string{"level=WARN", "daysLeft=25", "expires=20", `reason="Saving debug log`, "Certbot failed to authenticate some domains", "Detail: 192.0.2.1: Invalid response: 404 Some challenges have failed."} {
			if !strings.Contains(lines[0], text) {
				t.Errorf("the line of %s doesn't say %q:\n%s", what, text, lines[0])
			}
		}
		if strings.Contains(lines[0], `\n`) {
			t.Errorf("the reason of %s isn't in one line:\n%s", what, lines[0])
		}
	}
	if certificateFor("localhost") == nil || certificateFor("panel.test") == nil {
		t.Error("a certificate that is still valid isn't in use after its renewal failed")
	}

	// One that works says so, as before, and no more
	logs = captureLog(t)
	t.Setenv("FAKE_CERTBOT_MODE", "ok")
	renewCertificates()
	waitIdle()
	if len(r255Lines(logs, `msg="Certificate issued"`)) != 1 || len(r255Lines(logs, `msg="Panel certificate issued"`)) != 1 || len(r255Lines(logs, "not issued")) != 0 {
		t.Errorf("two renewals that worked: the log says\n%s", logs.String())
	}
}

// V2.5.5 review M1: "Create SSL" answers why the renewal of a certificate that is still valid failed, once. It answered
// that the certificate was active, and forgot why without having said it. Then it is what the certificate says (B8): due
// for its renewal, it is asked for again; put right meanwhile, it is active.
func TestR255_M1_TheErrorOfARenewalIsAnswered(t *testing.T) {
	certbotLog := useFakeCertbot(t, "fail")
	dir := initForTest(t)
	r255Due(t, dir, 25*24*time.Hour)
	base := startServer(t)
	withGlobalLock(func() { defaultSettingValidators["."]["PA"]("", internalAuth) }) // The panel, on any host
	token := login(t, base)
	const ask = "/admin:inside:cfgC?s=localhost&d=&a=1"
	fails := func() {
		t.Helper()
		renewCertificates()
		waitIdle()
		if got := r255State(t, base, token); !strings.Contains(got, "Simulated") {
			t.Fatalf("after the renewal failed, C is %q: the test proves nothing", got)
		}
	}
	answered := func(state string) {
		t.Helper()
		if code, body, _ := post(base, ask, token); code != 400 || !strings.Contains(body, "Simulated failure") {
			t.Errorf("cfgC a=1 after the renewal failed: %d %q; expected 400 with why", code, body)
		}
		if got := r255State(t, base, token); got != state {
			t.Errorf("once the error is answered, C is %q; expected %q", got, state)
		}
	}
	active := func() {
		t.Helper()
		if code, body, _ := post(base, ask, token); code != 200 || body != "SSL certificate active" {
			t.Errorf("cfgC a=1 with a certificate in its time: %d %q; expected 200, it is active", code, body)
		}
		if got := r255State(t, base, token); got != "1" {
			t.Errorf("with a certificate in its time, C is %q; expected 1", got)
		}
	}
	fails()
	writeAgedTestCertificate(t, dir+"localhost/", 24*time.Hour, 89*24*time.Hour, "localhost") // Renewed by hand
	refreshSiteCertificates()
	answered("1")
	active()

	r255Due(t, dir, 25*24*time.Hour)
	withGlobalLock(func() { defaultSettingValidators["."]["PA"]("", internalAuth) })
	fails()
	answered("0")
	t.Setenv("FAKE_CERTBOT_MODE", "ok") // What made it fail is put right
	before := r255Issued(certbotLog)
	if code, body, _ := post(base, ask, token); code != 202 {
		t.Errorf("cfgC a=1 again, with the certificate due for its renewal: %d %q; expected 202, it is tried again", code, body)
	}
	waitIdle()
	if issued := r255Issued(certbotLog) - before; issued != 1 {
		t.Errorf("Certbot was asked for %d certificates; expected 1", issued)
	}
	active()
}

// V2.5.5 review M1: once the panel shows the error of an attempt, it reads the site again: the certificate that a
// renewal couldn't replace is still there (it showed "Create SSL"), and the e-mail and the adapter come escaped (the
// next dialog offered admin%40example.org, which the server refuses).
func TestR255_M1_ThePageReadsTheSiteAgainAfterAnError(t *testing.T) {
	page, err := fs.ReadFile(embeddedGUI, "turbo.dev/inside/#.html")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(page, []byte("readAgain: function("))
	if start == -1 {
		t.Fatal("the page doesn't read the site again after an error")
	}
	readAgain := string(page[start:min(start+900, len(page))])
	for _, expected := range []string{"'/admin:inside:subdomainData' + context.request", "decodeURIComponent(r['E'] || '')", "decodeURIComponent(r['A'] || '')", "['C'] = def.value = (r['C'] || '0'), def.setting(def.value)"} {
		if !strings.Contains(readAgain, expected) {
			t.Errorf("what the page reads again after an error doesn't have %q:\n%s", expected, readAgain)
		}
	}
	for _, after := range []string{"this.wait.setFalse(), this.readAgain(", "def.wait.setFalse(), def.readAgain("} { // Refused at once, or known by asking for it
		if !bytes.Contains(page, []byte(after)) {
			t.Errorf("the page no longer has %q", after)
		}
	}
}

// V2.5.5 review M1: a certificate isn't asked for if its files can't be written in the folder of the site: that was
// found out once it was issued, it was thrown away, and each daily pass issued another one.
func TestR255_M1_ACertificateThatCantBeWrittenIsNotAskedFor(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	r255Due(t, dir, 20*24*time.Hour)
	withGlobalLock(func() { panelCertEmail = "" }) // The site's alone
	logs := captureLog(t)
	due := func(t *testing.T) {
		writeAgedTestCertificate(t, dir+"localhost/", 65*24*time.Hour, 20*24*time.Hour, "localhost")
	}
	threePasses := func(t *testing.T) {
		t.Helper()
		before, written := r255Issued(certbotLog), len(r255Lines(logs, "Certificate not issued"))
		for range 3 {
			renewCertificates()
			waitIdle()
		}
		if issued := r255Issued(certbotLog) - before; issued != 0 {
			t.Errorf("3 daily passes asked for %d certificates that couldn't be kept; expected none", issued)
		}
		lines := r255Lines(logs, "Certificate not issued", "site=localhost", "can't be written in their folder", "denied")
		if len(lines)-written != 3 {
			t.Errorf("3 daily passes: %d lines say why; expected one for each. Log:\n%s", len(lines)-written, logs.String())
		}
	}
	t.Run("simulated", func(t *testing.T) {
		due(t)
		create := createTempFile
		createTempFile = func(folder string, pattern string) (*os.File, error) {
			if strings.HasSuffix(folder, "/localhost/") {
				return nil, &os.PathError{Op: "open", Path: folder + pattern, Err: os.ErrPermission}
			}
			return create(folder, pattern)
		}
		defer func() { createTempFile = create }()
		threePasses(t)
	})
	t.Run("permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			t.Skip("needs the permissions of Unix, and a user that isn't root")
		}
		due(t)
		if err := os.Chmod(dir+"localhost", 0555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir+"localhost", 0755)
		threePasses(t)
	})
	// Once they can, the next pass renews it, and leaves nothing of the check in the folder
	due(t)
	renewCertificates()
	waitIdle()
	if expiry, err := certificateExpiry(dir + "localhost/" + certFileName); err != nil || time.Until(expiry) < 80*24*time.Hour {
		t.Errorf("the certificate expires %v (%v) once its folder can be written; expected the renewed one", expiry, err)
	}
	entries, _ := os.ReadDir(dir + "localhost")
	for _, entry := range entries {
		if name := entry.Name(); name != publicDirName && name != certFileName && name != keyFileName {
			t.Errorf("%s was left in the folder of the site", name)
		}
	}
}

// V2.5.5 review M1 and B11: why an attempt failed is never an empty text, nor another cause: the panel answers it, and
// the log says it. One whose time ran out before Certbot wrote anything gave an empty one, and any failure of
// "certbot --version", as the one of snap under the reference unit of systemd, was "Certbot is not installed".
func TestR255_M1_TheReasonOfAFailureIsTheRightOne(t *testing.T) {
	useFakeCertbot(t, "ok")
	dir := initForTest(t)
	run := func(limit time.Duration) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		defer cancel()
		status := runCertbot(ctx, certbotJob{names: []string{"localhost"}, email: "admin@example.org", webroot: dir + "localhost/@", certDir: dir + certificatesDirName + "/localhost", destDir: dir + "localhost/", site: true})
		reason, _ := status.(string)
		return reason
	}
	t.Setenv("FAKE_CERTBOT_MODE", "silent")
	if reason := run(time.Minute); !strings.Contains(reason, "wrote nothing") || !strings.Contains(reason, "exit status 1") {
		t.Errorf("a Certbot that fails without writing anything: %q", reason)
	}
	t.Setenv("FAKE_CERTBOT_MODE", "broken")
	if reason := run(time.Minute); !strings.HasPrefix(reason, "Certbot can't be run: ") || !strings.Contains(reason, "snap-confine") {
		t.Errorf("a Certbot that is installed and can't be run: %q", reason)
	}
	t.Setenv("FAKE_CERTBOT_MODE", "fail")
	if reason := run(time.Minute); reason != "Simulated failure: Requested domain is not a FQDN\n" {
		t.Errorf("a Certbot that says why it fails: %q; expected its text, as it is", reason)
	}
	t.Setenv("FAKE_CERTBOT_DELAY", "60000")
	limit := certbotTimeLimit
	certbotTimeLimit = 7 * time.Second
	defer func() { certbotTimeLimit = limit }()
	if reason := run(5 * time.Second); !strings.Contains(reason, "Certbot didn't end within its time limit (7s) and was stopped") {
		t.Errorf("a Certbot whose time ran out before it wrote anything: %q", reason)
	}
	broken := filepath.Join(t.TempDir(), "certbot")
	if runtime.GOOS == "windows" {
		broken += ".exe"
	}
	if err := os.WriteFile(broken, []byte("#!/nowhere/python3\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(broken))
	if reason := run(time.Minute); !strings.HasPrefix(reason, "Certbot can't be run: ") || !strings.Contains(reason, "certbot") {
		t.Errorf("a Certbot that doesn't even start: %q", reason)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := exec.LookPath("certbot"); err == nil {
		t.Skip("there is a certbot outside the PATH")
	}
	if reason := run(time.Minute); reason != "Certbot is not installed" {
		t.Errorf("without a Certbot: %q", reason)
	}
}

// V2.5.5 review M1: a certificate that Turbo issued and that can't be read (an empty fullchain.pem) is written in the
// log at each daily pass: it was never due, and nothing said it. One that isn't there was deleted: nothing is said.
func TestR255_M1_ACertificateThatCantBeReadIsWritten(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	r255Due(t, dir, 60*24*time.Hour)
	for _, folder := range []string{"localhost/", panelCertDirName + "/"} {
		if err := os.WriteFile(dir+folder+certFileName, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	logs := captureLog(t)
	renewCertificates()
	waitIdle()
	for _, texts := range [][]string{{"The certificate of a site can't be read", "site=localhost"}, {"The panel's certificate can't be read"}} {
		if lines := r255Lines(logs, append(texts, "level=WARN", "no PEM certificate")...); len(lines) != 1 {
			t.Errorf("%q: %d lines; expected one. Log:\n%s", texts, len(lines), logs.String())
		}
	}
	logs = captureLog(t)
	for _, folder := range []string{"localhost/", panelCertDirName + "/"} {
		if err := os.Remove(dir + folder + certFileName); err != nil {
			t.Fatal(err)
		}
	}
	renewCertificates()
	waitIdle()
	if lines := r255Lines(logs, "can't be read"); len(lines) != 0 {
		t.Errorf("certificates that were deleted: the log says\n%s", strings.Join(lines, "\n"))
	}
	if issued := r255Issued(certbotLog); issued != 0 {
		t.Errorf("Certbot was asked for %d certificates; expected none", issued)
	}
}

// V2.5.5 review M1: each daily pass writes in the log the certificates in use that have expired and, unless it renews
// them, those that are about to: one put by hand, or of a site without an e-mail, expired without a word.
func TestR255_M1_CertificatesThatEndAreWritten(t *testing.T) {
	useFakeCertbot(t, "ok")
	dir := initForTest(t)
	const day = 24 * time.Hour
	for site, certificate := range map[string]struct {
		age, left time.Duration
		names     []string
	}{
		"soon.test":     {85 * day, 5*day + time.Hour, []string{"soon.test"}},
		"later.test":    {70 * day, 20 * day, []string{"later.test"}},
		"gone.test":     {90 * day, -2*day + time.Hour, []string{"gone.test"}},
		"brief.test":    {3 * day, 3 * day, []string{"brief.test"}},          // Of six days: renewed halfway
		"ending.test":   {5 * day, day + time.Hour, []string{"ending.test"}}, // One of six days, late
		"renewed.test":  {85 * day, 5 * day, []string{"renewed.test"}},       // Issued by Turbo: this pass renews it
		"replaced.test": {90 * day, -day, []string{"replaced.test"}},         // Served with the one of the site below
		"valid.test":    {day, 80 * day, []string{"valid.test", "replaced.test"}},
	} {
		if err := os.MkdirAll(dir+site+"/@", 0755); err != nil {
			t.Fatal(err)
		}
		writeAgedTestCertificate(t, dir+site+"/", certificate.age, certificate.left, certificate.names...)
	}
	if err := os.MkdirAll(dir+certificatesDirName+"/renewed.test", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir+panelCertDirName, 0700); err != nil {
		t.Fatal(err)
	}
	writeAgedTestCertificate(t, dir+panelCertDirName+"/", 90*day, -2*day+time.Hour, "panel.test") // Put by hand
	on := `{"":{"!":{"S":"1"}}}`
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"panel.test"},"soon.test":`+on+`,"later.test":`+on+`,"gone.test":`+on+`,"brief.test":`+on+
		`,"ending.test":`+on+`,"renewed.test":{"":{"!":{"S":"1","E":"admin@example.org"}}},"replaced.test":`+on+`,"valid.test":`+on+`}`)
	logs := captureLog(t)
	renewCertificates()
	waitIdle()
	for _, expected := range [][]string{
		{"level=WARN", "The certificate of a site expires soon, and Turbo isn't renewing it", "site=soon.test", "daysLeft=5"},
		{"level=WARN", "The certificate of a site expires soon, and Turbo isn't renewing it", "site=ending.test", "daysLeft=1"},
		{"level=ERROR", "The certificate of a site has expired, and is still in use", "site=gone.test", "daysLeft=-2"},
		{"level=ERROR", "The panel's certificate has expired, and is still in use", "daysLeft=-2"},
	} {
		if lines := r255Lines(logs, expected...); len(lines) != 1 {
			t.Errorf("%q: %d lines; expected one", expected, len(lines))
		}
	}
	if ending := append(r255Lines(logs, "expires soon"), r255Lines(logs, "has expired")...); len(ending) != 4 {
		t.Errorf("%d certificates written as ending; expected 4:\n%s", len(ending), strings.Join(ending, "\n"))
	}
	if len(r255Lines(logs, `msg="Certificate issued"`, "site=renewed.test")) != 1 {
		t.Errorf("the one that Turbo issued wasn't renewed: the test proves nothing. Log:\n%s", logs.String())
	}

	// The panel's by hand, near its end
	writeAgedTestCertificate(t, dir+panelCertDirName+"/", 85*day, 5*day+time.Hour, "panel.test")
	updateSettings(true)
	logs = captureLog(t)
	renewCertificates()
	waitIdle()
	if lines := r255Lines(logs, "level=WARN", "The panel's certificate expires soon, and Turbo isn't renewing it", "daysLeft=5"); len(lines) != 1 {
		t.Errorf("the panel's certificate, by hand, with 5 days left: %d lines; expected one. Log:\n%s", len(lines), logs.String())
	}
}

// V2.5.5 review M1: an attempt that Turbo cancels because it stops isn't a failure, and the log doesn't say it is.
func TestR255_M1_StoppingIsNotAFailure(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	t.Setenv("FAKE_CERTBOT_DELAY", "20000")
	dir := initForTest(t)
	r255Due(t, dir, 20*24*time.Hour)
	withGlobalLock(func() { panelCertEmail = "" })
	logs := captureLog(t)
	renewCertificates()
	for deadline := time.Now().Add(20 * time.Second); r255Issued(certbotLog) == 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if r255Issued(certbotLog) != 1 {
		t.Fatal("Certbot isn't working: the test proves nothing")
	}
	stopCertbot()
	waitCertbot(15 * time.Second)
	if lines := r255Lines(logs, "not issued"); len(lines) != 0 {
		t.Errorf("Turbo stopped, and the log says that the attempt failed:\n%s", strings.Join(lines, "\n"))
	}
}

// V2.5.5 review M1: a renewal of the panel's certificate that waited for its turn while PA lost its hosts isn't done,
// and the log says so, as for a site deleted meanwhile.
func TestR255_M1_APanelWithoutHostsIsWritten(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	r255Due(t, dir, 20*24*time.Hour)
	logs := captureLog(t)
	withGlobalLock(func() {
		obtainPanelCertificate(dir+certificatesDirName+"/"+panelCertDirName, dir+panelCertDirName+"/")
		defaultSettingValidators["."]["PA"]("", internalAuth) // Before the attempt reads it
	})
	waitIdle()
	if len(r255Lines(logs, "level=WARN", "Panel certificate issuance interrupted")) != 1 || r255Issued(certbotLog) != 0 {
		t.Errorf("the panel's certificate, without hosts for it: %d asked for; log:\n%s", r255Issued(certbotLog), logs.String())
	}
}

// V2.5.5 review M1: what a program wrote in several lines goes in the log as one, without its middle if it is too long.
func TestR255_M1_LogLine(t *testing.T) {
	for text, expected := range map[string]string{
		"":                               "",
		" \r\n ":                         "",
		"one":                            "one",
		"first\r\n\r\n  second\tthird\n": "first second third",
		"not\xffUTF-8":                   "not\uFFFDUTF-8",
	} {
		if got := logLine(text); got != expected {
			t.Errorf("logLine(%q) = %q; expected %q", text, got, expected)
		}
	}
	long := "the start " + strings.Repeat("ñ€", 4000) + " the end" // The cuts fall in the middle of a character
	for shift := range 6 {
		got := logLine(strings.Repeat("x", shift) + long + strings.Repeat("y", shift))
		if len(got) > maxScriptLine+len(" [...] ") || !utf8.ValidString(got) || !strings.Contains(got, "the start ñ") || !strings.Contains(got, "€ the end") || !strings.Contains(got, " [...] ") {
			t.Errorf("a text of %d bytes, shifted %d: %d bytes, valid %v: %q … %q", len(long), shift, len(got), utf8.ValidString(got), got[:40], got[len(got)-40:])
		}
	}
}

// V2.5.5 review B8: "Create SSL" goes by the certificate of the site, not by the date of its files. One that had expired,
// or whose key wasn't its own, was "SSL certificate active" while its files had less than 75 days: Certbot didn't run,
// and the panel offered only to delete it. And one put by hand for a year was replaced after that time.
func TestR255_B8_CreateSSLGoesByTheCertificate(t *testing.T) {
	const day = 24 * time.Hour
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	site := dir + "localhost/"
	of := func(age, left time.Duration) func(t *testing.T) {
		return func(t *testing.T) { writeAgedTestCertificate(t, site, age, left, "localhost") }
	}
	for _, certificate := range []struct {
		name string
		put  func(t *testing.T)
		good bool
	}{
		{"expired", of(91*day, -day), false},
		{"due for its renewal", of(65*day, 25*day), false},
		{"of 45 days, due", of(31*day, 14*day), false},
		{"with the key of another", func(t *testing.T) { r255Mixed(t, site, "localhost") }, false},
		{"with an empty chain", func(t *testing.T) {
			of(day, 89*day)(t)
			os.WriteFile(site+certFileName, nil, 0600)
		}, false},
		{"without its key", func(t *testing.T) {
			of(day, 89*day)(t)
			os.Remove(site + keyFileName)
		}, false},
		{"of a year, with old files", func(t *testing.T) {
			of(100*day, 265*day)(t)
			old := time.Now().Add(-100 * day)
			for _, name := range []string{certFileName, keyFileName} {
				if err := os.Chtimes(site+name, old, old); err != nil {
					t.Fatal(err)
				}
			}
		}, true},
		{"of 90 days, with 31 left", of(59*day, 31*day), true},
		{"of 45 days, halfway", of(22*day, 23*day), true},
		{"of six days, just issued", of(time.Hour, 6*day), true},
	} {
		t.Run(certificate.name, func(t *testing.T) {
			certificate.put(t)
			loadConfig(t, dir, `{"^":{"v":"2"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"0","C":"1","E":"admin@example.org"}}}}`)
			before := r255Issued(certbotLog)
			ask := func() (int, string) {
				code, body, _ := post(base, "/admin:inside:cfgC?s=localhost&d=&a=1", token)
				waitIdle()
				return code, body
			}
			state := "1"
			if !certificate.good {
				state = "0"
			}
			if got := r255State(t, base, token); got != state {
				t.Errorf("C is %q; expected %q", got, state)
			}
			if !certificate.good {
				if code, body := ask(); code != 202 {
					t.Errorf("cfgC a=1: %d %q; expected 202, Certbot works", code, body)
				}
				before++
			}
			if code, body := ask(); code != 200 || body != "SSL certificate active" {
				t.Errorf("cfgC a=1 with a good certificate: %d %q; expected 200", code, body)
			}
			if issued := r255Issued(certbotLog); issued != before {
				t.Errorf("Certbot was asked for %d certificates more than expected", issued-before)
			}
			if got := r255State(t, base, token); got != "1" {
				t.Errorf("with a good certificate, C is %q; expected 1", got)
			}
		})
	}
}

// V2.5.5 review B8: the panel's certificate goes by the same. Its state (PCC) was true with one that had expired, or whose
// files no longer gave it, and the page offered only to delete it; and one of less than 30 days, just issued, was issued
// again each time the page asked for it.
func TestR255_B8_ThePanelsCertificateToo(t *testing.T) {
	const day = 24 * time.Hour
	dir, base, token, certbotLog := panelCertSetup(t, "ok")
	folder := dir + panelCertDirName + "/"
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	hosts := []string{"panel.test", "admin.panel.test"}
	of := func(age, left time.Duration) func() {
		return func() { writeAgedTestCertificate(t, folder, age, left, hosts...) }
	}
	state := func() interface{} {
		t.Helper()
		return r255PanelState(t, base, token)
	}
	for _, certificate := range []struct {
		name string
		put  func()
		good bool
	}{
		{"of 20 days, just issued", of(time.Hour, 20*day), true},
		{"with the key of another", func() { r255Mixed(t, folder, hosts...) }, false}, // The one above stays in use
		{"expired", of(91*day, -day), false},
		{"due for its renewal", of(65*day, 25*day), false},
		{"of a year", of(100*day, 265*day), true},
	} {
		certificate.put()
		updateSettings(true)
		before := r255Issued(certbotLog)
		if got := state(); got != certificate.good {
			t.Errorf("%s: PCC is %v; expected %v", certificate.name, got, certificate.good)
		}
		if !certificate.good {
			if code, body := postHost(t, base, "panel.test", "/admin:inside:cfgPC?a=1&z=admin%40example.org", token); code != 202 {
				t.Errorf("%s: cfgPC a=1: %d %q; expected 202, Certbot works", certificate.name, code, body)
			}
			waitIdle()
			before++
		}
		code, body := postHost(t, base, "panel.test", "/admin:inside:cfgPC?a=1&z=admin%40example.org", token)
		waitIdle()
		if code != 200 || body != "Panel certificate active" || state() != true {
			t.Errorf("%s: cfgPC a=1 with a good certificate: %d %q, and PCC is %v; expected 200 and true", certificate.name, code, body, state())
		}
		if issued := r255Issued(certbotLog); issued != before {
			t.Errorf("%s: Certbot was asked for %d certificates more than expected", certificate.name, issued-before)
		}
	}
}

// V2.5.5 review B8: the state of a certificate that the panel shows follows the certificate, and what "Create SSL" would
// do. It was that of the files when turbo.config was applied: it stayed at "active" once the certificate was due, and
// when other files were put in its place by hand, that couldn't be loaded, or they were deleted.
func TestR255_B8_TheStateFollowsTheCertificate(t *testing.T) {
	const day = 24 * time.Hour
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	site := dir + "localhost/"
	load := func(https string) {
		loadConfig(t, dir, `{"^":{"v":"2"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"`+https+`","C":"1"}}}}`)
	}
	is := func(expected string, when string) {
		t.Helper()
		if got := r255State(t, base, token); got != expected {
			t.Errorf("%s, C is %q; expected %q", when, got, expected)
		}
	}
	writeAgedTestCertificate(t, site, day, 89*day, "localhost")
	load("1")
	is("1", "with a certificate in its time")
	withGlobalLock(func() { // 59 days later, nobody has looked at its files again
		until := &siteSSLConfig["localhost"].certificate.until
		if left := time.Until(*until); left < 59*day-time.Minute || left > 59*day {
			t.Errorf("a certificate of 90 days with 89 left is due in %v; expected 59 days", left)
		}
		*until = time.Now().Add(-time.Second)
	})
	is("0", "once it is due for its renewal")

	// Files put by hand: the look of every 30 s
	look := func(expected string, when string) {
		t.Helper()
		refreshSiteCertificates()
		is(expected, when)
	}
	writeAgedTestCertificate(t, site, day, 89*day, "localhost")
	look("1", "with a new one put by hand")
	inUse := certificateFor("localhost")
	chain, _ := os.ReadFile(site + certFileName)
	key, _ := os.ReadFile(site + keyFileName)
	r255Mixed(t, site, "localhost")
	look("0", "with the key of another put by hand")
	for name, content := range map[string][]byte{certFileName: chain, keyFileName: key} {
		if err := os.WriteFile(site+name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	look("1", "with the right ones back")
	for _, name := range []string{certFileName, keyFileName} { // Moved away, with their dates
		if err := os.Rename(site+name, dir+name); err != nil {
			t.Fatal(err)
		}
	}
	look("0", "without its files")
	look("0", "without its files, a second time")
	for _, name := range []string{certFileName, keyFileName} {
		if err := os.Rename(dir+name, site+name); err != nil {
			t.Fatal(err)
		}
	}
	look("1", "with the same files back")
	if now := certificateFor("localhost"); now == nil || !sameCertificate(now, inUse) {
		t.Error("the certificate in use didn't stay while its files couldn't be loaded, or weren't there")
	}

	// Without HTTPS, nobody looks at them again: "Delete SSL" answers that there are none, and says it no more
	load("0")
	is("1", "with HTTPS off and its files there")
	os.Remove(site + certFileName)
	os.Remove(site + keyFileName)
	if code, body, _ := post(base, "/admin:inside:cfgC?s=localhost&d=&a=0&b=Admin", token); code != 400 || body != "No certificate" {
		t.Errorf("cfgC a=0 without files: %d %q; expected 400 \"No certificate\"", code, body)
	}
	is("0", "once \"Delete SSL\" found no certificate")
}

// V2.5.5 review B8: a certificate is renewed when it has a third of its life left, and 30 days at most: half, in one of
// less than ten days. With 30 days for all, one of 45 days was renewed at half its life, and one of less than 30 in each
// daily pass (Let's Encrypt issues them of 64 days from February 2027, and of 45 a year later).
func TestR255_B8_EachCertificateIsRenewedInItsTime(t *testing.T) {
	const day = 24 * time.Hour
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	certificates := map[string]struct {
		age, left time.Duration
		due       bool
	}{
		"year-later.test": {334 * day, 31 * day, false},
		"year-due.test":   {336 * day, 29 * day, true},
		"d90-later.test":  {59 * day, 31 * day, false},
		"d90-due.test":    {61 * day, 29 * day, true},
		"d64-later.test":  {41 * day, 23 * day, false},
		"d64-due.test":    {44 * day, 20 * day, true},
		"d45-later.test":  {29 * day, 16 * day, false},
		"d45-due.test":    {31 * day, 14 * day, true},
		"d6-later.test":   {2 * day, 4 * day, false},
		"d6-due.test":     {4 * day, 2 * day, true},
	}
	sites := ""
	for site, certificate := range certificates {
		for _, folder := range []string{site + "/@", certificatesDirName + "/" + site} { // Issued by Turbo
			if err := os.MkdirAll(dir+folder, 0755); err != nil {
				t.Fatal(err)
			}
		}
		writeAgedTestCertificate(t, dir+site+"/", certificate.age, certificate.left, site)
		sites += `,"` + site + `":{"":{"!":{"E":"admin@example.org"}}}`
	}
	loadConfig(t, dir, `{"^":{"v":"2"}`+sites+`}`)
	renewCertificates()
	for deadline := time.Now().Add(time.Minute); r255Issued(certbotLog) < 5 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}
	waitIdle()
	calls, _ := os.ReadFile(certbotLog)
	for site, certificate := range certificates {
		if renewed := strings.Contains(string(calls), `"-d" "`+site+`"`); renewed != certificate.due {
			t.Errorf("%s, of %v with %v left: renewed %v; expected %v", site, certificate.age+certificate.left, certificate.left, renewed, certificate.due)
		}
	}
	before := r255Issued(certbotLog)
	renewCertificates() // The next day: they have been renewed
	waitIdle()
	if issued := r255Issued(certbotLog) - before; issued != 0 {
		t.Errorf("the next pass renewed %d certificates again; expected none", issued)
	}
}

// V2.5.5 review B8: the page asks for a certificate every 5 s until it has an answer. One that is already due when it has
// just been issued, as where the clock is months ahead, is answered as an error: with the date of the certificate alone,
// each of those requests would have issued another one, up to the limit of Let's Encrypt.
func TestR255_B8_ACertificateIsNotIssuedAgainAndAgain(t *testing.T) {
	dir, base, token, certbotLog := panelCertSetup(t, "ok")
	t.Setenv("FAKE_CERTBOT_DATES", "1560h,600h") // 65 days ago, and with 25 left
	for _, certificate := range []struct{ ask, folder string }{
		{"/admin:inside:cfgC?s=localhost&d=&a=1&z=admin%40example.org", "localhost/"},
		{"/admin:inside:cfgPC?a=1&z=admin%40example.org", panelCertDirName + "/"},
	} {
		before := r255Issued(certbotLog)
		logs := captureLog(t)
		if code, body := postHost(t, base, "panel.test", certificate.ask, token); code != 202 {
			t.Fatalf("%s: %d %q; expected 202", certificate.ask, code, body)
		}
		waitIdle()
		if code, body := postHost(t, base, "panel.test", certificate.ask, token); code != 400 || !strings.Contains(body, "check the clock") {
			t.Errorf("%s once it was issued: %d %q; expected 400, and why", certificate.ask, code, body)
		}
		waitIdle()
		if issued := r255Issued(certbotLog) - before; issued != 1 {
			t.Errorf("%s: Certbot was asked for %d certificates; expected 1", certificate.ask, issued)
		}
		if expiry, err := certificateExpiry(dir + certificate.folder + certFileName); err != nil || time.Until(expiry) > 26*24*time.Hour {
			t.Errorf("the certificate issued isn't in %s: %v %v", certificate.folder, expiry, err)
		}
		if lines := r255Lines(logs, "level=WARN", "The certificate just issued isn't active", certificate.folder, "check the clock"); len(lines) != 1 {
			t.Errorf("%s: %d lines of the log say so; expected 1:\n%s", certificate.ask, len(lines), logs.String())
		}
	}
}

// V2.5.5 review B8: the certificate of a site is read for its state without the global lock, as the rest of what the
// validators look at, and the look of every 30 s, when nothing changed, reads none.
func TestR255_B8_CertificatesAreReadWithoutTheGlobalLock(t *testing.T) {
	const day = 24 * time.Hour
	useFakeCertbot(t, "fail")
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	loads, locked := 0, 0
	load, stat := certificatePairLoad, siteDirStat
	certificatePairLoad = func(chain, key string) (tls.Certificate, error) {
		loads++
		if r255LockHeld() {
			locked++
		}
		return load(chain, key)
	}
	siteDirStat = func(path string) (os.FileInfo, error) {
		if (strings.HasSuffix(path, certFileName) || strings.HasSuffix(path, keyFileName)) && r255LockHeld() {
			locked++
		}
		return stat(path)
	}
	t.Cleanup(func() { certificatePairLoad, siteDirStat = load, stat })
	for _, step := range []struct {
		name  string
		do    func()
		loads bool
		state string
	}{
		{"turbo.config, with HTTPS off", func() {
			loadConfig(t, dir, `{"^":{"v":"2"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"0","C":"1","E":"admin@example.org"}}}}`)
		}, true, "1"},
		{"the look of every 30 s", func() { updateSettings(true) }, false, "1"},
		{"cfgC a=1", func() { post(base, "/admin:inside:cfgC?s=localhost&d=&a=1", token) }, true, "1"},
		{"a turbo.config without the site", func() { loadConfig(t, dir, `{"^":{"v":"2"}}`) }, true, "1"},
		{"cfgC a=0", func() { post(base, "/admin:inside:cfgC?s=localhost&d=&a=0&b=Admin", token) }, false, "0"},
	} {
		if step.name != "cfgC a=0" {
			writeAgedTestCertificate(t, dir+"localhost/", day, 89*day, "localhost")
		}
		loads, locked = 0, 0
		step.do()
		if locked != 0 || (loads > 0) != step.loads {
			t.Errorf("%s: %d reads, and %d looks with the global lock held; expected none with it, and reads: %v", step.name, loads, locked, step.loads)
		}
		if got := r255State(t, base, token); got != step.state {
			t.Errorf("after %s, C is %q; expected %q", step.name, got, step.state)
		}
	}
}

// r255LockHeld reports whether whoever calls it holds the global lock, also only to read: a request that is ending may
// hold it too, but for a moment.
func r255LockHeld() bool {
	for range 100 {
		if globalMutex.TryLock() {
			globalMutex.Unlock()
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// r255Disk makes the disk answer err for whatever is looked at, moved or deleted under the paths that have part and, unless
// it is nil, listing for every folder listed, until the function that it returns is called. None may be with the global lock
// held.
func r255Disk(t *testing.T, part string, err error, listing error) (answersAgain func()) {
	t.Helper()
	stat, read, rename, remove := siteDirStat, siteDirRead, renameFile, siteFileRemove
	answersAgain = func() { siteDirStat, siteDirRead, renameFile, siteFileRemove = stat, read, rename, remove }
	t.Cleanup(answersAgain)
	unlocked := func(path string) {
		if r255LockHeld() {
			t.Errorf("the disk is asked for %s with the global lock held", path)
		}
	}
	siteDirStat = func(path string) (os.FileInfo, error) {
		if !strings.Contains(path, part) {
			return stat(path)
		}
		unlocked(path)
		return nil, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	siteDirRead = func(path string) ([]os.DirEntry, error) {
		unlocked(path)
		if listing != nil {
			return nil, &fs.PathError{Op: "open", Path: path, Err: listing}
		}
		return read(path)
	}
	renameFile = func(from, to string) error {
		if !strings.Contains(from, part) {
			return rename(from, to)
		}
		unlocked(from)
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	siteFileRemove = func(path string) error {
		if !strings.Contains(path, part) {
			return remove(path)
		}
		unlocked(path)
		return &fs.PathError{Op: "remove", Path: path, Err: err}
	}
	return answersAgain
}

// V2.5.5 review B9: an error looking at the panel's certificate files says nothing about them, and the certificate in use
// stays, as a site's does. It was taken as files deleted: with a turbo.panel restored with another owner, or a disk that
// failed for a moment, the panel was left without the HTTPS that a browser with its year of HSTS needs to come in, and the
// log said "Panel certificate removed".
func TestR255_B9_ThePanelsCertificateStaysInUse(t *testing.T) {
	const day = 24 * time.Hour
	dir, base, token, _ := panelCertSetup(t, "ok")
	folder := dir + panelCertDirName + "/"
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeAgedTestCertificate(t, folder, day, 89*day, "panel.test", "admin.panel.test")
	updateSettings(true)
	inUse := panelCertificateInUse()
	if inUse == nil || r255PanelState(t, base, token) != true {
		t.Fatal("the panel's certificate isn't in use: the test proves nothing")
	}
	for _, disk := range []struct {
		name         string
		err, listing error
	}{
		{"files of another owner", fs.ErrPermission, nil},
		{"an I/O error", errors.New("input/output error"), nil},
		{"a share that doesn't answer", fs.ErrNotExist, errors.New("the network path was not found")}, // As Windows says it
		{"files that are listed", fs.ErrNotExist, nil},                                                // Links that lead nowhere
	} {
		logs := captureLog(t)
		answersAgain := r255Disk(t, panelCertDirName+"/", disk.err, disk.listing)
		for range 3 {
			updateSettings(true)
		}
		if now := panelCertificateInUse(); !sameCertificate(now, inUse) || certificateFor("panel.test") == nil {
			t.Errorf("%s: the panel's certificate was taken out of use", disk.name)
		}
		if state := r255PanelState(t, base, token); state != false {
			t.Errorf("%s: PCC is %v; expected false, as its files don't give it", disk.name, state)
		}
		reason := disk.err
		if disk.listing != nil {
			reason = disk.listing
		}
		if lines := r255Lines(logs, "level=WARN", "The panel's certificate files can't be looked at: the certificate in use stays", reason.Error()); len(lines) != 1 {
			t.Errorf("%s: %d lines of the log say so and why, in three looks; expected 1:\n%s", disk.name, len(lines), logs.String())
		}
		answersAgain()
		updateSettings(true)
		if now := panelCertificateInUse(); !sameCertificate(now, inUse) || r255PanelState(t, base, token) != true {
			t.Errorf("%s: once the disk answers again, the certificate isn't active", disk.name)
		}
		if lines := r255Lines(logs, "Panel certificate removed"); len(lines) != 0 {
			t.Errorf("%s: the log says that the certificate was removed:\n%s", disk.name, logs.String())
		}
	}

	// Files that are gone take it out of use, also when they went while they couldn't be looked at
	answersAgain := r255Disk(t, panelCertDirName+"/", fs.ErrPermission, nil)
	updateSettings(true)
	answersAgain()
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	updateSettings(true)
	if panelCertificateInUse() != nil || len(r255Lines(logs, "level=INFO", "Panel certificate removed")) != 1 {
		t.Errorf("without its folder, the panel's certificate is still in use; log:\n%s", logs.String())
	}
}

// V2.5.5 review B9: at the start too, the log says why the panel has no certificate when its files can't be looked at: it
// said nothing. Without files, as in most installations, there is nothing to say.
func TestR255_B9_TheStartSaysWhyThePanelHasNoCertificate(t *testing.T) {
	dir := initForTest(t)
	folder := dir + panelCertDirName + "/"
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	start := func() *syncBuffer {
		logs := captureLog(t)
		resetTestState(dir)
		updateSettings(false)
		updateSettings(true)
		return logs
	}
	about := []string{"certificate", panelCertDirName}
	if logs := start(); len(r255Lines(logs, about...)) != 0 {
		t.Errorf("a start with an empty %s writes about its certificate:\n%s", panelCertDirName, logs.String())
	}
	writeTestCertificate(t, folder, time.Hour, "panel.test")
	answersAgain := r255Disk(t, panelCertDirName+"/", fs.ErrPermission, nil)
	logs := start()
	if lines := r255Lines(logs, "level=WARN", "The panel's certificate files can't be looked at: not used", fs.ErrPermission.Error()); len(lines) != 1 || panelCertificateInUse() != nil {
		t.Errorf("a start with files that can't be looked at: %d lines of the log say so, and in use %v; expected 1 and none:\n%s", len(lines), panelCertificateInUse() != nil, logs.String())
	}
	answersAgain()
	updateSettings(true)
	if panelCertificateInUse() == nil {
		t.Error("the certificate isn't in use once its files can be looked at")
	}
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if logs := start(); len(r255Lines(logs, about...)) != 0 {
		t.Errorf("a start without %s writes about its certificate:\n%s", panelCertDirName, logs.String())
	}
}

// V2.5.5 review B9: the same with what the system answers: a turbo.panel of another owner, and links to the files of
// another program (Certbot's own folder) that lead nowhere for a while.
func TestR255_B9_WithTheAnswersOfTheSystem(t *testing.T) {
	dir := initForTest(t)
	folder := dir + panelCertDirName + "/"
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	stays := func(t *testing.T, change func() error, back func() error) {
		t.Helper()
		updateSettings(true)
		inUse := panelCertificateInUse()
		if inUse == nil {
			t.Fatal("the panel's certificate isn't in use: the test proves nothing")
		}
		logs := captureLog(t)
		if err := change(); err != nil {
			t.Fatal(err)
		}
		updateSettings(true)
		now := panelCertificateInUse()
		if err := back(); err != nil {
			t.Fatal(err)
		}
		if !sameCertificate(now, inUse) || len(r255Lines(logs, "level=WARN", "can't be looked at: the certificate in use stays")) != 1 {
			t.Errorf("the panel's certificate didn't stay in use, or the log doesn't say why:\n%s", logs.String())
		}
	}
	t.Run("permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			t.Skip("needs the permissions of Unix, and a user that isn't root")
		}
		writeTestCertificate(t, folder, time.Hour, "panel.test")
		stays(t, func() error { return os.Chmod(folder, 0) }, func() error { return os.Chmod(folder, 0700) })
	})
	t.Run("links", func(t *testing.T) {
		live := t.TempDir() + "/live/"
		if err := os.MkdirAll(live, 0700); err != nil {
			t.Fatal(err)
		}
		writeTestCertificate(t, live, time.Hour, "panel.test")
		for _, name := range []string{certFileName, keyFileName} {
			os.Remove(folder + name)
			if err := os.Symlink(live+name, folder+name); err != nil {
				t.Skip("links can't be made here:", err)
			}
		}
		away := strings.TrimSuffix(live, "/") + ".away"
		stays(t, func() error { return os.Rename(live, away) }, func() error { return os.Rename(away, live) })
	})
}

// V2.5.5 review B9: deleting a certificate whose files can't be looked at says that it couldn't be done, and changes
// nothing. The answer was that there was none, and the panel's was taken out of use.
func TestR255_B9_ADeletionThatCantLookAtTheFiles(t *testing.T) {
	const day = 24 * time.Hour
	dir, base, token, _ := panelCertSetup(t, "ok")
	for folder, name := range map[string]string{panelCertDirName: "panel.test", "localhost": "localhost"} {
		if err := os.MkdirAll(dir+folder, 0700); err != nil {
			t.Fatal(err)
		}
		writeAgedTestCertificate(t, dir+folder+"/", day, 89*day, name)
	}
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"panel.test"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"1","C":"1"}}}}`)
	siteState := func() (active bool) {
		withReadLock(func() { active = siteSSLConfig["localhost"].certificate.current() })
		return active
	}
	for _, deletion := range []struct {
		ask, folder, name string
		failed, deleted   string
		active            func() bool
	}{
		{"/admin:inside:cfgPC?a=0&b=Admin", panelCertDirName + "/", "panel.test",
			"Error deleting the panel certificate files", "Panel certificate deleted", func() bool { return r255PanelState(t, base, token) == true }},
		{"/admin:inside:cfgC?s=localhost&d=&a=0&b=Admin", "localhost/" /* its files */, "localhost",
			"Error deleting the SSL files", "SSL certificate deleted", siteState},
	} {
		if certificateFor(deletion.name) == nil || !deletion.active() {
			t.Fatalf("%s: its certificate isn't in use: the test proves nothing", deletion.name)
		}
		answersAgain := r255Disk(t, deletion.folder, fs.ErrPermission, nil)
		code, body := postHost(t, base, "panel.test", deletion.ask, token)
		answersAgain()
		if code != 400 || body != deletion.failed {
			t.Errorf("%s with files that can't be looked at: %d %q; expected 400 %q", deletion.ask, code, body, deletion.failed)
		}
		if certificateFor(deletion.name) == nil || !deletion.active() {
			t.Errorf("%s: the certificate was taken out of use, or isn't active, though its files are there", deletion.ask)
		}
		if code, body := postHost(t, base, "panel.test", deletion.ask, token); code != 200 || body != deletion.deleted {
			t.Errorf("%s once they can be looked at: %d %q; expected 200 %q", deletion.ask, code, body, deletion.deleted)
		}
	}
}

// V2.5.5 review B9: when the certificate in use changed between a look at its files and the lock, they are looked at
// again. Those that had gone meanwhile were "in use" in the log, without a name.
func TestR255_B9_ALookThatCameLate(t *testing.T) {
	dir := initForTest(t)
	folder := dir + panelCertDirName + "/"
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeTestCertificate(t, folder, time.Hour, "panel.test")
	updateSettings(true)
	var stamp string
	withReadLock(func() { stamp = panelCertificateStamp })
	late := lookAtPanelCertificate(dir, stamp) // Nothing has changed: they aren't read
	if stamp == "" || late.loaded || late.stamp != stamp {
		t.Fatalf("a look at the files in use: %+v; expected their stamp %q, without reading them", late, stamp)
	}
	apply := func(meanwhile func()) (logs *syncBuffer, inUse *tls.Certificate) {
		logs = captureLog(t)
		withGlobalLock(func() {
			meanwhile()
			applyPanelCertificate(dir, late)
		})
		return logs, panelCertificateInUse()
	}
	writeTestCertificate(t, folder, 2*time.Hour, "panel.test") // Certbot renews it, and puts it in use
	logs, inUse := apply(func() { loadPanelCertificate(dir) })
	if lines := r255Lines(logs, "Panel certificate in use"); inUse == nil || len(lines) != 1 {
		t.Errorf("a certificate put in use after the look: in use %v, and %d lines of the log say so; expected 1:\n%s", inUse != nil, len(lines), logs.String())
	}
	logs, inUse = apply(func() { panelCertificate, panelCertificateStamp = nil, "" })
	if inUse == nil || len(r255Lines(logs, "Panel certificate in use", "names=panel.test")) != 1 {
		t.Errorf("a certificate taken out of use after the look, whose files are there: in use %v; log:\n%s", inUse != nil, logs.String())
	}
	logs, inUse = apply(func() {
		panelCertificate, panelCertificateStamp = nil, ""
		os.Remove(folder + certFileName)
		os.Remove(folder + keyFileName)
	})
	if inUse != nil || len(r255Lines(logs, "anel certificate")) != 0 {
		t.Errorf("files deleted after the look: in use %v; log:\n%s", inUse != nil, logs.String())
	}
}

// r255Deletions leaves the panel, on panel.test, and the site localhost with a certificate of their own, in files a day
// old, and both with HTTPS on, and returns how each is deleted, and what is answered if it can be and if it can't.
func r255Deletions(t *testing.T) (dir string, ask func(string) (int, string), deletions []r255Deletion) {
	t.Helper()
	const day = 24 * time.Hour
	dir, base, token, _ := panelCertSetup(t, "ok")
	deletions = []r255Deletion{
		{"the panel's", "/admin:inside:cfgPC?a=0&b=Admin", dir + panelCertDirName + "/", "panel.test", "Panel certificate deleted", "Error deleting the panel certificate files"},
		{"a site's", "/admin:inside:cfgC?s=localhost&d=&a=0&x=1&b=Admin", dir + "localhost/", "localhost", "SSL certificate deleted, and no longer in use", "Error deleting the SSL files"},
	}
	for _, deletion := range deletions {
		if err := os.MkdirAll(deletion.folder, 0700); err != nil {
			t.Fatal(err)
		}
		writeAgedTestCertificate(t, deletion.folder, day, 89*day, deletion.name)
		for _, name := range deletion.files(t) {
			if err := os.Chtimes(deletion.folder+name, time.Now().Add(-day), time.Now().Add(-day)); err != nil {
				t.Fatal(err)
			}
		}
	}
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"panel.test"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"1","C":"1"}}}}`)
	for _, deletion := range deletions {
		if certificateFor(deletion.name) == nil {
			t.Fatalf("%s certificate isn't in use: the test proves nothing", deletion.whose)
		}
	}
	return dir, func(path string) (int, string) { return postHost(t, base, "panel.test", path, token) }, deletions
}

type r255Deletion struct{ whose, ask, folder, name, deleted, failed string }

// files are those of its certificate that its folder has, whatever they are called now.
func (deletion r255Deletion) files(t *testing.T) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(deletion.folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), certFileName) || strings.HasPrefix(entry.Name(), keyFileName) {
			names = append(names, entry.Name())
		}
	}
	return names
}

// kept says why its certificate isn't as it was before a deletion that failed, or "": its files, which the next start
// reads, and the one in use.
func (deletion r255Deletion) kept(t *testing.T) string {
	t.Helper()
	if names := deletion.files(t); len(names) != 2 || names[0] != certFileName || names[1] != keyFileName {
		return "its folder has " + strings.Join(names, ", ")
	}
	if _, err := certificatePairLoad(deletion.folder+certFileName, deletion.folder+keyFileName); err != nil {
		return "it can't be loaded: " + err.Error()
	}
	if certificateFor(deletion.name) == nil {
		return "it was taken out of use"
	}
	return ""
}

// V2.5.5 review B10: a certificate is deleted whole, or not at all. fullchain.pem was deleted first and, if privkey.pem
// couldn't be, the answer was an error and the log said that nothing changed: the certificate was in use only until Turbo
// started again, and then the site, or the panel, had no HTTPS.
func TestR255_B10_ACertificateIsDeletedWholeOrNotAtAll(t *testing.T) {
	_, ask, deletions := r255Deletions(t)
	rename, remove := renameFile, siteFileRemove
	answersAgain := func() { renameFile, siteFileRemove = rename, remove }
	t.Cleanup(answersAgain)
	inUse := errors.New("the file is being used by another process")
	refuse := func(moving, deleting string) { // The disk refuses to move the files of that name, and to delete those of the other
		refused := func(path string, name string) bool {
			if r255LockHeld() {
				t.Errorf("%s is moved or deleted with the global lock held", path)
			}
			return name != "" && strings.Contains(path[strings.LastIndex(path, "/")+1:], name)
		}
		renameFile = func(from, to string) error {
			if refused(from, moving) {
				return &os.LinkError{Op: "rename", Old: from, New: to, Err: inUse}
			}
			return rename(from, to)
		}
		siteFileRemove = func(path string) error {
			if refused(path, deleting) {
				return &fs.PathError{Op: "remove", Path: path, Err: inUse}
			}
			return remove(path)
		}
	}
	for _, deletion := range deletions {
		for _, disk := range []struct{ name, moving, deleting string }{
			{"its key in use by another program", keyFileName, keyFileName},
			{"its chain in use by another program", certFileName, certFileName},
			{"a key that can be moved, but not deleted", "", keyFileName},
		} {
			refuse(disk.moving, disk.deleting)
			logs := captureLog(t)
			code, body := ask(deletion.ask)
			answersAgain()
			if code != 400 || body != deletion.failed {
				t.Errorf("%s certificate, with %s: %d %q; expected 400 %q", deletion.whose, disk.name, code, body, deletion.failed)
			}
			if problem := deletion.kept(t); problem != "" {
				t.Errorf("%s certificate, with %s, isn't as it was: %s", deletion.whose, disk.name, problem)
			}
			if lines := r255Lines(logs, "level=ERROR", "can't be deleted: nothing changes", inUse.Error()); len(lines) != 1 {
				t.Errorf("%s certificate, with %s: %d lines of the log say so and why; expected 1:\n%s", deletion.whose, disk.name, len(lines), logs.String())
			}
		}
		refuse("", "") // Nothing: only that the lock is free
		code, body := ask(deletion.ask)
		answersAgain()
		if code != 200 || body != deletion.deleted {
			t.Errorf("%s certificate: %d %q; expected 200 %q", deletion.whose, code, body, deletion.deleted)
		}
		if names := deletion.files(t); len(names) != 0 || certificateFor(deletion.name) != nil {
			t.Errorf("%s certificate was deleted: its folder has %q, and in use %v", deletion.whose, names, certificateFor(deletion.name) != nil)
		}
	}
}

// V2.5.5 review B10: the same with a file that another program really has open.
func TestR255_B10_WithAFileOpen(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only Windows refuses to move, or delete, a file that is open")
	}
	_, ask, deletions := r255Deletions(t)
	for _, deletion := range deletions {
		for _, name := range []string{keyFileName, certFileName} {
			open, err := os.Open(deletion.folder + name)
			if err != nil {
				t.Fatal(err)
			}
			code, body := ask(deletion.ask)
			open.Close()
			if code != 400 || body != deletion.failed {
				t.Errorf("%s certificate, with %s open: %d %q; expected 400 %q", deletion.whose, name, code, body, deletion.failed)
			}
			if problem := deletion.kept(t); problem != "" {
				t.Errorf("%s certificate, with %s open, isn't as it was: %s", deletion.whose, name, problem)
			}
		}
		if code, body := ask(deletion.ask); code != 200 || body != deletion.deleted || len(deletion.files(t)) != 0 {
			t.Errorf("%s certificate, with no file open: %d %q, and its folder has %q; expected 200 %q and none", deletion.whose, code, body, deletion.files(t), deletion.deleted)
		}
	}
}

// V2.5.5 review B10: what a deletion can leave aside, none of it with the name of a certificate, goes at the next start:
// a chain that can't be deleted once its key is gone, which the log names, and both files, if Turbo is stopped before it
// deletes them.
func TestR255_B10_WhatADeletionLeaves(t *testing.T) {
	dir, ask, deletions := r255Deletions(t)
	remove := siteFileRemove
	t.Cleanup(func() { siteFileRemove = remove })
	for i, deletion := range deletions {
		left := 1
		siteFileRemove = func(path string) error { // The panel's: its chain can't be deleted
			if strings.Contains(path, certFileName) {
				return &fs.PathError{Op: "remove", Path: path, Err: fs.ErrPermission}
			}
			return remove(path)
		}
		if i == 1 { // The site's: Turbo is stopped before it deletes any
			left, siteFileRemove = 2, func(string) error { return nil }
		}
		logs := captureLog(t)
		code, body := ask(deletion.ask)
		siteFileRemove = remove
		if code != 200 || body != deletion.deleted || certificateFor(deletion.name) != nil {
			t.Errorf("%s certificate: %d %q, in use %v; expected 200 %q, and not in use", deletion.whose, code, body, certificateFor(deletion.name) != nil, deletion.deleted)
		}
		names := deletion.files(t)
		if len(names) != left || strings.Contains(strings.Join(names, " ")+" ", ".pem ") {
			t.Errorf("%s certificate was deleted: its folder has %q; expected %d, and none with the name of a certificate", deletion.whose, names, left)
		}
		if i == 0 && len(names) == 1 && len(r255Lines(logs, "level=WARN", names[0], fs.ErrPermission.Error())) != 1 {
			t.Errorf("the log doesn't name what is left of the deletion, %s:\n%s", names[0], logs.String())
		}
		cleanInterruptedWork(dir, dir) // The next start
		if names := deletion.files(t); len(names) != 0 {
			t.Errorf("%s certificate was deleted: after the next start its folder has %q", deletion.whose, names)
		}
	}
}

// V2.5.5 review B10: if what was moved aside can't go back either, the log says where it is, and doesn't say that nothing
// changed. The certificate in use stays.
func TestR255_B10_WhatCantGoBack(t *testing.T) {
	_, ask, deletions := r255Deletions(t)
	rename := renameFile
	t.Cleanup(func() { renameFile = rename })
	for _, deletion := range deletions {
		renameFile = func(from, to string) error { // Only the chain can be moved aside, and nothing back
			if strings.HasSuffix(from, "/"+certFileName) {
				return rename(from, to)
			}
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: fs.ErrPermission}
		}
		logs := captureLog(t)
		code, body := ask(deletion.ask)
		renameFile = rename
		if code != 400 || body != deletion.failed || certificateFor(deletion.name) == nil {
			t.Errorf("%s certificate: %d %q, in use %v; expected 400 %q, and in use", deletion.whose, code, body, certificateFor(deletion.name) != nil, deletion.failed)
		}
		names := deletion.files(t) // The key, and the chain aside
		if len(names) != 2 || names[1] != keyFileName {
			t.Fatalf("%s certificate: its folder has %q", deletion.whose, names)
		}
		if lines := r255Lines(logs, "level=ERROR", "rename it by hand", deletion.folder+names[0], "to="+deletion.folder+certFileName); len(lines) != 1 {
			t.Errorf("%s certificate: %d lines of the log say where its chain is; expected 1:\n%s", deletion.whose, len(lines), logs.String())
		}
		if len(r255Lines(logs, "nothing changes")) != 0 || len(r255Lines(logs, "level=ERROR", "A certificate can't be deleted")) != 1 {
			t.Errorf("%s certificate: the log says that nothing changes, or not that it can't be deleted:\n%s", deletion.whose, logs.String())
		}
	}
}

// V2.5.5 review B10: a certificate that an earlier version left deleted halfway, with its key only, can be deleted.
func TestR255_B10_OneLeftDeletedHalfway(t *testing.T) {
	_, ask, deletions := r255Deletions(t)
	for _, deletion := range deletions {
		if err := os.Remove(deletion.folder + certFileName); err != nil {
			t.Fatal(err)
		}
		if code, body := ask(deletion.ask); code != 200 || body != deletion.deleted || len(deletion.files(t)) != 0 {
			t.Errorf("%s certificate, with only its key: %d %q, and its folder has %q; expected 200 %q and none", deletion.whose, code, body, deletion.files(t), deletion.deleted)
		}
	}
}

// r255Waiting leaves the renewals of the site localhost and of the panel, both due, waiting for the turn of another
// attempt of Certbot, and returns the function that gives it to them, one after the other, and waits for them to end.
func r255Waiting(t *testing.T, dir string) (theirTurn func()) {
	t.Helper()
	r255Due(t, dir, 20*24*time.Hour)
	withGlobalLock(func() { currentCertDomain, currentCertEpoch = "another.test", certSitesEpoch })
	t.Cleanup(func() { withGlobalLock(func() { currentCertDomain = "" }) })
	renewCertificates()
	var waiting int
	withReadLock(func() { waiting = len(certPending) })
	if waiting != 2 {
		t.Fatalf("%d renewals wait for their turn; expected 2: the test proves nothing", waiting)
	}
	return func() {
		withGlobalLock(func() { currentCertDomain = "" })
		waitIdle()
	}
}

// r255Asked are the e-mails given to the simulated Certbot, by the first name of each certificate asked for.
func r255Asked(t *testing.T, certbotLog string) map[string]string {
	t.Helper()
	asked := make(map[string]string)
	calls, _ := os.ReadFile(certbotLog)
	for _, call := range strings.Split(string(calls), "\n") {
		if !strings.Contains(call, `"certonly"`) {
			continue
		}
		_, name, named := strings.Cut(call, `"-d" "`)
		_, email, given := strings.Cut(call, `"-m" "`)
		if name, _, _ = strings.Cut(name, `"`); !named || !given {
			t.Fatalf("Certbot was asked for a certificate without a name or an e-mail: %s", call)
		}
		if _, twice := asked[name]; twice {
			t.Errorf("Certbot was asked twice for the certificate of %s", name)
		}
		asked[name], _, _ = strings.Cut(email, `"`)
	}
	return asked
}

// V2.5.5 review B12: removing the e-mail of a site stops the renewal of its certificate, also of one that waits for its
// turn, as they go one at a time: only that the site was still there was looked at then, and Certbot ran with an empty
// e-mail after the panel had answered "E-mail removed". The one that waits after it goes on.
func TestR255_B12_WithoutItsEmailARenewalThatWaitsIsntDone(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	theirTurn := r255Waiting(t, dir)
	before, inUse := certificateFor("localhost"), certificateFor("panel.test")
	logs := captureLog(t)
	if code, body := postHost(t, base, "panel.test", "/admin:inside:cfgE?s=localhost&d=&a=&b=Admin", token); code != 200 || body != "E-mail removed" {
		t.Fatalf("cfgE with an empty value: %d %q", code, body)
	}
	theirTurn()
	if asked := r255Asked(t, certbotLog); len(asked) != 1 || asked["panel.test"] != "admin@example.org" {
		t.Errorf("Certbot was asked for %q; expected only the panel's", asked)
	}
	if lines := r255Lines(logs, "level=WARN", "Certificate issuance interrupted: the site's e-mail was removed", "site=localhost"); len(lines) != 1 {
		t.Errorf("%d lines of the log say why it wasn't renewed; expected 1:\n%s", len(lines), logs.String())
	}
	if before == nil || certificateFor("localhost") != before || certificateFor("panel.test") == inUse {
		t.Error("the certificate of the site changed, or the panel's wasn't renewed")
	}
	// Nothing is left of it: neither an error to answer nor an attempt that keeps the certificate from being deleted
	if code, body := postHost(t, base, "panel.test", "/admin:inside:cfgC?s=localhost&d=&a=1", token); code != 400 || body != "E-mail required to create the certificate" {
		t.Errorf("Create SSL without an e-mail: %d %q", code, body)
	}
	if code, body := postHost(t, base, "panel.test", "/admin:inside:cfgC?s=localhost&d=&a=0&b=Admin", token); code != 200 || body != "SSL certificate deleted" {
		t.Errorf("Delete SSL: %d %q", code, body)
	}
}

// V2.5.5 review B12: the same with the panel's certificate, whose e-mail goes when it is removed from turbo.config.
func TestR255_B12_WithoutItsEmailThePanelsThatWaitsIsntDone(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	theirTurn := r255Waiting(t, dir)
	before, inUse := certificateFor("panel.test"), certificateFor("localhost")
	logs := captureLog(t)
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"panel.test"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"1","E":"admin@example.org"}}}}`)
	theirTurn()
	if asked := r255Asked(t, certbotLog); len(asked) != 1 || asked["localhost"] != "admin@example.org" {
		t.Errorf("Certbot was asked for %q; expected only the site's", asked)
	}
	if lines := r255Lines(logs, "level=WARN", "Panel certificate issuance interrupted: its e-mail was removed"); len(lines) != 1 {
		t.Errorf("%d lines of the log say why it wasn't renewed; expected 1:\n%s", len(lines), logs.String())
	}
	if before == nil || certificateFor("panel.test") != before || certificateFor("localhost") == inUse {
		t.Error("the panel's certificate changed, or the site's wasn't renewed")
	}
	withReadLock(func() {
		if panelCertStatus != false {
			t.Errorf("the panel would answer %v to the next Create", panelCertStatus)
		}
	})
}

// V2.5.5 review B12: with another e-mail saved meanwhile, a renewal that waits for its turn is done with that one.
func TestR255_B12_WithAnotherEmailARenewalThatWaitsIsDone(t *testing.T) {
	certbotLog := useFakeCertbot(t, "ok")
	dir := initForTest(t)
	base := startServer(t)
	token := login(t, base)
	theirTurn := r255Waiting(t, dir)
	for _, change := range []string{"&a=&b=Admin", "&a=other@example.org"} { // Removed, and saved again
		if code, body := postHost(t, base, "panel.test", "/admin:inside:cfgE?s=localhost&d="+change, token); code != 200 {
			t.Fatalf("cfgE%s: %d %q", change, code, body)
		}
	}
	theirTurn()
	if asked := r255Asked(t, certbotLog); len(asked) != 2 || asked["localhost"] != "other@example.org" || asked["panel.test"] != "admin@example.org" {
		t.Errorf("Certbot was asked for %q; expected both, each with its e-mail", asked)
	}
}

// r255TimeLimit is the context of an attempt whose time runs out once over is closed, and not at an hour of the clock.
type r255TimeLimit struct {
	context.Context
	over chan struct{}
}

func (limit r255TimeLimit) Done() <-chan struct{} { return limit.over }

func (limit r255TimeLimit) Err() error {
	select {
	case <-limit.over:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// r255Runs reports whether the program that the simulated Certbot started, which adds to file every 50 ms, is running:
// whether file grows within wait.
func r255Runs(file string, wait time.Duration) bool {
	size := func() int64 {
		if info, err := os.Stat(file); err == nil {
			return info.Size()
		}
		return 0
	}
	before := size()
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if size() > before {
			return true
		}
	}
	return false
}

// V2.5.5 review I14: when Turbo stops, or the time of an attempt runs out, whatever Certbot had started ends with it.
// Only the process that Turbo starts was killed. A hook that hangs, which is why the time ran out, went on, with one more
// at the next attempt; and where certbot is a script that starts Certbot, Certbot went on with the issuance, also after
// Turbo, whose stop, like the attempt, waited 10 s for its output.
func TestR255_I14_WhatCertbotStartedEndsWithIt(t *testing.T) {
	for _, test := range []struct{ what, script, when string }{
		{"a hook", "", ""},
		{"a Certbot that a script starts", "1", ""},
		{"a Certbot that a script asks for its version", "1", ",version"},
	} {
		for _, stopping := range []bool{true, false} {
			t.Run(test.what+map[bool]string{true: ", when Turbo stops", false: ", when its time runs out"}[stopping], func(t *testing.T) {
				useFakeCertbot(t, "ok")
				started := filepath.ToSlash(filepath.Join(t.TempDir(), "started"))
				t.Setenv("FAKE_CERTBOT_HOOK", started+test.when)
				t.Setenv("FAKE_CERTBOT_SCRIPT", test.script)
				dir := initForTest(t)
				limit, ended := r255TimeLimit{context.Background(), make(chan struct{})}, make(chan interface{}, 1)
				if stopping {
					withGlobalLock(func() {
						siteSSLSettingCheckers["C"](false, "1", "localhost", "", "admin@localhost.test", "")
					})
				} else {
					job := certbotJob{names: []string{"localhost"}, email: "admin@localhost.test", webroot: dir + "localhost/@", certDir: dir + "turbo.certificates/localhost", destDir: dir + "localhost/"}
					go func() { ended <- runCertbot(limit, job) }()
				}
				if !r255Runs(started, 30*time.Second) {
					t.Fatal("Certbot started nothing: the test proves nothing")
				}
				began := time.Now()
				if stopping {
					stopCertbot()
					waitCertbot(certbotStopWait())
					if attempts := certbotAttempts.Load(); attempts != 0 {
						t.Errorf("%d attempts in progress once Certbot was waited for", attempts)
					}
				} else {
					close(limit.over)
					if status := <-ended; !strings.Contains(fmt.Sprint(status), "Certbot didn't end within its time limit (3m0s) and was stopped") {
						t.Errorf("the attempt: %v", status)
					}
				}
				if took := time.Since(began); took > certbotWaitDelay/2 {
					t.Errorf("the attempt took %v to end: it waited for the output of what Certbot had started", took)
				}
				time.Sleep(100 * time.Millisecond) // What was killed is gone
				if r255Runs(started, 500*time.Millisecond) {
					t.Error("what Certbot had started goes on")
				}
			})
		}
	}
}

// V2.5.5 review I14: what Certbot leaves running when it ends by itself goes on, also once Turbo stops: a hook that
// starts a program, or that waits to do something, means it to.
func TestR255_I14_WhatCertbotLeavesGoesOn(t *testing.T) {
	useFakeCertbot(t, "ok")
	left := filepath.ToSlash(filepath.Join(t.TempDir(), "left"))
	t.Setenv("FAKE_CERTBOT_LEAVES", left)
	dir := initForTest(t)
	withGlobalLock(func() {
		siteSSLSettingCheckers["C"](false, "1", "localhost", "", "admin@localhost.test", "")
	})
	waitIdle()
	if _, err := tls.LoadX509KeyPair(dir+"localhost/"+certFileName, dir+"localhost/"+keyFileName); err != nil {
		t.Fatalf("the certificate wasn't issued: %v", err)
	}
	if !r255Runs(left, 10*time.Second) {
		t.Error("what Certbot left running ended with the attempt")
	}
	stopCertbot()
	waitCertbot(certbotStopWait())
	if !r255Runs(left, 10*time.Second) {
		t.Error("what Certbot left running ended when Turbo stopped")
	}
}

// r255CertificatesConfig is a turbo.config with HTTPS on in the site localhost and in its subdomain shop, and with the
// panel on panel.test.
const r255CertificatesConfig = `{"^":{"v":"2"},".":{"PA":"panel.test"},"localhost":{"":{"-":{"index.html":"1"},"!":{"S":"1"}},"shop":{"-":{"index.html":"1"},"!":{"S":"1"}}}}`

// r255Cut installs in folder a certificate just issued for name until its rename number at (from 1), before which Turbo is
// stopped, as by a power cut or a kill: nothing of the installation runs after it. It returns the certificate, and
// whether it was cut: it may have ended before.
func r255Cut(t *testing.T, folder string, name string, at int) (issued *tls.Certificate, cut bool) {
	t.Helper()
	archive := filepath.ToSlash(t.TempDir()) + "/"
	issued = loadTestCertificate(t, archive, 89*24*time.Hour, name)
	rename, renames, ended := renameFile, 0, make(chan interface{}, 1)
	defer func() { renameFile = rename }()
	renameFile = func(from, to string) error {
		if renames++; renames == at {
			ended <- nil
			runtime.Goexit() // Deferred calls would run, and a cut runs none: installCertificate has none
		}
		return rename(from, to)
	}
	go func() { ended <- installCertificate(archive+certFileName, archive+keyFileName, folder) }()
	status := <-ended
	if status != nil && status != true {
		t.Fatalf("the installation in %s: %v", folder, status)
	}
	return issued, status == nil
}

// r255CutHalfway leaves folder as the worst of the cuts does, with files that aren't a certificate and its key, and
// returns the certificate that was being installed.
func r255CutHalfway(t *testing.T, folder string, name string) *tls.Certificate {
	t.Helper()
	for at := 1; ; at++ {
		issued, cut := r255Cut(t, folder, name, at)
		if !cut {
			t.Fatal("no cut leaves the files of two certificates: the test proves nothing")
		}
		if _, err := tls.LoadX509KeyPair(folder+certFileName, folder+keyFileName); err != nil && fileExists(folder+keyFileName) {
			return issued
		}
	}
}

// r255QuickPasswords makes the hash of a password cheap until the test ends: each start hashes the default one, which was
// most of the time of a test with many.
func r255QuickPasswords(t *testing.T) {
	t.Helper()
	derive := derivePasswordKey
	t.Cleanup(func() { derivePasswordKey = derive })
	derivePasswordKey = func(password string, salt []byte, iterations int, keyLength int) ([]byte, error) {
		return derive(password, salt, 1, keyLength)
	}
}

// r255Start reads the configuration of dir, with nothing in memory, as a start of Turbo does (Main).
func r255Start(t *testing.T, dir string) {
	t.Helper()
	resetTestState(dir)
	if err := updateSettings(false); err != nil {
		t.Fatal(err)
	}
	if cleanInterruptedWork(dir, dir) {
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
	}
}

// r255CertificateFiles are the certificate files of folder, whatever they are called, with what they have (nothing, in a
// folder that is called as one).
func r255CertificateFiles(t *testing.T, folder string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, entry := range entries {
		if name := entry.Name(); strings.HasPrefix(name, certFileName) || strings.HasPrefix(name, keyFileName) {
			data, _ := os.ReadFile(folder + name)
			files[name] = string(data)
		}
	}
	return files
}

// V2.5.5 review I15: wherever a stop of Turbo (a power cut, a kill) cuts the installation of a certificate, the next start
// has a certificate in use, whose files match: the previous one, or the new one from the moment that its key took its
// place. The files were then of two certificates, with the chain that was missing next to them, as fullchain.pem.new,
// which nothing looked at: the site, or the panel, had no HTTPS until it was issued again.
func TestR255_I15_WhereverItIsCut(t *testing.T) {
	r255QuickPasswords(t)
	for _, place := range []struct{ whose, folder, name string }{
		{"a site", "localhost/", "localhost"},
		{"a subdomain", "localhost/shop/", "shop.localhost"},
		{"the panel", panelCertDirName + "/", "panel.test"},
	} {
		for _, attempt := range []string{"renewed", "issued for the first time"} {
			halfway := 0
			for at, cut := 1, true; cut; at++ {
				t.Run(fmt.Sprintf("%s, %s, cut %d", place.whose, attempt, at), func(t *testing.T) {
					cut = false // Else a failure here would go on for ever
					dir := initForTest(t)
					folder := dir + place.folder
					for _, path := range []string{dir + "localhost/shop/@", folder} {
						if err := os.MkdirAll(path, 0755); err != nil {
							t.Fatal(err)
						}
					}
					if err := os.WriteFile(dir+configFileName, []byte(r255CertificatesConfig), 0600); err != nil {
						t.Fatal(err)
					}
					if attempt == "renewed" {
						writeAgedTestCertificate(t, folder, 65*24*time.Hour, 25*24*time.Hour, place.name)
					}
					var issued, want *tls.Certificate
					issued, cut = r255Cut(t, folder, place.name, at)
					wasHalfway := false
					switch now, err := tls.LoadX509KeyPair(folder+certFileName, folder+keyFileName); {
					case err == nil:
						want = &now
					case fileExists(folder + keyFileName):
						want, wasHalfway = issued, true
						halfway++
					case attempt == "renewed":
						t.Fatalf("the cut left %s without a certificate", place.whose)
					}
					logs := captureLog(t)
					r255Start(t, dir)
					inPlace, err := tls.LoadX509KeyPair(folder+certFileName, folder+keyFileName)
					inUse := certificateFor(place.name)
					switch {
					case want == nil && (fileExists(folder+certFileName) || fileExists(folder+keyFileName) || inUse != nil):
						t.Errorf("there was no certificate: after the next start the folder has %q, and in use %v", sortedKeys(r255CertificateFiles(t, folder)), inUse != nil)
					case want != nil && !sameCertificate(&inPlace, want):
						t.Errorf("after the next start, the folder doesn't have the certificate expected (%v): %q", err, sortedKeys(r255CertificateFiles(t, folder)))
					case want != nil && !sameCertificate(inUse, want):
						t.Errorf("after the next start, the certificate expected isn't in use (another is: %v). Log:\n%s", inUse != nil, logs.String())
					}
					said := 0
					if wasHalfway {
						said = 1
						if files := sortedKeys(r255CertificateFiles(t, folder)); len(files) != 2 {
							t.Errorf("after the next start the folder has %q; expected the certificate and its key", files)
						}
					}
					if lines := r255Lines(logs, "level=WARN", "while it installed a certificate", "folder="+folder); len(lines) != said {
						t.Errorf("%d lines of the log say that an installation was finished; expected %d. Log:\n%s", len(lines), said, logs.String())
					}
				})
			}
			if halfway == 0 {
				t.Errorf("%s, %s: no cut left the files of two certificates: the test proves nothing", place.whose, attempt)
			}
		}
	}
}

// V2.5.5 review I15: the program finishes it as it starts, before it serves: the site and the panel answer by HTTPS with
// the new certificate. Without any certificate that could be loaded, HTTPS wasn't even listening.
func TestR255_I15_AtStart(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir()) + "/"
	issued := make(map[string]*tls.Certificate)
	for name, folder := range map[string]string{"localhost": dir + "localhost/", "shop.localhost": dir + "localhost/shop/", "panel.test": dir + panelCertDirName + "/"} {
		if err := os.MkdirAll(folder+publicDirName, 0755); err != nil {
			t.Fatal(err)
		}
		writeTestCertificate(t, folder, 80*24*time.Hour, name) // Not due for its renewal
		issued[name] = r255CutHalfway(t, folder, name)
	}
	if err := os.WriteFile(dir+configFileName, []byte(r255CertificatesConfig), 0600); err != nil {
		t.Fatal(err)
	}
	address := "127.0.0.1:" + freePort(t)
	p := startTurbo(t, dir, "TURBO_HTTPS_ADDR="+address)
	if err, ended := p.exited(); ended {
		t.Fatalf("Turbo ended: %v\n%s", err, p.out.String())
	}
	for _, name := range sortedKeys(issued) {
		conn, err := tls.Dial("tcp", address, &tls.Config{ServerName: name, InsecureSkipVerify: true}) // #nosec G402 -- self-signed test certificate
		if err != nil {
			t.Errorf("%s by HTTPS: %v\n%s", name, err, p.out.String())
			continue
		}
		if served := conn.ConnectionState().PeerCertificates[0]; !bytes.Equal(served.Raw, issued[name].Certificate[0]) {
			t.Errorf("%s is served with another certificate than the one that was being installed", name)
		}
		conn.Close()
	}
}

// V2.5.5 review I15: if the new chain can't take its place, nor the previous key come back (on Windows, another program has
// both open), the certificate in use stays, the new chain is kept next to its key, and the next start finishes. It was
// deleted, and nothing was left in the folder that matched. The same if the previous key couldn't be read, to be put back,
// and without a previous certificate, if the new key can't be deleted.
func TestR255_I15_WhenTheKeyCantGoBack(t *testing.T) {
	r255QuickPasswords(t)
	const renewed, unreadable, first = "renewed", "renewed, with a key that can't be read", "issued for the first time"
	for _, attempt := range []string{renewed, unreadable, first} {
		t.Run(attempt, func(t *testing.T) {
			dir := initForTest(t)
			folder := dir + "localhost/"
			if attempt != first {
				writeAgedTestCertificate(t, folder, 65*24*time.Hour, 25*24*time.Hour, "localhost")
			}
			loadConfig(t, dir, r255CertificatesConfig)
			inUse := certificateFor("localhost")
			if inUse == nil && attempt != first {
				t.Fatal("the certificate isn't in use: the test proves nothing")
			}
			if attempt == unreadable {
				os.Chmod(folder+keyFileName, 0)
				if _, err := os.ReadFile(folder + keyFileName); err == nil {
					t.Skip("needs the permissions of Unix, and a user that isn't root")
				}
			}
			archive := filepath.ToSlash(t.TempDir()) + "/"
			issued := loadTestCertificate(t, archive, 89*24*time.Hour, "localhost")
			rename, create, remove := renameFile, createTempFile, siteFileRemove
			putBack := func() { renameFile, createTempFile, siteFileRemove = rename, create, remove }
			t.Cleanup(putBack)
			renameFile = func(from, to string) error {
				if to == folder+certFileName {
					return &fs.PathError{Op: "rename", Path: from, Err: fs.ErrPermission}
				}
				return rename(from, to)
			}
			createTempFile = func(dir string, pattern string) (*os.File, error) { return nil, fs.ErrPermission }
			siteFileRemove = func(path string) error { return fs.ErrPermission }
			logs := captureLog(t)
			status := installCertificate(archive+certFileName, archive+keyFileName, folder)
			putBack()
			if reason, _ := status.(string); !strings.Contains(reason, "'Fullchain' can't be put in place") {
				t.Fatalf("the installation: %v; expected that the chain can't be put in place", status)
			}
			if lines := r255Lines(logs, "level=ERROR", "folder="+folder, "until Turbo starts again"); len(lines) != 1 {
				t.Errorf("%d lines of the log say how the folder was left; expected 1:\n%s", len(lines), logs.String())
			}
			if err := updateSettings(true); err != nil { // The look of every 30 s
				t.Fatal(err)
			}
			if certificateFor("localhost") != inUse {
				t.Error("the certificate in use changed with files that don't match")
			}
			r255Start(t, dir)
			if inPlace, err := tls.LoadX509KeyPair(folder+certFileName, folder+keyFileName); err != nil || !sameCertificate(&inPlace, issued) || !sameCertificate(certificateFor("localhost"), issued) {
				t.Errorf("after the next start, the new certificate isn't in place (%v), or isn't in use: %v; the folder has %q", err, certificateFor("localhost") != nil, sortedKeys(r255CertificateFiles(t, folder)))
			}
		})
	}
}

// V2.5.5 review I15: an installation that the start can't finish either is an error of the log that says what to do, what
// it needs isn't touched, and the next start tries again.
func TestR255_I15_WhenItCantBeFinished(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	folder := dir + "localhost/"
	writeTestCertificate(t, folder, 80*24*time.Hour, "localhost")
	if err := os.WriteFile(dir+configFileName, []byte(r255CertificatesConfig), 0600); err != nil {
		t.Fatal(err)
	}
	issued := r255CutHalfway(t, folder, "localhost")
	before := r255CertificateFiles(t, folder)
	rename := renameFile
	t.Cleanup(func() { renameFile = rename })
	renameFile = func(from, to string) error { return &fs.PathError{Op: "rename", Path: from, Err: fs.ErrPermission} }
	logs := captureLog(t)
	r255Start(t, dir)
	renameFile = rename
	if lines := r255Lines(logs, "level=ERROR", "while it installed a certificate", "rename fullchain.pem.new to fullchain.pem", "folder="+folder, fs.ErrPermission.Error()); len(lines) != 1 {
		t.Errorf("%d lines of the log say so, and what to do; expected 1:\n%s", len(lines), logs.String())
	}
	if after := r255CertificateFiles(t, folder); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("the files changed: %q; they were %q", sortedKeys(after), sortedKeys(before))
	}
	r255Start(t, dir)
	if !sameCertificate(certificateFor("localhost"), issued) {
		t.Error("the start after that one didn't finish it")
	}
}

// V2.5.5 review I15: the start only puts a chain in place where the one there isn't its key's and that one is. The rest is
// left as it is, and nothing is deleted: what is called fullchain.pem.new or privkey.pem.new may be the administrator's.
func TestR255_I15_WhatIsLeftAsItIs(t *testing.T) {
	r255QuickPasswords(t)
	const name, day = "localhost", 24 * time.Hour
	aside := func(t *testing.T, folder string, names ...string) { // Files of another certificate, with .new
		t.Helper()
		other := filepath.ToSlash(t.TempDir()) + "/"
		writeTestCertificate(t, other, 89*day, name)
		for _, file := range names {
			if err := os.Rename(other+file, folder+file+".new"); err != nil {
				t.Fatal(err)
			}
		}
	}
	for what, prepare := range map[string]func(t *testing.T, folder string){
		"a certificate that can be loaded, with another of the same key aside": func(t *testing.T, folder string) {
			inPlace := loadTestCertificate(t, folder, 20*day, name)
			leaf := certificateLeaf(inPlace)
			longer := *leaf
			longer.NotAfter = time.Now().Add(300 * day)
			der, err := x509.CreateCertificate(rand.Reader, &longer, &longer, leaf.PublicKey, inPlace.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(folder+certFileName+".new", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
			if _, err := tls.LoadX509KeyPair(folder+certFileName+".new", folder+keyFileName); err != nil {
				t.Fatalf("the certificate aside isn't of the same key: the test proves nothing: %v", err)
			}
		},
		"a certificate that can be loaded, with a whole new one aside": func(t *testing.T, folder string) {
			writeTestCertificate(t, folder, 20*day, name)
			aside(t, folder, certFileName, keyFileName)
		},
		"no certificate, with a whole new one aside": func(t *testing.T, folder string) { // As after "Delete SSL"
			aside(t, folder, certFileName, keyFileName)
		},
		"the files of two certificates, with the chain of a third aside": func(t *testing.T, folder string) {
			r255Mixed(t, folder, name)
			aside(t, folder, certFileName)
		},
		"a key, with a folder called as the chain aside": func(t *testing.T, folder string) {
			writeTestCertificate(t, folder, 20*day, name)
			os.Remove(folder + certFileName)
			if err := os.MkdirAll(folder+certFileName+".new/mine", 0755); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			dir := initForTest(t)
			folder := dir + "localhost/"
			prepare(t, folder)
			if err := os.WriteFile(dir+configFileName, []byte(r255CertificatesConfig), 0600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-2 * interruptedWorkAge)
			for file := range r255CertificateFiles(t, folder) {
				if err := os.Chtimes(folder+file, old, old); err != nil {
					t.Fatal(err)
				}
			}
			before := r255CertificateFiles(t, folder)
			logs := captureLog(t)
			r255Start(t, dir)
			if after := r255CertificateFiles(t, folder); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Errorf("the start changed the files: %q; they were %q", sortedKeys(after), sortedKeys(before))
			}
			if lines := r255Lines(logs, "while it installed a certificate"); len(lines) != 0 {
				t.Errorf("the log says that an installation was cut:\n%s", logs.String())
			}
		})
	}
}

// V2.5.5 review I15: the new files are written to the disk before the first of them takes the place of a previous one: what
// Certbot has just written may be only in memory, and a power cut would leave it empty in its place. One that can't be
// written there (a file system without it) is installed as before, and the log says so.
func TestR255_I15_WrittenToTheDiskFirst(t *testing.T) {
	folder, archive := filepath.ToSlash(t.TempDir())+"/", filepath.ToSlash(t.TempDir())+"/"
	rename, sync := renameFile, syncFile
	t.Cleanup(func() { renameFile, syncFile = rename, sync })
	for _, fails := range []error{nil, fs.ErrInvalid} {
		issued := loadTestCertificate(t, archive, 89*24*time.Hour, "localhost")
		synced := make(map[string]bool)
		var early []string
		renameFile = func(from, to string) error {
			if to == folder+certFileName || to == folder+keyFileName {
				for _, name := range []string{certFileName, keyFileName} {
					if !synced[name+".new"] {
						early = append(early, filepath.Base(to)+" took its place before "+name+".new was on the disk")
					}
				}
			}
			return rename(from, to)
		}
		syncFile = func(path string) error {
			synced[filepath.Base(path)] = true
			if fails != nil {
				return fails
			}
			return sync(path)
		}
		logs := captureLog(t)
		if status := installCertificate(archive+certFileName, archive+keyFileName, folder); status != true {
			t.Fatalf("the installation: %v", status)
		}
		if inPlace, err := tls.LoadX509KeyPair(folder+certFileName, folder+keyFileName); err != nil || !sameCertificate(&inPlace, issued) {
			t.Errorf("the certificate isn't in place: %v", err)
		}
		if len(early) != 0 {
			t.Errorf("%q", early)
		}
		if lines := r255Lines(logs, "level=WARN", "written to the disk", folder); fails == nil && len(lines) != 0 || fails != nil && len(lines) != 2 {
			t.Errorf("writing them to the disk gives %v: %d lines of the log say so:\n%s", fails, len(lines), logs.String())
		}
	}
}

// V2.5.5 review I15: the folder of a site, or of a subdomain, may be a link to another disk, where what a stop cut is dealt
// with too: the start passed over those folders, also for an upload that left the site without its @.
func TestR255_I15_InALinkedFolder(t *testing.T) {
	r255QuickPasswords(t)
	outside := filepath.ToSlash(t.TempDir()) + "/"
	dir := initForTest(t)
	for name, link := range map[string]string{"linked.test": "linked.test", "shop.localhost": "localhost/shop", "uploading.test": "uploading.test"} {
		if err := os.MkdirAll(outside+name+"/@", 0755); err != nil {
			t.Fatal(err)
		}
		if os.Symlink(outside+name, dir+link) == nil {
			continue
		}
		if runtime.GOOS != "windows" {
			t.Skip("no links here")
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.FromSlash(dir+link), filepath.FromSlash(outside+name)).CombinedOutput(); err != nil {
			t.Skipf("no junctions here: %v %s", err, out)
		}
	}
	if err := os.WriteFile(dir+configFileName, []byte(strings.Replace(r255CertificatesConfig, `"localhost"`, `"linked.test":{"":{"!":{"S":"1"}}},"localhost"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	issued := make(map[string]*tls.Certificate)
	for _, name := range []string{"linked.test", "shop.localhost"} {
		writeTestCertificate(t, outside+name+"/", 80*24*time.Hour, name)
		issued[name] = r255CutHalfway(t, outside+name+"/", name)
	}
	if err := os.Rename(outside+"uploading.test/@", outside+"uploading.test/@.previous-abcd"); err != nil {
		t.Fatal(err)
	}
	r255Start(t, dir)
	for name, want := range issued {
		if !sameCertificate(certificateFor(name), want) {
			t.Errorf("%s, in a linked folder: the certificate that was being installed isn't in use; its folder has %q", name, sortedKeys(r255CertificateFiles(t, outside+name+"/")))
		}
	}
	active := false
	withReadLock(func() { active = siteExists("uploading.test", "") })
	if !dirExists(outside+"uploading.test/@") || !active {
		t.Error("a site in a linked folder didn't get back the @ that an upload had put aside")
	}
}
