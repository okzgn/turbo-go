package server

// Test harness: reproduces the initialization of Main() in a temporary directory and starts servers on 127.0.0.1:0.

import (
	"bytes"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"turbo/customNetHttp"
	"turbo/internal/autocert"
)

// programPackage is the package of Turbo's program, the module's root: what the tests that need the binary build, and
// under which the test tools are.
const programPackage = "turbo"

// ownSystemVariable is set in a test that inOwnSystem runs (turbo_root_test.go), with the program that builtTurbo built.
const ownSystemVariable = "TURBO_TEST_OWN_SYSTEM"

// TestMain builds the helper tools (the echo CGI, the echo worker and the fake Certbot) in TOOLS_BIN, or in a temporary
// folder. On Windows it must be a short path: Turbo rejects preprocessor paths longer than 128 characters.
func TestMain(m *testing.M) {
	toolsDir := os.Getenv("TOOLS_BIN")
	cleanup := false
	if toolsDir == "" {
		d, err := os.MkdirTemp("", "tt")
		if err != nil {
			fmt.Fprintln(os.Stderr, "TOOLS_BIN:", err)
			os.Exit(1)
		}
		toolsDir = d
		cleanup = true
	}
	toolsDir, _ = filepath.Abs(toolsDir)
	os.Setenv("TOOLS_BIN", toolsDir)
	for _, tool := range []string{"cgiecho", "certbot", "dxecho"} {
		if os.Getenv(ownSystemVariable) != "" { // They are those of who runs this
			break
		}
		out := filepath.Join(toolsDir, tool)
		if runtime.GOOS == "windows" {
			out += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", out, programPackage+"/internal/testtools/"+map[string]string{"cgiecho": "cgiecho", "certbot": "fakecertbot", "dxecho": "dxecho"}[tool])
		if b, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "could not build %s: %v\n%s", tool, err, b)
			os.Exit(1)
		}
	}
	mime.TypeByExtension(".html") // The first one reads the registry on Windows (0.2 s or more): no request timed pays it
	flag.Parse()
	if bench := flag.Lookup("test.bench"); bench == nil || bench.Value.String() == "" {
		keptViewCheck = checkKeptView // Not while measuring: it makes each one again
	}
	testHooks = notedTestHooks()
	code := m.Run()
	if left := restoreTestHooks(nil); len(left) != 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "left changed at the end of the run, by a test that couldn't report it: %s\n", strings.Join(left, ", "))
		code = 1
	}
	if stale := staleSiteViews.Load(); stale != 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "%d site views kept differed from the state, outside a test that could report it\n", stale)
		code = 1
	}
	if cleanup {
		os.RemoveAll(toolsDir)
	}
	if turboBinaryPath != "" {
		os.RemoveAll(filepath.Dir(turboBinaryPath))
	}
	os.Exit(code)
}

// resetTestState leaves the global state as Main() leaves it before reading the configuration, with the sites directory
// in dir.
func resetTestState(dir string) {
	// A certificate issuance of the previous test would write into the maps just created.
	waitIdle()
	stopPreprocessorModes(time.Second)

	serverSetLogState(visitsLogName, nil)
	serverSetLogState(denialsLogName, nil)
	errorLines.reopen() // Grouped again, also after a test that ran the shutdown
	scriptLines.reopen()

	panelUser.Set("Turbo")
	setPanelPassword("Admin")
	panelCertEmail, panelCertAdapter = "", "" // Otherwise only a turbo.config read changes them (loadPanelCertSettings)
	userFromEnv, passwordFromEnv = false, false
	sitesDir.Set(dir)
	sitesDirValue.Set(dir)
	startDir = dir
	settingsUpdateMutex.Lock()
	sitesDirHops = 0
	settingsUpdateMutex.Unlock()

	resetSettings()
	isolationInUse.Store(&isolationState{notice: "The tests run scripts without isolation.", scripts: true})

	globalMutex.Lock()
	httpResponses.Store(&map[int]string{0: serverName + `\n{TURBO_RESPONSE_CODE}`})
	httpResponsesLoading = nil // A test may empty what comes from the file without applying one
	for k := range charReplacements {
		delete(charReplacements, k)
	}
	charReplacements[";"] = "-.-"
	charReplacements["#"] = "-,-"
	charReplacements["&"] = "-_-"
	fixedCharReplacements = map[string]bool{";": true, "#": true, "&": true}
	for k := range signedInTokens {
		delete(signedInTokens, k)
	}
	clear(sessionDeadlines)
	publishDeniedIPs(map[string]int64{}) // With its /64s, which a test's denial of an IPv6 would leave behind
	configFileStamp = configStamp{}
	clear(sitesLeaving)
	autoGlobalMode, autoEmail, autoTerms, autoPanelMode = modeAuto, "", false, "" // As loadAutoSettings leaves them
	autoCertificates, autoState, autoAccountKnown, autoLoaded, autoWorking, autoRequested = nil, autocert.State{}, false, false, nil, nil
	autoClient, autoAccountIn, autoAccountEmail = nil, "", ""
	autoChallenges = autocert.Challenges{}
	panelCertStatus = false // Otherwise the next test would get why the last attempt failed
	globalMutex.Unlock()
	certbotStopping.Store(false) // Also after a test that stopped it (stopCertbot)
	certbotContextMutex.Lock()
	certbotContext, certbotStop = context.WithCancel(context.Background())
	certbotContextMutex.Unlock()

	ipReferences.Clear()
	for level := range ipReferenceCounts {
		ipReferenceCounts[level].Store(0)
	}
	// One test's failed logins, trusted clients and wrong current passwords must not carry over to the next one.
	loginFailuresMutex.Lock()
	clear(loginFailuresByIP)
	clear(loginTrusted)
	clear(sessionPasswordChecks)
	loginFailuresMutex.Unlock()
	globalRequestLimit.Store(0)
	globalRequestWindow.Store(0)
}

// initForTest creates a temporary sites directory with the site localhost (index.html = "hello") and loads the default
// configuration.
func initForTest(t testing.TB) string {
	t.Helper()
	dir := filepath.ToSlash(t.TempDir()) + "/"
	resetTestState(dir)
	// Registered after TempDir, so it runs before the directory is deleted: Windows doesn't let an open log be deleted.
	// What the test changed before this call (useFakeCertbot, for one) is put back by later cleanups: it isn't judged
	// here, but at the end of the run.
	changedBefore := make(map[string]bool)
	for _, hook := range testHooks {
		changedBefore[hook.name] = hook.changed()
	}
	t.Cleanup(func() {
		serverSetLogState(visitsLogName, nil)
		serverSetLogState(denialsLogName, nil)
		if left := restoreTestHooks(changedBefore); len(left) != 0 {
			t.Errorf("the test ended with %s changed: the tests after it would run with that", strings.Join(left, ", "))
		}
		withReadLock(func() {
			if len(sitesLeaving) != 0 {
				t.Errorf("the test ended with %v still being deleted: a deletion that ended didn't say so, or goes on", sitesLeaving)
			}
		})
		if stale := staleSiteViews.Swap(0); stale != 0 {
			t.Errorf("%d times a site was served with a view kept that the state no longer gives; the first, %s", stale, firstStaleSiteView.Get())
		}
	})
	os.MkdirAll(dir+"localhost/@", 0755)
	os.WriteFile(dir+"localhost/@/index.html", []byte("hello"), 0644)
	updateSettings(false)
	globalMutex.Lock()
	addIndex("localhost", "index.html")
	globalMutex.Unlock()
	return dir
}

// ownAction is an action of the panel from a session opened for it, for the tests that call what applies an action
// without sending its request.
func ownAction() *panelAction {
	const client = "203.0.113.254"
	var token string
	withGlobalLock(func() { token = openSessionLocked(client) })
	return &panelAction{responseWriter: &responseRecorder{}, request: newPanelRequest("/admin:inside:", client+":40000"), session: sessionKey(client, token), renewed: time.Now()}
}

// These apply what the actions of the panel with the same names do, each one from a session of its own.
func setSitesDir(value string, _ string) (bool, string) { return ownAction().setSitesDir(value) }

func addSiteFromPanel(domain string, subdomain string) (bool, string) {
	return ownAction().addSiteFromPanel(domain, subdomain)
}

func deleteSiteFromPanel(domain string, subdomain string) (deleted bool, message string, moved string) {
	return ownAction().deleteSiteFromPanel(domain, subdomain)
}

func hardUpload(domain string, subdomain string, baseDir string, siteDir string, files []*customNetHttp.FileHeader) (int, string) {
	return ownAction().hardUpload(domain, subdomain, baseDir, siteDir, files)
}

// testHook is a variable of Turbo that the tests change (a function, a limit or a wait), with how to know that it isn't
// as it was at the start of the run, and how to restore it.
type testHook struct {
	name    string
	changed func() bool
	restore func()
}

// hookOf notes the value that a variable has now.
func hookOf[T any](name string, variable *T) testHook {
	initial := *variable
	same := func(a, b T) bool {
		if value := reflect.ValueOf(a); value.Kind() == reflect.Func {
			return value.Pointer() == reflect.ValueOf(b).Pointer()
		}
		return reflect.DeepEqual(a, b)
	}
	return testHook{name, func() bool { return !same(*variable, initial) }, func() { *variable = initial }}
}

// testHooks are the variables of Turbo that the tests change, as they were when the run started. One that a test
// doesn't put back would make the next ones depend on the order (a slow disk, a stopped clock). A test that starts with
// initForTest fails if it leaves one that it changed after that call, and the run fails if any is left at its end.
var testHooks []testHook

func notedTestHooks() []testHook {
	return []testHook{
		hookOf("backends", &backends), hookOf("openStreams", &openStreams), hookOf("beforeActionApplied", &beforeActionApplied), hookOf("beforeConfigRead", &beforeConfigRead),
		hookOf("beforeFollowing", &beforeFollowing), hookOf("beforeMissingSitesDeleted", &beforeMissingSitesDeleted),
		hookOf("beforeSessionRenewal", &beforeSessionRenewal), hookOf("beforeSitesScan", &beforeSitesScan),
		hookOf("beforeUploadSwap", &beforeUploadSwap), hookOf("certificateFileRead", &certificateFileRead),
		hookOf("afterUploadFolderMade", &afterUploadFolderMade), hookOf("uploadSessionRenewal", &uploadSessionRenewal),
		hookOf("publicDirPatience", &publicDirPatience), hookOf("publicDirWait", &publicDirWait),
		hookOf("publicDirPause", &publicDirPause),
		hookOf("foldNormalizes", &foldNormalizes),
		hookOf("certificatePairLoad", &certificatePairLoad), hookOf("createTempFile", &createTempFile),
		hookOf("derivePasswordKey", &derivePasswordKey), hookOf("keptViewCheck", &keptViewCheck),
		hookOf("monotonicNow", &monotonicNow), hookOf("renameFile", &renameFile), hookOf("siteDirMake", &siteDirMake),
		hookOf("siteDirRead", &siteDirRead), hookOf("siteDirStat", &siteDirStat), hookOf("siteFileRemove", &siteFileRemove),
		hookOf("siteFolderRemove", &siteFolderRemove),
		hookOf("syncFile", &syncFile),
		hookOf("certRetryDelay", &certRetryDelay), hookOf("certbotDNSTimeLimit", &certbotDNSTimeLimit),
		hookOf("certbotTimeLimit", &certbotTimeLimit), hookOf("certbotWaitDelay", &certbotWaitDelay),
		hookOf("cgiBodyBudget", &cgiBodyBudget), hookOf("cgiBodyFileBudgetMin", &cgiBodyFileBudgetMin),
		hookOf("cgiOutputLimits", &cgiOutputLimits), hookOf("cgiTempFile", &cgiTempFile), hookOf("foldRewrites", &foldRewrites),
		hookOf("opensTheSame", &opensTheSame), hookOf("sameFileInfo", &sameFileInfo),
		hookOf("http2WriteByteTimeout", &http2WriteByteTimeout), hookOf("httpsAddr", &httpsAddr),
		hookOf("httpsRetryDelay", &httpsRetryDelay), hookOf("ipReferenceLimit", &ipReferenceLimit),
		hookOf("passwordHashSlots", &passwordHashSlots), hookOf("shutdownGrace", &shutdownGrace),
		hookOf("autoDirectory", &autoDirectory), hookOf("autoInterval", &autoInterval), hookOf("autoPollInterval", &autoPollInterval),
		hookOf("autoOrderLimit", &autoOrderLimit), hookOf("autoLookup", &autoLookup),
		hookOf("dxGreetingWait", &dxGreetingWait), hookOf("dxIdleAfter", &dxIdleAfter), hookOf("dxStartBackoffMin", &dxStartBackoffMin),
	}
}

// restoreTestHooks leaves every variable of testHooks as it was at the start, but those of except, and returns the
// names of those that weren't.
func restoreTestHooks(except map[string]bool) []string {
	var left []string
	for _, hook := range testHooks {
		if !except[hook.name] && hook.changed() {
			left = append(left, hook.name)
			hook.restore()
		}
	}
	return left
}

// staleSiteViews counts what was taken from what is kept of the sites (siteViewOf, foldedRewritesOf) and wasn't what
// the state gives: something changed a site without the write lock, or changed what was kept. A test that starts with
// initForTest fails if it left any, and the whole run if any is left at the end.
var (
	staleSiteViews     atomic.Int64
	firstStaleSiteView atomicString
)

// checkKeptView is keptViewCheck for the whole run: it compares each thing kept with one made at that moment.
func checkKeptView(name string, kept any, fresh func() any) {
	if now := fresh(); !reflect.DeepEqual(now, kept) {
		if staleSiteViews.Add(1) == 1 {
			firstStaleSiteView.Set(fmt.Sprintf("%s: kept %+v, and the state gives %+v", name, kept, now))
		}
	}
}

// syncBuffer collects the server's ErrorLog (warnings such as "superfluous response.WriteHeader").
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func startServer(t testing.TB) string {
	t.Helper()
	base, _ := startServerLog(t)
	return base
}

// startServerLog starts an HTTP server like the one of Main() and returns its base URL and the server's ErrorLog.
func startServerLog(t testing.TB) (string, *syncBuffer) {
	t.Helper()
	return startServerAs(t, nil)
}

// startServerAs is startServerLog for a server that sees each connection as coming from the address that remote gives
// it (with the connection's own port), or from where it comes if remote is nil. It shares everything else with the
// other servers of the test.
func startServerAs(t testing.TB, remote func() net.IP) (string, *syncBuffer) {
	t.Helper()
	errLog := &syncBuffer{}
	srv := &customNetHttp.Server{
		ReadHeaderTimeout: serverTimeLimits.Load().RHT,
		ReadTimeout:       serverTimeLimits.Load().RT,
		WriteTimeout:      serverTimeLimits.Load().WT,
		IdleTimeout:       serverTimeLimits.Load().IT,
		ConnState:         connHandler,
		Handler:           customNetHttp.HandlerFunc(serverHandlerFn(false)),
		ErrorLog:          log.New(errLog, "", 0),
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	if remote != nil {
		l = remoteAsListener{l, remote}
	}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return "http://" + address, errLog
}

// remoteAsListener presents each connection it accepts as coming from the address that remote gives, so that a test can
// be another client, or many, without the loopback addresses of the system: macOS has only 127.0.0.1.
type remoteAsListener struct {
	net.Listener
	remote func() net.IP
}

func (l remoteAsListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	port := 0
	if address, isTCP := conn.RemoteAddr().(*net.TCPAddr); isTCP {
		port = address.Port
	}
	return remoteAsConn{conn, &net.TCPAddr{IP: l.remote(), Port: port}}, nil
}

// remoteAsConn is a connection seen as coming from remote.
type remoteAsConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAsConn) RemoteAddr() net.Addr { return c.remote }

// clientTimeout is how long a test request waits for its response. With the race detector, password checks (PBKDF2) are
// about ten times slower.
func clientTimeout() time.Duration {
	if raceEnabled {
		return 15 * time.Second
	}
	return 3 * time.Second
}

// The tests' clients share Go's default transport, which keeps 2 idle connections per host: the tests with many
// goroutines would open a connection for almost each request, each left in TIME_WAIT, and macOS would run out of its 16
// 384 ephemeral ports. A test that wants a new connection makes its own transport.
//
// Each is let go after a second without requests, before the server closes it (IT, 2 s): a request sent just as the
// server closes its connection fails, and Go doesn't send a POST again.
func init() {
	transport := http.DefaultTransport.(*http.Transport)
	transport.MaxIdleConnsPerHost, transport.IdleConnTimeout = 64, time.Second
}

func get(base, path string, hdr map[string]string) (int, string, error) {
	return getWithin(clientTimeout(), base, path, hdr)
}

// getWithin is get for a request that takes seconds by itself (a script that sleeps, or that waits for its turn): its
// client waits for limit instead of clientTimeout.
func getWithin(limit time.Duration, base, path string, hdr map[string]string) (int, string, error) {
	req, _ := http.NewRequest("GET", base+path, nil)
	req.Host = "localhost"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: limit}
	res, err := c.Do(req)
	if err != nil {
		return 0, err.Error(), err // Many tests only print the status and the body
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), nil
}

func post(base, path, token string) (int, string, error) {
	return postWithin(clientTimeout(), base, path, token)
}

// postWithin is to post what getWithin is to get.
func postWithin(limit time.Duration, base, path, token string) (int, string, error) {
	req, _ := http.NewRequest("POST", base+path, nil)
	req.Host = "localhost"
	if token != "" {
		req.Header.Set("ok", token)
	}
	c := &http.Client{Timeout: limit}
	res, err := c.Do(req)
	if err != nil {
		return 0, err.Error(), err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), nil
}

// postSession is post for the actions that renew the session (setU, setP, and setM with other credentials): it returns
// the token to go on with, the new one if the answer carries it in the "ok" header. A request whose session has ended
// gets 401.
func postSession(base, path, token string) (int, string, string, error) {
	req, _ := http.NewRequest("POST", base+path, nil)
	req.Host = "localhost"
	if token != "" {
		req.Header.Set("ok", token)
	}
	c := &http.Client{Timeout: clientTimeout()}
	res, err := c.Do(req)
	if err != nil {
		return 0, err.Error(), token, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.Header.Get("X-Turbo-Login") == "required" {
		return 401, string(b), token, nil
	}
	if renewed := res.Header.Get(sessionHeaderName); renewed != "" {
		token = renewed
	}
	return res.StatusCode, string(b), token, nil
}

func login(t testing.TB, base string) string {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	w.WriteField("u", "Turbo")
	w.WriteField("p", "Admin")
	w.Close()
	req, _ := http.NewRequest("POST", base+"/admin:", &buf)
	req.Host = "localhost"
	req.Header.Set("Content-Type", w.FormDataContentType())
	res, err := (&http.Client{Timeout: clientTimeout()}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	s := string(b)
	if !strings.HasPrefix(s, "ok") {
		t.Fatalf("login failed: %d %q", res.StatusCode, s)
	}
	return strings.TrimPrefix(s, "ok")
}

// toolPath returns the path of a tool built by TestMain.
func toolPath(name string) string {
	p := filepath.Join(os.Getenv("TOOLS_BIN"), name)
	if runtime.GOOS == "windows" {
		p += ".exe"
	}
	return filepath.ToSlash(p)
}

func rawGet(base, host, path string) (*http.Response, string, error) {
	req, _ := http.NewRequest("GET", base+path, nil)
	req.Host = host
	c := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b), nil
}

// useFakeCertbot puts the fake Certbot in the PATH and returns the file where it logs each invocation. Mode "ok" issues
// a self-signed certificate; "refused" fails as when the authority refuses it, in several lines, "silent" without
// writing anything, "broken" even with --version, and any other in one line.
func useFakeCertbot(t *testing.T, mode string) string {
	t.Helper()
	logf := filepath.ToSlash(filepath.Join(t.TempDir(), "certbot.log"))
	t.Setenv("PATH", os.Getenv("TOOLS_BIN")+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_CERTBOT_LOG", logf)
	t.Setenv("FAKE_CERTBOT_MODE", mode)
	previous := certRetryDelay
	t.Cleanup(func() { // Once nothing is left to retry
		waitIdle()
		withGlobalLock(func() { certRetryDelay = previous })
	})
	certRetryDelay = 100 * time.Millisecond
	return logf
}

// waitIdle waits until no certificate issuance is in progress and no retry is pending, and gives whatever that issuance
// left running 300 ms more.
func waitIdle() {
	busy := func() bool {
		globalMutex.RLock()
		defer globalMutex.RUnlock()
		return currentCertDomain != "" || len(certPending) > 0 || certbotAttempts.Load() != 0
	}
	waited := false
	for i := 0; i < 100 && busy(); i++ {
		waited = true
		time.Sleep(100 * time.Millisecond)
	}
	if waited {
		time.Sleep(300 * time.Millisecond)
	}
	if busy() { // The next test starts with it anyway: said, to explain what it may find
		fmt.Fprintln(os.Stderr, "waitIdle: a certificate issuance is still in progress after 10 s")
	}
}

// testEnviron is the environment of the process without the variables of Turbo (TURBO_*, in any case, as Windows
// doesn't tell them apart), for the copies of Turbo that the tests start. They run scripts without isolation.
func testEnviron() []string {
	var kept []string
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); len(name) >= 6 && strings.EqualFold(name[:6], "TURBO_") {
			continue
		}
		kept = append(kept, variable)
	}
	return append(kept, withoutIsolationVariable+"=1")
}

// fileExists says whether path exists and is a file (not a folder).
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// bufferedRequestBody is bufferedRequestBodyOf without a client: the budgets alone, without the share of each one.
func bufferedRequestBody(body io.Reader, expected int64) (io.ReadCloser, int64, func(), error) {
	return bufferedRequestBodyOf(nil, body, expected)
}

// probeNameFolding is what probeNameFoldingKnown finds, and false if it couldn't look.
func probeNameFolding(baseDir string, sites []diskSite) bool {
	folds, _ := probeNameFoldingKnown(baseDir, sites)
	return folds
}

// shortcutWords is the target that shortcutWordsChecked gives.
func shortcutWords(request *customNetHttp.Request, input string, site siteMatch, rewriteMatch string, requestPath string) string {
	target, _ := shortcutWordsChecked(request, input, site, rewriteMatch, requestPath)
	return target
}

// perIPNotAvailable is perIPRejected without the seconds to wait.
func perIPNotAvailable(client clientAddress) bool {
	rejected, _ := perIPRejected(client)
	return rejected
}

// reopen groups the lines again, as at the start, with nothing counted.
func (l *aggregatedLog) reopen() {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.closed, l.kinds = false, nil
}

// resetSettings leaves Turbo as at the start: without sites, certificates or logs.
func resetSettings() {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	resetSitesLocked()
	certificatesByName.Store(&map[string]*tls.Certificate{})
	logMutex.Lock()
	for _, logFile := range []*os.File{visitsLogFile, denialsLogFile} {
		if logFile != nil {
			closeLog(logFile)
		}
	}
	visitsLogFile = nil
	denialsLogFile = nil
	logsOpenLocked()
	logMutex.Unlock()
}

// loadPanelCertificate puts in use the certificate in <sites>/turbo.panel/. Callers hold the global lock.
func loadPanelCertificate(baseDir string) {
	applyPanelCertificate(baseDir, lookAtPanelCertificate(baseDir, panelCertificateStamp))
}
