/*
Turbo - An HTTP web server with a visual management interface.
Copyright (C) 2026 OKZGN

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please visit one of the following:
- https://okzgn.com/#contact
- https://okzgn.github.io/#contact
*/

// Package server is Turbo: the HTTP server and its panel. The program, in the root of the module, only calls Main.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"turbo/customNetHttp"
	"turbo/internal/expr"
)

// globalMutex guards the maps of this block, siteCertificates, currentCertDomain, currentCertEpoch, certSitesEpoch and
// configFileStamp, never touched outside it: a concurrent map read and write ends the process. What requests read
// without it is atomic or a published copy.
var (
	servers               = make([]*customNetHttp.Server, 2) // 0: HTTPS; 1: HTTP
	signedInTokens        = make(map[string]int64)           // Session -> UNIX time when it ends unused
	sessionDeadlines      = make(map[string]int64)           // Session -> UNIX time when it ends however it is used
	deniedIPs             atomic.Pointer[map[string]int64]   // IP -> UNIX time until which it is denied (published copy, see setDeniedIPs)
	panelUser             atomicString
	panelPasswordHash     atomicString              // See setPanelPassword
	userFromEnv           bool                      // TURBO_USER is set: it has priority over turbo.config
	passwordFromEnv       bool                      // TURBO_PASSWORD is set: it has priority over turbo.config
	sitesDir              atomicString              // See resolveSitesDir
	sitesDirValue         atomicString              // As written, and saved so: the configuration isn't tied to this machine
	startDir              string                    // Where turbo.config is read first
	charReplacements      = make(map[string]string) // Character -> its text in a URI
	fixedCharReplacements = make(map[string]bool)   // Those that can't be changed

	sitesMap      = make(map[string]map[string]map[string]string) // Domain -> subdomain ("" for the domain itself) -> rewrite -> target
	siteSSLConfig = make(map[string]*siteSettings)
	mimeTypes     = make(map[string]map[string]string) // Site key -> extension -> type
	customHeaders = make(map[string]map[string]string) // Site key -> name -> value
	preprocessors = make(map[string]map[string]string) // Site key -> extension -> preprocessor
	indexFiles    = make(map[string]map[string]int)    // Site key -> name -> position (tried from the lowest)
	domainAliases = make(map[string]string)            // Host -> site key
	dormantSites  = make(map[string]map[string]string) // Domain -> subdomain -> its section of turbo.config (JSON), until its folder appears

	serverTimeLimits    = &customNetHttp.TurboTimeLimits     // See setTimeLimits
	serverRequestLimits requestLimits                        // CIL, CIS and CII, per IP
	maxBodySize         = &customNetHttp.TurboMaxBodySize    // MBB
	maxHeaderBytes      = &customNetHttp.TurboMaxHeaderBytes // MHB
	maxURILength        = &customNetHttp.TurboMaxURILength   // MUB

	globalRequestLimit  atomic.Int64  // CGL: requests per second for the whole server; 0 = no limit
	fileWriteTimeout    atomic.Int64  // WFT: nanoseconds to write a site's file; 0 = WT
	cgiProcesses        atomic.Int64  // CGP: CGI processes at a time; 0 = automatic (see cgiProcessLimit)
	backendSilence      atomic.Int64  // BT: nanoseconds that a proxied request may go without a byte; 0 = no limit
	backendRequests     atomic.Int64  // BR: requests in progress with each backend
	globalRequestWindow atomic.Uint64 // Unix second (high 32 bits) and the requests counted in it (low 32 bits)

	configCheckTicker = time.NewTicker(30 * time.Second)
	cleanupTicker     = time.NewTicker(60 * time.Second)

	// TLS 1.2 only with AEAD suites: the padding and MAC of CBC have been attacked more than once (Lucky 13). Those of
	// TLS 1.3, all AEAD, can't be configured in Go.
	tlsConfig = &tls.Config{NextProtos: []string{"h2", "http/1.1"}, Certificates: []tls.Certificate{}, MinVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}}

	currentCertDomain string              // What Certbot is working for, or ""
	currentCertEpoch  uint64              // certSitesEpoch when that attempt started
	certRetryDelay    = 30 * time.Second  // Wait while another certificate is being issued
	certPending       = map[string]bool{} // Sites with a retry waiting
	configFileStamp   configStamp         // As last read; the zero value reads it again
	// certSitesEpoch counts the changes of sites directory: an attempt of Certbot started with another epoch applies
	// nothing to the sites of this one.
	certSitesEpoch uint64
	// certbotStopping keeps Certbot from starting, and certbotAttempts counts the attempts not over. Atomic: shutdown
	// never waits for the global lock, which a slow disk may hold.
	certbotStopping atomic.Bool
	certbotAttempts atomic.Int32
	// certbotStop cancels certbotContext, that of every attempt. certbotContextMutex guards both, and no other lock is
	// taken while holding it.
	certbotContextMutex         sync.Mutex
	certbotContext, certbotStop = context.WithCancel(context.Background())

	httpResponses = &customNetHttp.TurboErrorTemplates // Code -> error page (see setHTTPResponses)
	// fixedHTTPResponses are the error pages always there, with their built-in text. 0 is for the codes without their
	// own.
	fixedHTTPResponses = map[int]string{0: serverName + `\n{TURBO_RESPONSE_CODE}`}

	visitsLogFile  *os.File
	denialsLogFile *os.File

	globalMutex  stateLock
	logMutex     sync.Mutex // Guards the log files, so that logging never waits for globalMutex
	ipReferences sync.Map   // Client key -> *IPReference
)

// Limits of a site's custom headers, in bytes.
const (
	maxHeaderKeyLength   = 48
	maxHeaderValueLength = 512
)

const (
	serverName          = customNetHttp.TurboServerName     // Server header and default error template
	adminPathPrefix     = "admin"                           // Panel path: /admin:
	adminInsideName     = "inside"                          // Authenticated panel: /admin:inside:
	sessionHeaderName   = "ok"                              // Session header and login token prefix
	certificatesDirName = "turbo.certificates"              // Certbot's work directory
	panelCertDirName    = "turbo.panel"                     // Certificate of the panel's own host
	acmeWebrootDirName  = "webroot"                         // Inside turbo.panel: Certbot's webroot for the panel's certificate
	sitesWebrootDir     = certificatesDirName + "/.webroot" // And for those of the sites: in their @, a script could have it write elsewhere
	publicDirName       = "@"                               // Public folder of each site
	certFileName        = "fullchain.pem"
	keyFileName         = "privkey.pem"
	configFileName      = "turbo.config"
	denialsLogName      = "turbo.denials"
	visitsLogName       = "turbo.visits"
	panelPageName       = "#.html"
	contentTypeHeader   = "Content-Type"
	msgMissingData      = "Missing data"
	devGUIDirName       = "turbo.dev" // GUI override directory
)

// turboVersion is the release, which release.sh sets in the program with -ldflags.
var turboVersion string

// buildDescription returns the release ("development" without one), the commit ("+modified" if the tree had changes)
// and the version of Go.
func buildDescription() (version string, commit string, goVersion string) {
	version, commit = turboVersion, "unknown"
	if version == "" {
		version = "development"
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		modified := false
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				commit = setting.Value
			case "vcs.modified":
				modified = setting.Value == "true"
			}
		}
		if modified && commit != "unknown" {
			commit += "+modified"
		}
	}
	return version, commit, runtime.Version()
}

// Main starts Turbo and serves until the process ends. version is empty in a build made without release.sh.
func Main(version string) {
	turboVersion = version
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil))) // systemd keeps stdout in the journal
	splitProcesses()                                               // As root, only the web process goes on from here
	go mime.TypeByExtension(".html")                               // On Windows, the first one reads the registry (0.1 s): no visit waits for it
	version, commit, goVersion := buildDescription()
	slog.Info("Starting", "server", serverName, "version", version, "commit", commit, "go", goVersion) // They say which advisories apply

	panelUser.Set(defaultPanelUser)
	envValue, envExists := os.LookupEnv("TURBO_USER")
	if envExists && envValue == "" { // It would let anyone in
		slog.Error("TURBO_USER is set but empty: Turbo does not start")
		os.Exit(1)
	}
	if envExists && !panelUserValid(envValue) { // Saved as "U", turbo.config would be refused without the variable
		slog.Error("TURBO_USER must have 1 to 24 bytes (UTF-8), without control characters: Turbo does not start")
		os.Exit(1)
	}
	if envExists {
		slog.Info("Panel user taken from TURBO_USER")
		panelUser.Set(envValue)
		userFromEnv = true
	}

	envValue, envExists = os.LookupEnv("TURBO_PASSWORD")
	if envExists && envValue == "" {
		slog.Error("TURBO_PASSWORD is set but empty: Turbo does not start")
		os.Exit(1)
	}
	if envExists && (len(envValue) > maxPasswordBytes || !textAllowed(envValue, false)) { // The panel couldn't take it
		slog.Error("TURBO_PASSWORD must have at most " + strconv.Itoa(maxPasswordBytes) + " bytes, without control characters: Turbo does not start")
		os.Exit(1)
	}
	if envExists {
		slog.Info("Panel password taken from TURBO_PASSWORD")
		if len(envValue) < minNewPasswordBytes {
			slog.Warn("TURBO_PASSWORD has fewer than " + strconv.Itoa(minNewPasswordBytes) + " bytes: use a longer one, as the panel requires for a new password")
		}
		if err := setPanelPassword(envValue); err != nil {
			slog.Error("Can't hash TURBO_PASSWORD: Turbo does not start", "error", err)
			os.Exit(1)
		}
		passwordFromEnv = true
	} else if err := setPanelPassword(defaultPanelPassword); err != nil {
		slog.Error("Can't hash the default password: Turbo does not start", "error", err)
		os.Exit(1)
	}

	if envValue, envExists = os.LookupEnv("TURBO_DIR"); envExists {
		slog.Info("Sites directory taken from TURBO_DIR", "directory", envValue)
	}
	dirValue, resolvedDir := startSitesDir()
	sitesDirValue.Set(dirValue)
	sitesDir.Set(resolvedDir)
	startDir = resolvedDir
	readListenAddresses()
	readAutoDirectory()

	setHTTPResponses(func(responses map[int]string) { maps.Copy(responses, fixedHTTPResponses) })

	charReplacements[";"] = "-.-" // Also sent to the panel
	charReplacements["#"] = "-,-"
	charReplacements["&"] = "-_-"
	fixedCharReplacements = map[string]bool{";": true, "#": true, "&": true}

	if err := updateSettings(false); err != nil { // Applying defaults would lose the configuration
		fmt.Fprintln(os.Stderr, configErrorMessage(err, true))
		os.Exit(1)
	}
	decideIsolation()                                   // What is cleaned next may have files of the users of the sites
	if cleanInterruptedWork(sitesDir.Get(), startDir) { // Before Turbo serves
		logConfigError(updateSettings(true)) // Applies what was put back or finished
	}
	warnDefaultCredentials()
	warnUnlimitedTimeouts()
	clearInheritedCapabilities() // Before any CGI can run; opening the ports needs only the effective set
	reviewSites()
	loadAutoStore() // Before the servers: with a certificate, the one of HTTPS opens
	servers[0] = createSafeServer(tlsConfig)
	servers[1] = createHTTPServer()
	startAutoCertificates()
	stop := make(chan os.Signal, 1)
	notifyStop(stop)
	renewTicker := time.NewTicker(24 * time.Hour)
	renewAtStart := func() { runRecovering("renewCertificates", renewCertificates) }
	runMaintenance(stop, renewAtStart, renewTicker.C, configCheckTicker.C, cleanupTicker.C)
}

// startSitesDir is the sites directory that Turbo starts with, as written and resolved: TURBO_DIR, or the working
// directory. Without a valid one, Turbo doesn't start.
func startSitesDir() (value string, resolved string) {
	value, given := os.LookupEnv("TURBO_DIR")
	if !given {
		value = "{" + currentDirPlaceholder + "}"
	}
	resolved, err := resolveSitesDir(value)
	if err != nil {
		slog.Error("Invalid sites directory: Turbo does not start", "directory", value, "error", err)
		os.Exit(1)
	}
	return value, resolved
}

// readListenAddresses takes httpAddr and httpsAddr from the environment. Without valid ones, Turbo doesn't start.
func readListenAddresses() {
	var err error
	if httpAddr, err = listenAddress("TURBO_HTTP_ADDR", httpAddr); err != nil {
		slog.Error("Invalid TURBO_HTTP_ADDR", "error", err)
		os.Exit(1)
	}
	if httpsAddr, err = listenAddress("TURBO_HTTPS_ADDR", httpsAddr); err != nil {
		slog.Error("Invalid TURBO_HTTPS_ADDR", "error", err)
		os.Exit(1)
	}
	if sameListenAddress(httpAddr, httpsAddr) {
		slog.Error("TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR are the same address: Turbo does not start", "http", httpAddr, "https", httpsAddr)
		os.Exit(1)
	}
}

// readAutoDirectory takes the directory of the CA of the automatic certificates from the environment: another one, or the
// test one of Let's Encrypt. Without a valid one, Turbo doesn't start.
func readAutoDirectory() {
	value, set := os.LookupEnv("TURBO_ACME_CA")
	if !set {
		return
	}
	address, err := url.Parse(value)
	if err != nil || address.Host == "" || address.Scheme != "https" && (address.Scheme != "http" || !loopbackHost(address.Hostname())) {
		slog.Error("Invalid TURBO_ACME_CA: an https:// address is expected (http:// only for one on this machine)", "value", value)
		os.Exit(1)
	}
	autoDirectory = value
}

// runMaintenance does the periodic work until a signal arrives in stop, and then shuts down: first atStart, if it isn't
// nil, and then what each ticker is for. The work has a goroutine of its own, so that one that hangs (a disk that
// doesn't answer) doesn't keep the signals from being heard.
func runMaintenance(stop chan os.Signal, atStart func(), renew <-chan time.Time, config <-chan time.Time, cleanup <-chan time.Time) {
	stopping := make(chan struct{})
	go func() {
		if atStart != nil && !maintenanceStopping(stopping) {
			atStart()
		}
		for {
			select {
			case <-stopping:
				return
			case <-renew:
				if maintenanceStopping(stopping) {
					return
				}
				runRecovering("renewCertificates", renewCertificates)
			case <-config:
				if maintenanceStopping(stopping) {
					return
				}
				runRecovering("updateSettings", func() { logConfigError(updateSettings(true)) })
				runRecovering("reviewSites", reviewSites)
			case <-cleanup:
				if maintenanceStopping(stopping) {
					return
				}
				runRecovering("cleanOldValues", func() {
					cleanOldValues(&signedInTokens)
					cleanOldValues(&sessionDeadlines)
					withGlobalLock(cleanDeniedIPs)
					cleanLoginFailures()
					cleanIPReferences()
				})
				runRecovering("idlePreprocessorModes", idlePreprocessorModes)
			}
		}
	}()
	received := <-stop
	close(stopping)
	shutdown(received, stop)
}

func maintenanceStopping(stopping <-chan struct{}) bool {
	select {
	case <-stopping:
		return true
	default:
		return false
	}
}

// shutdownGrace is how long the requests in progress have to finish, and cgiEndWait how long, after it, the CGIs that
// were ended have to be gone. Variable for the tests.
var shutdownGrace = 10 * time.Second

const cgiEndWait = 3 * time.Second

// shutdown stops both servers. The requests in progress have up to shutdownGrace, or until a second signal (from again,
// if it isn't nil). Then their connections are closed, which ends their CGIs: without systemd, those would outlive
// Turbo. Certbot is cancelled first, and waited for after the requests, as it may be putting a certificate in place.
// Nothing here waits for the global lock.
func shutdown(received os.Signal, again <-chan os.Signal) {
	slog.Info("Stopping", "signal", received.String())
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if again != nil {
		go func() {
			select {
			case second := <-again:
				slog.Warn("Second signal while stopping: the requests in progress are no longer waited for", "signal", second.String())
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	stopCertbot()
	autoStop()
	var wg sync.WaitGroup
	for _, server := range servers {
		if server == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := server.Shutdown(ctx); err != nil {
				slog.Warn("Requests unfinished at shutdown: their connections are closed", "error", err)
				_ = server.Close() // The listener is closed already
			}
		}()
	}
	wg.Wait()
	waitCGIsEnded(cgiEndWait)
	stopPreprocessorModes(cgiEndWait)
	waitCertbot(certbotStopWait())
	waitAutoCertificates(autoStopWait)
	errorLines.close()                    // Writes the errors counted so far
	scriptLines.close()                   // And the lines of the scripts
	serverSetLogState(visitsLogName, nil) // Writes its last lines
	serverSetLogState(denialsLogName, nil)
	slog.Info("Stopped")
}

// waitCGIsEnded waits, up to wait, until no CGI runs and no output is pending: a CGI frees its slot before its output
// has reached its client.
func waitCGIsEnded(wait time.Duration) {
	deadline := time.Now().Add(wait)
	for {
		cgiSlots.mutex.Lock()
		running, outputs := cgiSlots.running, cgiSlots.outputs
		if (running > 0 || outputs > 0) && cgiSlots.freed == nil {
			cgiSlots.freed = make(chan struct{})
		}
		freed := cgiSlots.freed
		cgiSlots.mutex.Unlock()
		remaining := time.Until(deadline)
		if running <= 0 && outputs <= 0 {
			return
		}
		if remaining <= 0 {
			slog.Warn("CGIs still running when Turbo exits", "count", running, "outputs", outputs)
			return
		}
		timer := time.NewTimer(remaining)
		select {
		case <-freed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

// runRecovering runs task, and logs a panic instead of ending the process.
func runRecovering(taskName string, task func()) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("Panic in "+taskName, "error", p)
		}
	}()
	task()
}

// setTimeLimits publishes a modified copy of the time limits, read without a lock. Callers hold the global lock.
func setTimeLimits(change func(*customNetHttp.Timeouts)) {
	limits := *serverTimeLimits.Load()
	change(&limits)
	serverTimeLimits.Store(&limits)
}

// atomicString is a string that is replaced as a whole and read without locks.
type atomicString struct{ value atomic.Pointer[string] }

func (s *atomicString) Get() string {
	if stored := s.value.Load(); stored != nil {
		return *stored
	}
	return ""
}

func (s *atomicString) Set(value string) { s.value.Store(&value) }

// httpResponsesLoading are the error pages being built while a turbo.config is applied, or nil: the published ones stay
// in use until they are replaced whole. Guarded by globalMutex.
var httpResponsesLoading map[int]string

// httpResponsesInUse are the error pages for the validators, which must not modify them. Callers hold the global lock.
func httpResponsesInUse() map[int]string {
	if httpResponsesLoading != nil {
		return httpResponsesLoading
	}
	return *httpResponses.Load()
}

// setHTTPResponses changes the error pages being built or, without them, publishes a modified copy. Callers hold the
// global lock.
func setHTTPResponses(change func(map[int]string)) {
	if httpResponsesLoading != nil {
		change(httpResponsesLoading)
		return
	}
	responses := maps.Clone(*httpResponses.Load())
	change(responses)
	httpResponses.Store(&responses)
}

// publishLoadedHTTPResponses publishes the error pages being built. Callers hold the global lock.
func publishLoadedHTTPResponses() {
	if responses := httpResponsesLoading; responses != nil {
		httpResponsesLoading = nil
		httpResponses.Store(&responses)
	}
}

// deniedIPList returns the published list, which must not be modified.
func deniedIPList() map[string]int64 {
	if list := deniedIPs.Load(); list != nil {
		return *list
	}
	return nil
}

// deniedIPsLoading is as httpResponsesLoading, for the denied IPs. Guarded by globalMutex.
var deniedIPsLoading map[string]int64

// deniedIPsInUse is the list for the validators, which must not modify it. Callers hold the global lock.
func deniedIPsInUse() map[string]int64 {
	if deniedIPsLoading != nil {
		return deniedIPsLoading
	}
	return deniedIPList()
}

// setDeniedIPs changes the list being built or, without one, publishes a modified copy. Callers hold the global lock.
func setDeniedIPs(change func(map[string]int64)) {
	if deniedIPsLoading != nil {
		change(deniedIPsLoading)
		return
	}
	list := maps.Clone(deniedIPList())
	if list == nil {
		list = make(map[string]int64)
	}
	change(list)
	publishDeniedIPs(list)
}

// publishLoadedDeniedIPs publishes the list being built. Callers hold the global lock.
func publishLoadedDeniedIPs() {
	if list := deniedIPsLoading; list != nil {
		deniedIPsLoading = nil
		publishDeniedIPs(list)
	}
}

// deniedNetworks is the /64 of each denied IPv6 address, with the latest of their dates: a client's address changes by
// itself within its /64, so a denial covers it whole. Published with deniedIPs.
var deniedNetworks atomic.Pointer[map[string]int64]

// publishDeniedIPs publishes a list, which must not be modified afterwards, and its /64s.
func publishDeniedIPs(list map[string]int64) {
	networks := make(map[string]int64)
	loopback := limiterKey("::1")
	for ip, until := range list {
		if network := limiterKey(ip); network != ip && network != loopback { // Never ::1's /64 (the "@" validator refuses it)
			networks[network] = max(networks[network], until)
		}
	}
	deniedNetworks.Store(&networks)
	deniedIPs.Store(&list)
}

// deniedUntil returns the UNIX time until which the client, or an address of its /64, is denied; 0 if it isn't. It
// needs no lock.
func deniedUntil(client clientAddress) int64 {
	until := deniedIPList()[client.ip]
	if networks := deniedNetworks.Load(); networks != nil && client.key != client.ip {
		until = max(until, (*networks)[client.key])
	}
	return until
}

// cleanDeniedIPs removes the expired denials. Callers hold the global lock.
func cleanDeniedIPs() {
	now := time.Now().Unix()
	setDeniedIPs(func(list map[string]int64) {
		for ip, deniedUntil := range list {
			if now > deniedUntil {
				delete(list, ip)
			}
		}
	})
}

func withReadLock(fn func()) {
	globalMutex.RLock()
	defer globalMutex.RUnlock()
	fn()
}

func withGlobalLock(fn func()) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	fn()
}

func createSafeServer(tlsConfig *tls.Config) *customNetHttp.Server {
	server := newHTTPSServer(tlsConfig)
	if len(siteCertificates) > 0 || panelCertificate != nil || len(autoCertificates) > 0 {
		return safeServerStart(server, tlsConfig)
	}

	return server
}

// newHTTPSServer builds the HTTPS server, without listening yet. Both servers read their time limits from
// TurboTimeLimits on each connection: a change from the panel applies at once.
func newHTTPSServer(tlsConfig *tls.Config) *customNetHttp.Server {
	server := &customNetHttp.Server{
		ConnState: connHandler,
		Handler:   customNetHttp.HandlerFunc(serverHandlerFn(true)),
		ErrorLog:  serverErrorLog,
		TLSConfig: tlsConfig,
		HTTP2: &customNetHttp.HTTP2Config{
			MaxConcurrentStreams: http2MaxStreams,
			WriteByteTimeout:     http2WriteByteTimeout,
			SendPingTimeout:      http2SendPingTimeout,
			PingTimeout:          http2PingTimeout,
		},
	}
	server.RegisterOnShutdown(stopOpenStreams)
	return server
}

// A connection of HTTP/2 has a single writer: a client that stops reading blocks it, and the write deadline of a stream
// (WT) only queues a reset that can't be written either, so every handler would wait, with its CGI and its slot.
// http2WriteByteTimeout closes a connection to which nothing could be written for that long. http2SendPingTimeout pings
// one from which nothing arrived, and http2PingTimeout closes it if the ping isn't answered. Variables for the tests.
var (
	http2WriteByteTimeout = 30 * time.Second
	http2SendPingTimeout  = 60 * time.Second
	http2PingTimeout      = 15 * time.Second
)

// safeServerStart serves HTTPS on httpsAddr. While it isn't open, nothing is redirected to HTTPS (httpsListening), and
// it is tried again every httpsRetryDelay.
func safeServerStart(server *customNetHttp.Server, tlsConfig *tls.Config) *customNetHttp.Server {
	// A second one would find the address taken, and leave another retry waiting.
	if !httpsStarting.CompareAndSwap(false, true) {
		return server
	}
	defer httpsStarting.Store(false)
	if httpsListening.Load() {
		return server
	}
	plain, err := openPort("https", httpsAddr)
	if err != nil {
		slog.Error("Can't open the HTTPS address: will retry", "address", httpsAddr, "error", err)
		retryHTTPS(server, tlsConfig)
		return server
	}
	listener := tls.NewListener(plain, tlsConfig)
	httpsListening.Store(true)

	go func() {
		err := server.Serve(listener)
		httpsListening.Store(false)
		if errors.Is(err, customNetHttp.ErrServerClosed) { // By shutdown
			return
		}
		slog.Error("HTTPS server stopped: will retry", "error", err)
		_ = listener.Close()
		retryHTTPS(server, tlsConfig)
	}()

	return server
}

// httpsRetrying is set while a retry is waiting.
var httpsRetrying atomic.Bool

// httpsStarting is set while safeServerStart opens httpsAddr.
var httpsStarting atomic.Bool

func retryHTTPS(server *customNetHttp.Server, tlsConfig *tls.Config) {
	if !httpsRetrying.CompareAndSwap(false, true) {
		return
	}
	time.AfterFunc(httpsRetryDelay, func() {
		httpsRetrying.Store(false)
		if !httpsListening.Load() {
			safeServerStart(server, tlsConfig)
		}
	})
}

func createHTTPServer() *customNetHttp.Server {
	server := &customNetHttp.Server{
		ConnState: connHandler,
		Handler:   customNetHttp.HandlerFunc(serverHandlerFn(false)),
		ErrorLog:  serverErrorLog,
	}
	server.RegisterOnShutdown(stopOpenStreams)

	return httpServerStart(server)
}

// http2MaxStreams is the maximum of concurrent streams of a connection (Go's default is 250).
const http2MaxStreams = 50

var httpsRetryDelay = 30 * time.Second

// Listening addresses, set once at start. TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR change them (to "127.0.0.1:8080" behind
// a proxy).
var (
	httpAddr  = ":80"
	httpsAddr = ":443"
)

// listenAddress returns the address in the environment variable name ("host:port", ":port" or just
// the port), or def if it isn't set.
func listenAddress(name, def string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return def, nil
	}
	if !strings.Contains(value, ":") {
		value = ":" + value
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", err
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", errors.New("invalid port: " + port)
	}
	// "+443" or "0443" would go into the redirections as they are
	return net.JoinHostPort(host, strconv.Itoa(portNumber)), nil
}

// sameListenAddress reports whether two addresses of listenAddress clash: the same port, and the same host or either of
// them on every interface (no host, 0.0.0.0 or ::).
func sameListenAddress(a, b string) bool {
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || portA != portB {
		return false
	}
	everyInterface := func(host string) bool {
		ip := net.ParseIP(host)
		return host == "" || ip != nil && ip.IsUnspecified()
	}
	if everyInterface(hostA) || everyInterface(hostB) {
		return true
	}
	if ipA, ipB := net.ParseIP(hostA), net.ParseIP(hostB); ipA != nil || ipB != nil {
		return ipA != nil && ipB != nil && ipA.Equal(ipB)
	}
	return strings.EqualFold(hostA, hostB)
}

// httpServerStart serves on httpAddr. Without it Turbo can't work: it exits with an error, for systemd to restart it.
func httpServerStart(server *customNetHttp.Server) *customNetHttp.Server {
	listener, err := openPort("http", httpAddr)
	if err != nil {
		slog.Error("Can't open the HTTP address", "address", httpAddr, "error", err)
		os.Exit(1)
	}

	go func() {
		err := server.Serve(listener)
		if errors.Is(err, customNetHttp.ErrServerClosed) { // By shutdown
			return
		}
		slog.Error("HTTP server stopped: Turbo exits", "error", err)
		_ = listener.Close()
		os.Exit(1)
	}()

	return server
}

func serverHandlerFn(overTLS bool) func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
	return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		currentTimestamp := time.Now().Unix()
		// A request in absolute form (GET http://host/x) is served as in origin form; Go took its host as r.Host. A
		// CONNECT is refused below.
		if r.RequestURI != "" && r.RequestURI[0] != '/' && r.URL.IsAbs() {
			r.RequestURI = r.URL.RequestURI()
		}

		if answerACMEChallenge(w, r) {
			return
		}
		if status, retryAfter := rateLimited(clientOf(r.RemoteAddr)); status != 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			reqMsg(w, status)
			return
		}

		serverWriteLogs(visitsLogName, r, currentTimestamp, "Visit")

		// As it chooses the site, so that neither a CGI's HTTP_HOST nor the port of a redirection carries what the
		// choice left out.
		canonical, valid := canonicalHost(r.Host)
		if !valid {
			reqMsg(w, 400)
			return
		}
		// A host field that HTTP/2 carries besides :authority is malformed if it names another host (RFC 9113, 8.3.1),
		// and dropped if not: a CGI's HTTP_HOST is always the host that chose the site.
		if hosts, present := r.Header["Host"]; present {
			delete(r.Header, "Host")
			for _, field := range hosts {
				if other, valid := canonicalHost(field); !valid || requestHostName(other) != requestHostName(canonical) {
					reqMsg(w, 400)
					return
				}
			}
		}
		r.Host = canonical
		if panelAccess.Load().hosts[panelHostName(r)] { // Only the panel's pages run scripts on its own host
			w.Header().Set("Content-Security-Policy", panelCSP)
		}

		// Such as x:@evil.com, which would change the URL after the host of a redirection. What follows a CONNECT, also with
		// a path, is no body: a backend would get it as it is, and could take it for another request.
		if r.Method == customNetHttp.MethodConnect || r.RequestURI == "" || r.RequestURI[0] != '/' {
			reqMsg(w, 400)
			return
		}

		if fromTurbo(r) { // Before the panel, which would take it for one of this machine
			if logDueOnceAMinute("proxy loop") {
				slog.Error("Proxy whose backend is Turbo itself: 508 (reported once a minute)", "host", r.Host, "reason", errProxyLoop.Error())
			}
			reqMsg(w, 508)
			return
		}
		if panelACMEChallenge(w, r) || console(w, r) {
			return
		}

		// The read lock covers only resolving the request, and what is answered meanwhile is held: a client that
		// doesn't read can't hold back the panel nor, through its pending Lock, other requests. The disk is looked at
		// between passes (diskLookup).
		var plan *servePlan
		look := &diskLookup{}
		held := newHeldResponse(w)
		withReadLock(func() { plan = resolveRequest(overTLS, held, r, look) })
		for look.answer() {
			held = newHeldResponse(w)
			withReadLock(func() { plan = resolveRequest(overTLS, held, r, look) })
		}
		held.sendTo(w)
		if plan != nil {
			plan.serve(w, r)
		}
	}
}

// heldResponse keeps what resolveRequest writes (a redirect or an error, both small) until the global lock is released.
type heldResponse struct {
	w      customNetHttp.ResponseWriter
	header customNetHttp.Header // A copy of its headers, made when first asked for
	status int
	body   bytes.Buffer
}

func newHeldResponse(w customNetHttp.ResponseWriter) *heldResponse {
	return &heldResponse{w: w}
}

// Header copies the headers on the first call: most requests write nothing here.
func (held *heldResponse) Header() customNetHttp.Header {
	if held.header == nil {
		if held.header = held.w.Header().Clone(); held.header == nil {
			held.header = make(customNetHttp.Header)
		}
	}
	return held.header
}

func (held *heldResponse) WriteHeader(code int) {
	if held.status == 0 {
		held.status = code
	}
}

func (held *heldResponse) Write(p []byte) (int, error) {
	if held.status == 0 {
		held.status = customNetHttp.StatusOK
	}
	return held.body.Write(p)
}

func (held *heldResponse) sendTo(w customNetHttp.ResponseWriter) {
	if held.header != nil {
		header := w.Header()
		clear(header)
		for name, values := range held.header {
			header[name] = values
		}
	}
	if held.status != 0 {
		w.WriteHeader(held.status)
		_, _ = w.Write(held.body.Bytes()) // The client may have gone away
	}
}

// resolveRequest returns a plan that serves the request without the lock, or nil if it has answered (a redirect or an
// error) or has left in look a question for the disk. Callers hold the global read lock.
func resolveRequest(overTLS bool, w customNetHttp.ResponseWriter, r *customNetHttp.Request, look *diskLookup) *servePlan {
	var siteFound bool
	validHost, wildcardDomain, subdomain, domain := host(r.Host)

	firstDomain := domain
	firstSubdomain := subdomain
	fullHost := subdomain
	if fullHost != "" {
		fullHost += "." + domain
	} else {
		fullHost = domain
	}

	if _, siteFound = domainAliases[fullHost]; siteFound { // The target is a site key, which may have a "*", not a Host
		validHost, wildcardDomain, subdomain, domain = hostExist(domainAliases[fullHost])
		fullHost = subdomain
		if fullHost != "" {
			fullHost += "." + domain
		} else {
			fullHost = domain
		}
	}

	if !siteFound && wildcardDomain == "" { // Only an alias or a wildcard fills {FIRST_DOMAIN} and {FIRST_SUBDOMAIN}
		firstDomain = ""
		firstSubdomain = ""
	}

	effectiveDomain := domain
	if wildcardDomain != "" {
		effectiveDomain = wildcardDomain
		if subdomain != "" {
			fullHost = subdomain + "." + wildcardDomain
		} else {
			fullHost = wildcardDomain
		}
	}

	if !validHost {
		reqMsg(w, 404)
		return nil
	}

	// The file of an ACME challenge goes before any redirection or rewrite, so that Certbot can validate the site.
	site := siteMatch{siteDomain: effectiveDomain, domain: domain, subdomain: subdomain, firstDomain: firstDomain, firstSubdomain: firstSubdomain}
	if path := acmeChallengeFilePath(effectiveDomain, subdomain, r); path != "" {
		if !look.acme.checked {
			look.acme.path = path
			return nil
		}
		if look.acme.exists && look.acme.path == path {
			return serve(overTLS, site, w, r, true, look)
		}
	}

	// An alias of a wildcard site has no domain to redirect to
	named := strings.IndexByte(domain, '*') == -1
	if named && subdomain == "" && settingsOf(effectiveDomain).rootToWWW {
		redir(requestScheme(overTLS), domain, "www", w, r, 301)
		return nil
	}

	if named && subdomain == "www" && settingsOf(effectiveDomain).wwwToRoot {
		redir(requestScheme(overTLS), domain, "", w, r, 301)
		return nil
	}

	if !overTLS && httpsRedirect(fullHost, w, r) {
		return nil
	}

	return serve(overTLS, site, w, r, false, look)
}

const acmeChallengePath = "/.well-known/acme-challenge/"

// acmeChallengeFilePath returns where the file of an ACME challenge would be in the site, or "" for any other request.
// Callers hold the global read lock.
func acmeChallengeFilePath(domain string, subdomain string, request *customNetHttp.Request) string {
	requestPath := cutAt(request.RequestURI, '?')
	token, isChallenge := strings.CutPrefix(requestPath, acmeChallengePath)
	if !isChallenge || !acmeToken.MatchString(token) {
		return ""
	}
	wildcardMatch, wildcardDomain := detectWildcards(subdomain, domain)
	if !wildcardMatch {
		return ""
	}
	siteDir := sitesDir.Get() + changeWildcards(domain) + "/"
	if subdomain != "" {
		siteDir += changeWildcards(wildcardDomain) + "/"
	}
	return siteDir + publicDirName + acmeChallengePath + token // The token has only [A-Za-z0-9_-]
}

// ownChallengeFilePath is where Turbo's Certbot leaves the file that acmeChallengeFilePath looks for in the site.
func ownChallengeFilePath(path string) string {
	return sitesWebroot() + acmeChallengePath + path[strings.LastIndexByte(path, '/')+1:]
}

// constructSiteWithoutIndex creates the entries of a site, all empty, for its section of turbo.config or
// newSiteContentLocked to fill. Callers hold the global lock.
func constructSiteWithoutIndex(domain string, subdomain string) {
	if _, exists := sitesMap[domain]; !exists {
		sitesMap[domain] = make(map[string]map[string]string)
	}
	sitesMap[domain][subdomain] = make(map[string]string) // Rewrites
	domain = joinedSite(subdomain, domain)
	preprocessors[domain] = make(map[string]string)
	indexFiles[domain] = make(map[string]int)
	mimeTypes[domain] = make(map[string]string)
	customHeaders[domain] = make(map[string]string)
	siteSSLConfig[domain] = &siteSettings{}
}

// siteSettings are the "!" of a site in turbo.config and in the panel, each with its letter there.
type siteSettings struct {
	https       bool             // "S": HTTP is redirected to HTTPS
	certificate certificateState // "C": whether it has a certificate in its time, or why Certbot didn't get it
	wwwToRoot   bool             // "R": www.<site> is redirected to <site>
	rootToWWW   bool             // "W": <site> is redirected to www.<site>
	email       string           // "E": with one, Turbo renews the certificate
	adapter     string           // "A": the DNS adapter of Certbot ("dns-<provider>"), or empty for the webroot
	// "Z" (servePrecompressed)
	precompressed bool
	writable      string // "D": the folders of its @ in which its scripts can write (cleanWritable)
	mode          string // "M": how its certificate is got, if it was chosen for it: modeAuto, modeManual or "" (siteMode)
}

// certificateState is the "C" of a site. until is when the certificate is due for renewal (zero, not known), and
// failure why the last attempt of Certbot failed, which the next "Create SSL" answers, once.
type certificateState struct {
	active  bool
	until   time.Time
	failed  bool
	failure string
}

// certificateStateIn is the state of a pair of certificate files as loaded (cert and err): active if they could be.
func certificateStateIn(cert *tls.Certificate, err error) certificateState {
	if leaf := certificateLeaf(cert); err == nil && leaf != nil {
		return certificateState{active: true, until: certificateDueAt(leaf)}
	}
	return certificateState{}
}

// current reports whether the certificate is there and isn't due for renewal: "Create SSL" then has nothing to do.
func (state certificateState) current() bool {
	return state.active && (state.until.IsZero() || time.Now().Before(state.until))
}

// certificateStateOf is the state that an attempt of Certbot leaves, by what startCertbot gives: true, or why it
// failed.
func certificateStateOf(status interface{}) certificateState {
	switch result := status.(type) {
	case bool:
		return certificateState{active: result}
	case string:
		return certificateState{failed: true, failure: result}
	}
	return certificateState{failed: true, failure: "Invalid certificate response"}
}

// asSetting is the "C" of turbo.config: a bool, or the text of the failure.
func (state certificateState) asSetting() interface{} {
	if state.failed {
		return state.failure
	}
	return state.current()
}

// settingsOf returns the settings of a site, or the defaults for a key without them (a domain that only has
// subdomains). Callers hold the global lock.
func settingsOf(siteKey string) siteSettings {
	if settings := siteSSLConfig[siteKey]; settings != nil {
		return *settings
	}
	return siteSettings{}
}

// asSection returns the settings as a "!" section, for its checker.
func (settings *siteSettings) asSection() map[string]interface{} {
	if settings == nil {
		return nil
	}
	https := 0
	if settings.https {
		https = 1
	}
	section := map[string]interface{}{
		"S": https, "C": settings.certificate.asSetting(), "R": settings.wwwToRoot, "W": settings.rootToWWW,
		"E": settings.email, "A": settings.adapter, "Z": settings.precompressed, "D": settings.writable,
	}
	if settings.mode != "" {
		section["M"] = settings.mode
	}
	return section
}

// constructSiteLocked adds a site created from the panel: its folder, created after it, has no certificate yet. Callers
// hold the global lock.
func constructSiteLocked(domain string, subdomain string) {
	constructSiteWithoutIndex(domain, subdomain)
	siteKey := joinedSite(subdomain, domain)
	addIndex(siteKey, "index.html")
}

// newSiteContentLocked gives a site just built with constructSiteWithoutIndex what a new site has: an index and the
// state of its certificate, whose files the reload has looked at without the lock (lookAheadSettings). It is for a site
// with a folder that turbo.config doesn't describe. Callers hold the global lock.
func newSiteContentLocked(domain string, subdomain string) {
	siteKey := joinedSite(subdomain, domain)
	addIndex(siteKey, "index.html")
	subdomainContentCheckers["!"](false, siteSSLConfig[siteKey].asSection(), true, domain, subdomain)
}

// addIndex appends an index to a site, if it isn't there. Callers hold the global lock.
func addIndex(siteKey string, name string) {
	if _, exists := indexFiles[siteKey][name]; exists {
		return
	}
	last := 0
	for _, position := range indexFiles[siteKey] {
		last = max(last, position)
	}
	indexFiles[siteKey][name] = last + 1
}

// orderedIndexes returns the indexes of a site in the order they are tried. Callers hold the global lock.
func orderedIndexes(siteKey string) []string {
	names := make([]string, 0, len(indexFiles[siteKey]))
	for name := range indexFiles[siteKey] {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return indexFiles[siteKey][names[i]] < indexFiles[siteKey][names[j]] })
	return names
}

// deleteSite deletes a site, active or dormant: a folder with its name, later, is a new site.
func deleteSite(domain string, subdomain string) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	deleteSiteLocked(domain, subdomain)
	forgetDormantLocked(domain, subdomain)
}

// deleteSiteLocked deletes an active site and, for a root, its subdomains, whose folders are in its own. Callers hold
// the global lock.
func deleteSiteLocked(domain string, subdomain string) {
	if subdomain != "" {
		deleteSiteEntryLocked(domain, subdomain)
		return
	}
	subdomains := sitesMap[domain]
	delete(sitesMap, domain)
	for key := range subdomains {
		if key != "" && siteKeyOwner(key+"."+domain, domain, key) == "" {
			forgetSiteKey(key + "." + domain)
		}
	}
	if siteKeyOwner(domain, domain, "") == "" {
		forgetSiteKey(domain)
	}
}

// deleteSiteEntryLocked deletes one site, and its domain once it has no sites left. A root goes alone: its subdomains
// are served without it. Callers hold the global lock.
func deleteSiteEntryLocked(domain string, subdomain string) {
	delete(sitesMap[domain], subdomain)
	siteKey := joinedSite(subdomain, domain)
	if siteKeyOwner(siteKey, domain, subdomain) == "" {
		forgetSiteKey(siteKey)
	}
	if len(sitesMap[domain]) == 0 {
		delete(sitesMap, domain)
	}
}

// undoSiteCheckLocked undoes constructSiteLocked for a site that can't stay, with the entry of its domain only if that
// made it (domainExisted false): a domain can have subdomains without its root. Callers hold the global lock.
func undoSiteCheckLocked(domain string, subdomain string, domainExisted bool) {
	delete(sitesMap[domain], subdomain)
	if !domainExisted {
		delete(sitesMap, domain)
	}
	siteKey := joinedSite(subdomain, domain)
	if siteKeyOwner(siteKey, domain, subdomain) == "" { // Never what another site keeps there
		forgetSiteKey(siteKey)
	}
}

// reservedSiteNames are what Turbo keeps in the sites directory, where a site of that name would have its folder.
var reservedSiteNames = map[string]bool{devGUIDirName: true, certificatesDirName: true, panelCertDirName: true, configFileName: true, visitsLogName: true, denialsLogName: true}

// reservedSubdomainNames are what Turbo keeps in the folder of a site, where a subdomain of that name would have its
// own: ".new" is for a pair being put in place (installCertificate).
var reservedSubdomainNames = map[string]bool{certFileName: true, keyFileName: true, certFileName + ".new": true, keyFileName + ".new": true}

// siteNameProblem says why a site can't be activated, or "": a name that Turbo keeps for itself, or a key that another
// site has (the site "c.a.b" and the subdomain "c" of "a.b"). Callers hold the global lock.
func siteNameProblem(domain string, subdomain string) string {
	if reservedSiteNames[changeWildcards(domain)] {
		return "Name reserved by Turbo: " + domain
	}
	if reservedSubdomainNames[subdomain] {
		return "Name reserved by Turbo: " + subdomain
	}
	siteKey := joinedSite(subdomain, domain)
	if owner := siteKeyOwner(siteKey, domain, subdomain); owner != "" {
		return "The key " + siteKey + " already belongs to another site (" + owner + ")"
	}
	return ""
}

// newSiteProblem is siteNameProblem for a site created from the panel, which can't have the name of an IP address or of
// an alias either: it would never be served. Callers hold the global lock.
func newSiteProblem(domain string, subdomain string) string {
	siteKey := joinedSite(subdomain, domain)
	if siteNamedAsIP(siteKey) {
		return "Only the site * serves an IP address: a site named " + siteKey + " would never be reached"
	}
	if target, isAlias := domainAliases[siteKey]; isAlias {
		return siteKey + " is an alias of " + target + ": delete it first"
	}
	return siteNameProblem(domain, subdomain)
}

// siteNamedAsIP reports whether a site key is an IP address, which only the site "*" serves.
func siteNamedAsIP(siteKey string) bool {
	_, err := netip.ParseAddr(siteKey)
	return err == nil
}

// warnSiteNamedAsIPLocked warns, once, of a site named as an IP address that a folder or turbo.config activates: it is
// never reached. Callers hold the global lock.
func warnSiteNamedAsIPLocked(siteKey string) {
	if key := "ip:" + siteKey; siteNamedAsIP(siteKey) && !warnedDiskSites[key] {
		warnedDiskSites[key] = true
		slog.Warn("Site named as an IP address: only the site * (the folder #) serves an IP address, so it is never reached", "site", siteKey)
	}
}

// siteKeyOwner returns the site other than (domain, subdomain) whose settings are kept under siteKey, or "". Callers
// hold the global lock.
func siteKeyOwner(siteKey string, domain string, subdomain string) string {
	if _, taken := sitesMap[siteKey][""]; taken && (siteKey != domain || subdomain != "") {
		return siteKey
	}
	for i := 0; i < len(siteKey); i++ {
		if siteKey[i] != '.' {
			continue
		}
		otherSubdomain, otherDomain := siteKey[:i], siteKey[i+1:]
		if otherDomain == domain && otherSubdomain == subdomain {
			continue
		}
		if _, taken := sitesMap[otherDomain][otherSubdomain]; taken {
			return otherSubdomain + "." + otherDomain
		}
	}
	return ""
}

// warnedDiskSites are the sites and folders already warned of. Guarded by globalMutex.
var warnedDiskSites = make(map[string]bool)

// dropAliasesOfSites removes the aliases whose host a site serves: the site wins. Callers hold the global lock.
func dropAliasesOfSites() {
	for _, alias := range sortedKeys(domainAliases) {
		if hostServedBySite(alias) {
			slog.Warn("Alias discarded: its host is a site's", "alias", alias, "site", domainAliases[alias])
			delete(domainAliases, alias)
		}
	}
}

// forgetSiteKey removes the settings and the certificate of a site key, and the aliases that point to it.
// Callers hold the global lock.
func forgetSiteKey(siteKey string) {
	setSiteCertificate(siteKey, nil)
	delete(preprocessors, siteKey)
	delete(indexFiles, siteKey)
	delete(siteSSLConfig, siteKey)
	delete(mimeTypes, siteKey)
	delete(customHeaders, siteKey)
	for alias, target := range domainAliases {
		if target == siteKey {
			delete(domainAliases, alias)
		}
	}
}

// checkSites deactivates the sites whose folder, or its @, is gone, keeping their settings for when it comes back.
// Callers have checked that the sites directory can be read. If any is deactivated, it returns which site served each
// host of the panel before (panelHostSites), as another may serve it now.
func checkSites() (panelHosts map[string]string) {
	type activeSite struct{ subdomain, domain string }
	var active []activeSite
	withReadLock(func() { // Only the names: the disk is looked at without the lock
		for domain := range sitesMap {
			for subdomain := range sitesMap[domain] {
				active = append(active, activeSite{subdomain, domain})
			}
		}
	})

	// hardUpload swaps @ between two renames, holding the lock: a look made during a swap says nothing.
	swaps := publicSwaps.Load()
	var missing []activeSite
	listings := folderListings{}
	for _, site := range active {
		if siteFolderGone(site.domain, site.subdomain, listings) {
			missing = append(missing, site)
		}
	}

	beforeMissingSitesDeleted()
	var gone []activeSite
	listings = folderListings{} // Again without the lock: a slow disk would hold every request
	for _, site := range missing {
		if siteFolderGone(site.domain, site.subdomain, listings) {
			gone = append(gone, site)
		}
	}
	if len(gone) > 0 {
		withReadLock(func() { panelHosts = panelHostSites() })
	}
	for _, site := range gone {
		deleted := false
		withGlobalLock(func() {
			if !siteExists(site.domain, site.subdomain) || publicSwaps.Load() != swaps { // Deleted, or an @ swapped, meanwhile
				return
			}
			// The subdomains of a root without its @ have folders of their own
			keepDormantLocked(site.domain, site.subdomain)
			deleteSiteEntryLocked(site.domain, site.subdomain)
			deleted = true
		})
		if !deleted {
			continue
		}

		name := joinedSite(site.subdomain, site.domain)
		slog.Info("Site folder gone: the site is deactivated, and its settings are kept for when the folder comes back", "site", name)
	}
	return panelHosts
}

// publicSwaps counts the swaps of an @ by hardUpload, each made holding the global lock.
var publicSwaps atomic.Int64

// readFolder is os.ReadDir for the folder of a site, or the one of all of them.
func readFolder(folder string) ([]os.DirEntry, error) {
	return notHeldUp(func() ([]os.DirEntry, error) { return os.ReadDir(folder) })
}

// Variable for the tests.
var siteDirRead = readFolder

// namesIgnoreCase is whether file names ignore case, as they do by default on Windows and macOS.
var namesIgnoreCase = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// sitesDirFolds is set when the sites directory takes a name in other capitals for the same file, whatever the system:
// a volume of Windows mounted on Linux, or a folder with casefold.
var sitesDirFolds atomic.Bool

// namesFold reports whether names that differ only in case are the same file in the sites directory.
func namesFold() bool {
	return namesIgnoreCase || sitesDirFolds.Load()
}

// windowsNamesApply reports whether the names that Windows takes specially (short names, streams, devices) are refused
// in the requests: also where the sites directory folds names, except on macOS, whose volumes don't have them.
func windowsNamesApply() bool {
	return runtime.GOOS == "windows" || runtime.GOOS != "darwin" && sitesDirFolds.Load()
}

// probeNameFoldingKnown looks at whether baseDir takes a name in other capitals for the same file, by asking for the
// folder of a site in capitals. known is false if it couldn't look.
func probeNameFoldingKnown(baseDir string, sites []diskSite) (folds bool, known bool) {
	for _, site := range sites {
		name := changeWildcards(site.site)
		upper := strings.ToUpper(name)
		if site.subdomain != "" || upper == name {
			continue
		}
		lowerInfo, err := siteDirStat(baseDir + name)
		if err != nil {
			continue
		}
		upperInfo, err := siteDirStat(baseDir + upper)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || sameFileInfo(lowerInfo, upperInfo) {
			return err == nil, true
		}
		// Another folder, or the same one with a number for each name (listedApart)
		entries, err := siteDirRead(baseDir)
		if err != nil {
			continue
		}
		return !slices.ContainsFunc(entries, func(entry os.DirEntry) bool { return entry.Name() == upper }), true
	}
	return false, false
}

// folderListings are folders already listed, by path.
type folderListings map[string]folderListing

type folderListing struct {
	names map[string]bool // In lower case where names fold
	err   error
}

func (listings folderListings) has(parent string, name string) (bool, error) {
	listing, listed := listings[parent]
	if !listed {
		entries, err := siteDirRead(parent)
		listing = folderListing{names: make(map[string]bool, len(entries)), err: err}
		for _, entry := range entries {
			entryName := entry.Name()
			if namesFold() {
				entryName = strings.ToLower(entryName)
			}
			listing.names[entryName] = true
		}
		listings[parent] = listing
	}
	if listing.err != nil {
		return false, listing.err
	}
	if namesFold() {
		name = strings.ToLower(name)
	}
	return listing.names[name], nil
}

// siteFolderGone reports whether the folder of a site or its @ is gone; false where that can't be known.
func siteFolderGone(domain string, subdomain string, listings folderListings) bool {
	gone, err := siteOwnFolderGone(domain, subdomain, listings)
	if !gone && err == nil {
		gone, _ = folderGone(sitesDir.Get()+siteFolder(domain, subdomain)+publicDirName, listings)
	}
	return gone
}

// siteOwnFolderGone reports whether the folder of a site is gone, with or without its @. The folder of its domain is
// looked at first: once it is gone, it can't be listed.
func siteOwnFolderGone(domain string, subdomain string, listings folderListings) (gone bool, err error) {
	if subdomain != "" {
		if gone, err = siteOwnFolderGone(domain, "", listings); gone || err != nil {
			return gone, err
		}
	}
	return folderGone(sitesDir.Get()+strings.TrimSuffix(siteFolder(domain, subdomain), "/"), listings)
}

// folderGone reports whether path isn't a folder, or doesn't exist and its parent, listed, doesn't have it. Any other
// answer says nothing, and err is why: Windows also gives "not found" for a network share that doesn't answer.
func folderGone(path string, listings folderListings) (gone bool, err error) {
	info, err := siteDirStat(path)
	if err == nil {
		return !info.IsDir(), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	cut := strings.LastIndexByte(path, '/') + 1
	listed, listErr := listings.has(path[:cut], path[cut:])
	switch {
	case listErr != nil:
		return false, listErr
	case listed:
		return false, errors.New("it is listed, but not found, as a link to a folder that isn't there")
	}
	return true, nil
}

// sitesDirProblem is why nothing can be made, saved or forgotten now in the sites directory, because its disk isn't
// there, or "". undone says so of what was asked for. Either the directory can't be listed, or it isn't the one seen
// before (sitesDirSeen) and has neither its turbo.config nor any of its sites: it is where the disk is mounted, and the
// disk, once back, would hide what was made there.
//
// Callers don't hold the global lock. Those that go on to save something hold settingsUpdateMutex, so that the
// directory stays the one in use.
func sitesDirProblem(undone string) string {
	baseDir, listings := sitesDir.Get(), folderListings{}
	unreadable := func(err error) string {
		return "The sites directory can't be read (" + err.Error() + "): " + undone + " until it can be"
	}
	names := []string{configFileName}
	for site := range sitesInUse() {
		if site.subdomain == "" {
			names = append(names, changeWildcards(site.site))
		}
	}
	for _, name := range names {
		if listed, err := listings.has(baseDir, name); err != nil {
			return unreadable(err)
		} else if listed {
			return ""
		}
	}
	var seen os.FileInfo
	withReadLock(func() { seen = sitesDirSeen })
	if seen == nil { // Nothing to know it by
		return ""
	}
	now, err := siteDirStat(baseDir)
	if err != nil {
		return unreadable(err)
	}
	if sameFileInfo(seen, now) {
		return ""
	}
	return "The sites directory has neither its turbo.config nor the folder of any of its sites, as when its disk isn't mounted: " + undone + " until it is or, if that directory is a new one, until it has the folder of a site"
}

// makeSiteFolder makes a folder of the sites directory, with its parents, but never that directory: it may be missing
// because its disk is, which would hide what was made once it is back.
func makeSiteFolder(path string, mode os.FileMode) error {
	baseDir := sitesDir.Get()
	folder, inside := strings.CutPrefix(strings.TrimSuffix(path, "/"), baseDir)
	if !inside {
		return &fs.PathError{Op: "mkdir", Path: path, Err: errors.New("it isn't a folder of the sites directory")}
	}
	return mkdirUnder(baseDir, folder, mode)
}

// keepDormantLocked keeps the settings of a site about to be deactivated: with the defaults, its scripts would be
// served as text once its folder is back. Its subdomains aren't included. Callers hold the global lock.
func keepDormantLocked(domain string, subdomain string) {
	if _, active := sitesMap[domain][subdomain]; active {
		setDormantLocked(domain, subdomain, createSubdomainData(domain, subdomain))
	}
}

// keepDormantFromFile keeps, as keepDormantLocked, the section of a site of the turbo.config being applied whose folder
// or @ can't be used, whatever the error of the disk. A name that can't be a site's, or a site whose folders are there,
// keeps nothing. Callers hold the global lock, within applySiteConfig.
func keepDormantFromFile(domain string, subdomain string) {
	name := domain
	if subdomain != "" {
		name = subdomain + "." + changeWildcards(domain, "x")
	}
	if valid, _ := hostOk(name); !valid || reservedSiteNames[changeWildcards(domain)] || siteFolderPresentWith(diskStat, domain, subdomain) {
		return
	}
	section, isMap := rawConfigMap[domain][subdomain].(map[string]interface{})
	if _, content := subdomainContentCheckers[subdomain]; content || !isMap {
		return // Its folder brings it as a new site
	}
	setDormantLocked(domain, subdomain, jsonSection(section))
	slog.Info("turbo.config site whose folder isn't there or can't be read: its settings apply when it can be used", "site", domain, "subdomain", subdomain)
}

// siteFolderPresentWith reports, looking with stat, whether the folder of a site and its @ are there.
func siteFolderPresentWith(stat func(string) (os.FileInfo, error), domain string, subdomain string) bool {
	folder := sitesDir.Get() + siteFolder(domain, subdomain)
	for _, path := range []string{strings.TrimSuffix(folder, "/"), folder + publicDirName} {
		if info, err := stat(path); err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// jsonSection is the JSON of a section of turbo.config.
func jsonSection(section map[string]interface{}) string {
	var builder strings.Builder
	encoder := json.NewEncoder(&builder)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(section) != nil { // Decoded from JSON: it always encodes
		return "{}"
	}
	return strings.TrimSuffix(builder.String(), "\n")
}

// setDormantLocked keeps the section of an inactive site. Callers hold the global lock.
func setDormantLocked(domain string, subdomain string, section string) {
	if dormantSites[domain] == nil {
		dormantSites[domain] = make(map[string]string)
	}
	dormantSites[domain][subdomain] = section
}

// forgetDormantLocked drops what is kept of a site and, for a domain, of its subdomains. Callers hold the global lock.
func forgetDormantLocked(domain string, subdomain string) {
	delete(dormantSites[domain], subdomain)
	if subdomain == "" || len(dormantSites[domain]) == 0 {
		delete(dormantSites, domain)
	}
}

// keptSiteMessage is the answer to creating a site kept without its folder: created anew, it would lose its settings.
func keptSiteMessage(name string) string {
	return name + " is kept, with its settings, while its folder or its @ isn't there or can't be read: make them usable again or, once its folder is gone, forget it first (Sites without their folder)"
}

// restoreDormantLocked activates a site whose folder is back. Callers hold the global lock.
func restoreDormantLocked(domain string, subdomain string, kept string) {
	delete(dormantSites[domain], subdomain) // Its subdomains have their own folders
	if len(dormantSites[domain]) == 0 {
		delete(dormantSites, domain)
	}
	var settings map[string]interface{}
	if json.Unmarshal([]byte(kept), &settings) != nil { // Written by Turbo: it always decodes
		constructSiteLocked(domain, subdomain)
		return
	}
	constructSiteWithoutIndex(domain, subdomain)
	for _, settingKey := range subdomainContentOrder {
		if value, present := settings[settingKey]; present {
			subdomainContentCheckers[settingKey](false, value, true, domain, subdomain)
		}
	}
	writableOfOldSection(settings, domain, subdomain)
}

// dormantSectionsFound returns the settings kept for the inactive sites found on disk: the reload looks at their files
// before taking the lock.
func dormantSectionsFound(found []diskSite) map[diskSite]map[string]interface{} {
	var sections map[diskSite]map[string]interface{}
	withReadLock(func() {
		for _, site := range found {
			kept, dormant := dormantSites[site.site][site.subdomain]
			if !dormant || siteExists(site.site, site.subdomain) {
				continue
			}
			var settings map[string]interface{}
			if json.Unmarshal([]byte(kept), &settings) == nil {
				if sections == nil {
					sections = make(map[diskSite]map[string]interface{})
				}
				sections[site] = settings
			}
		}
	})
	return sections
}

// beforeMissingSitesDeleted is a hook for the tests, between the two looks of checkSites.
var beforeMissingSitesDeleted = func() {}

// httpsEnabled reports whether a site redirects to HTTPS. Callers hold the global lock.
func httpsEnabled(siteKey string) bool {
	return settingsOf(siteKey).https
}

func requestScheme(overTLS bool) string {
	if overTLS {
		return "https"
	}
	return "http"
}

// redir redirects to the same request on subdomain.host, with the port of the Host header.
func redir(scheme string, host string, subdomain string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, statusCode int) {
	if subdomain != "" {
		subdomain += "."
	}
	port := ""
	if _, hostPort, err := net.SplitHostPort(request.Host); err == nil {
		port = ":" + hostPort
	}
	customNetHttp.Redirect(responseWriter, request, scheme+"://"+subdomain+host+port+request.RequestURI, statusCode)
}

// httpsPortSuffix is ":<port>" for the redirections to HTTPS, or "" for 443.
func httpsPortSuffix() string {
	if _, port, err := net.SplitHostPort(httpsAddr); err == nil && port != "443" {
		return ":" + port
	}
	return ""
}

// servePlan is what serving a request needs from the shared settings. What comes from the view of its site (siteView)
// is shared by its plans: nothing writes to it.
type servePlan struct {
	root          string // Content directory of the site
	folder        string // Of the site, in the sites directory: "example.com", or "example.com/shop"
	writable      string // "D"
	path          string // After the rewrites
	rewritten     bool   // The path is the target of a rewrite, not the visitor's
	queryString   string // What the rewrite adds (for CGI)
	indexes       []string
	headers       map[string]string // Those that aren't expressions
	mimeTypes     map[string]string
	preprocessors map[string]string
	precompressed bool // "Z"

	// What the expressions of the site's headers read and need (computeHeaders).
	headerExpressions []headerExpression
	brokenHeader      string
	brokenWhy         string
	vary              []string
	rewriteVary       []string // Also for the answers given before the file
	site              siteMatch
	rewriteMatch      string
	requestPath       string
	backend           string // The URL that answers in the place of the site's folder ("proxy>")
	overTLS           bool
	acmeChallenge     bool
}

// cloneOrNil copies a site map, or returns nil for an empty one.
func cloneOrNil(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	return maps.Clone(values)
}

// siteMatch is the site that serves a request and the names that led to it, each with its placeholder. The site is
// named as in sitesMap; the host, as the request named it or, for an alias, as its target does, "*" included
// (servedName).
type siteMatch struct {
	siteDomain     string // A domain, or the wildcard that took the host ("*.example.com", "*"). {WILDCARD_DOMAIN}
	siteSubdomain  string // "" for the site itself, a name ("api") or a wildcard ("*.api"). {WILDCARD_SUBDOMAIN}
	domain         string // Of the host served. {DOMAIN}
	subdomain      string // The labels before it. {SUBDOMAIN}
	firstDomain    string // As the request named it, if an alias or a wildcard took it; else empty. {FIRST_DOMAIN}
	firstSubdomain string // The labels before it. {FIRST_SUBDOMAIN}
}

// servedName returns name or, when it has a "*", the alias that the request named: a redirection can't go to a "*".
func (site siteMatch) servedName(name string) string {
	if strings.IndexByte(name, '*') == -1 {
		return name
	}
	return joinedSite(site.firstSubdomain, site.firstDomain)
}

// serve returns the plan to serve the request, or nil as resolveRequest. site comes without its siteSubdomain, which is
// looked for here. Callers hold the global read lock.
func serve(overTLS bool, site siteMatch, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, acmeChallenge bool, look *diskLookup) *servePlan {
	wildcardMatch, siteSubdomain := detectWildcards(site.subdomain, site.siteDomain)

	if !wildcardMatch {
		reqMsg(responseWriter, 404)
		return nil
	}
	site.siteSubdomain = siteSubdomain
	if siteLeaving(site.siteDomain, siteSubdomain) { // Being deleted: its folder can go once nothing of it is open
		responseWriter.Header().Set("Retry-After", "2")
		reqMsg(responseWriter, 503)
		return nil
	}

	if !overTLS && site.subdomain != "" && !acmeChallenge && httpsRedirect(site.siteSubdomain+"."+site.siteDomain, responseWriter, request) {
		return nil
	}

	folder, siteKey := changeWildcards(site.siteDomain), site.siteDomain
	if site.subdomain != "" {
		folder += "/" + changeWildcards(site.siteSubdomain)
		siteKey = site.siteSubdomain + "." + site.siteDomain
	}
	root := sitesDir.Get() + folder + "/" + publicDirName
	if acmeChallenge && look.acme.own {
		root = sitesWebroot()
	}

	var chosen chosenPath
	continueServe := false
	if acmeChallenge {
		chosen.path, continueServe = cleanRequestPath(cutAt(request.RequestURI, '?'))
		chosen.requested = chosen.path
	} else {
		chosen, continueServe = choose(overTLS, responseWriter, request, site, root, look)
	}
	if !continueServe {
		return nil
	}

	view := siteViewOf(siteKey)
	return &servePlan{
		root:              root,
		folder:            folder,
		writable:          view.writable,
		path:              chosen.path,
		rewritten:         chosen.rewritten,
		queryString:       chosen.query,
		indexes:           view.indexes,
		headers:           view.headers,
		mimeTypes:         view.mimeTypes,
		preprocessors:     view.preprocessors,
		precompressed:     view.precompressed,
		headerExpressions: view.headerExpressions,
		brokenHeader:      view.brokenHeader,
		brokenWhy:         view.brokenWhy,
		vary:              joinedVary(view.vary, chosen.vary),
		rewriteVary:       chosen.vary,
		site:              site,
		rewriteMatch:      chosen.match,
		backend:           chosen.backend,
		requestPath:       chosen.requested,
		overTLS:           overTLS,
		acmeChallenge:     acmeChallenge,
	}
}

// serve answers with the file of the plan, or runs its preprocessor, without the global lock. Files are opened through
// an os.Root of the site's content folder, so that not even a symbolic link reaches anything outside it.
func (plan *servePlan) serve(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	if plan.backend != "" {
		plan.serveProxy(responseWriter, request)
		return
	}
	rewrittenPath := plan.path
	// Without the Vary of the rewrite's expression, a shared cache would keep for everyone an answer given before the
	// file.
	varyEarly := func() { addVary(responseWriter.Header(), plan.rewriteVary) }
	contentRoot, err := openContent(plan.root)
	if err != nil { // The site is in use (contentUnreadable)
		varyEarly()
		contentUnreadable(responseWriter, plan.root, "/", err)
		return
	}
	defer contentRoot.Close()
	opened := &openedFileFS{root: contentRoot}
	defer opened.close()
	fileInfo, err := opened.open(rootName(rewrittenPath))
	if err != nil && !contentMissing(err) {
		varyEarly()
		contentUnreadable(responseWriter, plan.root, rewrittenPath, err)
		return
	}
	if err != nil || (!fileInfo.IsDir() && strings.HasSuffix(rewrittenPath, "/")) { // "x.php/" names no folder: its extension would be lost
		varyEarly()
		reqMsg(responseWriter, 404)
		return
	}

	if fileInfo.IsDir() {
		trailingSlash := "/"
		if rewrittenPath == trailingSlash || rewrittenPath[len(rewrittenPath)-1] == '/' {
			trailingSlash = ""
		}
		indexFile := " " // Not empty: 404

		for _, indexName := range plan.indexes {
			indexFile = trailingSlash + indexName
			indexInfo, err := opened.open(rootName(rewrittenPath + indexFile))
			if err == nil && !indexInfo.IsDir() {
				rewrittenPath += indexFile
				indexFile = ""
				break
			}
			if err != nil && !contentMissing(err) { // It may be there: the next one can't take its place
				varyEarly()
				contentUnreadable(responseWriter, plan.root, rewrittenPath+indexFile, err)
				return
			}
		}

		if indexFile != "" {
			varyEarly()
			reqMsg(responseWriter, 404)
			return
		}
		// Served as "/docs", the relative links of the index of "/docs/" would lead to the folder above.
		if trailingSlash != "" && !plan.rewritten {
			varyEarly()
			folderRedirect(responseWriter, request, plan.path)
			return
		}
	}

	extension := ext(rewrittenPath)
	// With preprocessors, a name that some file system takes for another one's is never served: the file that opens may
	// be a script, whose source would be sent. That is its short name ("LONGNA~1.PHT", also on a volume of Windows
	// mounted on Linux), one of its streams ("x.php:$DATA"), an extension with characters that are folded or ignored,
	// or a character that stands for a "." (ZFS with normalization=formKC).
	if len(plan.preprocessors) > 0 && (ambiguousScriptName(rewrittenPath, extension) || plan.scriptLookalike(rewrittenPath, extension)) {
		varyEarly()
		reqMsg(responseWriter, 404)
		return
	}
	computed, answer := plan.computeHeaders(responseWriter, request, rewrittenPath) // Before anything is set or run
	if !answer {
		return
	}
	responseHeaders := responseWriter.Header()
	for name, value := range plan.headers { // Only for what is served
		setSiteHeader(responseHeaders, name, value)
	}
	for _, header := range computed {
		setSiteHeader(responseHeaders, header.name, header.value)
	}
	vary := plan.vary
	if plan.acmeChallenge {
		vary = nil
	}

	if preprocessor := plan.preprocessors[extension]; preprocessor != "" && !plan.acmeChallenge { // An ACME challenge is given as it is
		mode, executable, problem := preprocessorParts(preprocessor)
		if problem == "" {
			if info, err := os.Stat(executable); err != nil || info.IsDir() {
				problem = noProgram(executable, err)
			}
		}
		if problem != "" { // Fail closed: never serve the source of a preprocessed file
			if logDueOnceAMinute(plan.root + "|preprocessor|" + extension) {
				slog.Error("Preprocessor unavailable (reported once a minute)", "site", plan.root, "extension", extension, "reason", problem, "preprocessor", strings.TrimLeft(preprocessor, invalidPreprocessorMark))
			}
			siteErrorMsg(responseWriter, 500)
			return
		}
		// On Windows a folder can't be moved while something of it is open: with the file or @ open here while the
		// script runs, every upload of the site would be refused (swapPublicDir).
		opened.close()
		_ = contentRoot.Close()
		dynamic(mode, plan, rewrittenPath, executable, vary, responseWriter, request)
		return
	}

	addVary(responseHeaders, vary)
	if mimeType, found := plan.mimeTypes[extension]; found {
		responseHeaders.Set(contentTypeHeader, mimeType)
	}
	// WFT is apart from WT, which is also how long a CGI may run. The server clears the deadline after each response
	// (HTTP/1), and in HTTP/2 it is the stream's.
	if limit := fileWriteTimeout.Load(); limit > 0 {
		writeWithin(responseWriter, time.Duration(limit))
	}
	if plan.precompressed && plan.servePrecompressed(responseWriter, request, opened, rewrittenPath) {
		return
	}
	file, asked := newFileResponse(responseWriter, request)
	// Go's file server redirects a URL that ends in "/index.html" to its folder: where that wouldn't serve this file,
	// it is served as it is.
	if strings.HasSuffix(request.URL.Path, "/index.html") && (plan.rewritten || !plan.folderServesIndexHTML(opened.root, rewrittenPath)) {
		if info, err := opened.file.Stat(); err == nil {
			customNetHttp.ServeContent(file, asked, info.Name(), info.ModTime(), opened.file)
			file.end(plan.root, rewrittenPath)
			return
		}
	}
	customNetHttp.ServeFileFS(file, asked, opened, rootName(rewrittenPath))
	file.end(plan.root, rewrittenPath)
}

// fileResponse is the response of a file, written by Go's code once the headers of its site are set. A 412 or a 416
// goes out without those about keeping and decoding a body (withoutBodyHeaders): a cache could keep it in the place of
// the file.
//
// Go's code doesn't look at how its copy of the file ends. So the headers wait for the first piece: if it can't be
// read, the answer is a 503. What fails after it is cut, so that the visitor and the caches see it, and logged (end).
type fileResponse struct {
	customNetHttp.ResponseWriter
	headOnly bool
	waiting  int           // The status, while the headers wait; or 0
	failure  error         // Why the file couldn't be read whole
	system   io.ReaderFrom // The server, where the system copies a file by itself (sendfile)
}

// newFileResponse returns the response of a file, and the request for Go's code: for a HEAD, that of a GET, so that
// both have the same answer.
//
// The system copies a file by itself over HTTP/1 without TLS. Not on Windows: a copy that fails there doesn't say how
// far it went, nor so whether the file was to blame.
func newFileResponse(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) (*fileResponse, *customNetHttp.Request) {
	file := &fileResponse{ResponseWriter: responseWriter, headOnly: request.Method == customNetHttp.MethodHead}
	if request.TLS == nil && runtime.GOOS != "windows" {
		file.system, _ = responseWriter.(io.ReaderFrom)
	}
	if file.headOnly {
		asked := *request
		asked.Method = customNetHttp.MethodGet
		request = &asked
	}
	return file, request
}

func (response *fileResponse) WriteHeader(status int) {
	if status == customNetHttp.StatusOK || status == customNetHttp.StatusPartialContent {
		response.waiting = status
		return
	}
	if status >= 400 {
		withoutBodyHeaders(response.Header())
	}
	response.ResponseWriter.WriteHeader(status)
}

func (response *fileResponse) begin() {
	if status := response.waiting; status != 0 {
		response.waiting = 0
		response.ResponseWriter.WriteHeader(status)
	}
}

func (response *fileResponse) Write(piece []byte) (int, error) {
	response.begin()
	return response.ResponseWriter.Write(piece)
}

type filePiece [32 << 10]byte

var filePieces = sync.Pool{New: func() any { return new(filePiece) }}

// ReadFrom sends what the request asks for of the file, which Go's code hands over limited to it. Only an error of
// reading is a failure of the file: a visitor that goes away is none.
func (response *fileResponse) ReadFrom(content io.Reader) (int64, error) {
	part, limited := content.(*io.LimitedReader)
	if !limited {
		return io.Copy(struct{ io.Writer }{response}, content)
	}
	_, isFile := part.R.(*os.File)
	bySystem := isFile && response.system != nil && response.Header().Get("Content-Length") != "" // Without it, a cut has to be made (end)
	piece := filePieces.Get().(*filePiece)
	defer filePieces.Put(piece)
	sent := int64(0)
	for part.N > 0 && response.failure == nil {
		size, readErr := io.ReadFull(part, piece[:])
		response.failure = fileFailure(part, readErr)
		if response.waiting != 0 && (response.failure != nil || response.headOnly) {
			break // A 503, or the headers of a HEAD (end)
		}
		written, err := response.Write(piece[:size])
		sent += int64(written)
		if err != nil {
			return sent, err
		}
		if bySystem && part.N > 0 && response.failure == nil {
			copied, err := response.system.ReadFrom(part)
			if part.N > 0 { // The next byte says whether the file can't be read, or its visitor doesn't read
				_, readErr := part.Read(piece[:1])
				response.failure = fileFailure(part, readErr)
			}
			return sent + copied, err
		}
	}
	return sent, response.failure
}

// errFileShorter is for a file written again in its place, shorter, while it is sent.
var errFileShorter = errors.New("the file is shorter than when it was opened")

// fileFailure is why a part of a file couldn't be read whole, or nil; err is that of reading it.
func fileFailure(part *io.LimitedReader, err error) error {
	switch {
	case err != io.EOF && err != io.ErrUnexpectedEOF:
		return err
	case part.N > 0:
		return errFileShorter
	}
	return nil
}

// unread reports whether the file couldn't be read, with nothing sent yet.
func (response *fileResponse) unread() bool {
	return response.failure != nil && response.waiting != 0
}

// end ends the answer, once Go's code is done with the file.
func (response *fileResponse) end(root string, path string) {
	if response.failure == nil {
		response.begin() // A HEAD, or an empty file
		return
	}
	if response.unread() {
		response.Header().Del("Accept-Ranges")
		response.Header().Del("Content-Range")
		contentUnreadable(response.ResponseWriter, root, path, response.failure)
		return
	}
	if reason := unreadableReason(response.failure); logDueOnceAMinute(root + "|cut|" + reason) {
		slog.Error("File of a site that couldn't be read to its end: its answer was cut (reported once a minute)", "site", root, "path", path, "reason", reason)
	}
	// Its visitor sees it cut; over HTTP/2 the other answers of the connection go on.
	_ = customNetHttp.NewResponseController(response.ResponseWriter).Flush()
	panic(customNetHttp.ErrAbortHandler)
}

// Unwrap is for ResponseController.
func (response *fileResponse) Unwrap() customNetHttp.ResponseWriter {
	return response.ResponseWriter
}

// folderServesIndexHTML reports whether the folder of filePath ("/a/index.html") serves its index.html, as an index of
// the site with none before it there.
func (plan *servePlan) folderServesIndexHTML(root *os.Root, filePath string) bool {
	folder := strings.TrimSuffix(filePath, "index.html")
	for _, index := range plan.indexes {
		if index == "index.html" {
			return true
		}
		if info, err := root.Stat(rootName(folder + index)); err == nil && !info.IsDir() {
			return false
		}
	}
	return false
}

// folderRedirect redirects a folder named without its final "/" to the same path with it: with 308 but for GET and
// HEAD, to keep the method and the body. cleanPath starts with a single "/", never "//host".
func folderRedirect(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, cleanPath string) {
	segments := strings.Split(cleanPath, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	target := strings.Join(segments, "/") + "/"
	if _, query, hasQuery := strings.Cut(request.RequestURI, "?"); hasQuery {
		target += "?" + query
	}
	code := 301
	if request.Method != customNetHttp.MethodGet && request.Method != customNetHttp.MethodHead {
		code = 308
	}
	customNetHttp.Redirect(responseWriter, request, target, code)
}

// ambiguousScriptName reports whether a path could be another file's on some file system: a segment with "~" and a
// digit (a short name) or ":" (a stream), or an extension outside ASCII.
func ambiguousScriptName(filePath string, extension string) bool {
	for i := 0; i < len(extension); i++ {
		if extension[i] >= 0x80 {
			return true
		}
	}
	for i := 0; i < len(filePath); i++ {
		if filePath[i] == ':' || filePath[i] == '~' && i+1 < len(filePath) && filePath[i+1] >= '0' && filePath[i+1] <= '9' {
			return true
		}
	}
	return false
}

// scriptLookalike reports whether a path looks like that of a script of the site, with another extension.
func (plan *servePlan) scriptLookalike(filePath string, extension string) bool {
	alike := ext(lookalikeKey(filePath[strings.LastIndexByte(filePath, '/')+1:]))
	return alike != extension && plan.preprocessors[alike] != ""
}

// openedFileFS gives ServeFileFS the file already opened, instead of opening it again.
type openedFileFS struct {
	root *os.Root
	name string
	file *os.File
}

// notServedTypes aren't content: reading one waits, or takes what was meant for another program.
const notServedTypes = fs.ModeNamedPipe | fs.ModeSocket | fs.ModeDevice | fs.ModeCharDevice

// openSiteFile opens name through the Root of a site, without waiting for the writer of a FIFO (siteOpenFlags). One of
// notServedTypes is as a name that isn't there. That is looked at once it is open, so that its path is walked only
// once.
func openSiteFile(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	file, err := notHeldUp(func() (*os.File, error) { return root.OpenFile(name, siteOpenFlags, 0) })
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && info.Mode()&notServedTypes != 0 {
		err = fs.ErrNotExist
	}
	if err != nil {
		file.Close() // #nosec G104 -- it is discarded: the error that matters is the one returned
		return nil, nil, err
	}
	return file, info, nil
}

// openContent opens the @ of a site.
func openContent(root string) (*os.Root, error) {
	return notHeldUp(func() (*os.Root, error) { return os.OpenRoot(root) })
}

// contentMissing reports whether err, that of opening a name of a site, says that the site has no such content: nothing
// there, an impossible name, or what is never served. Any other error (permissions, no descriptors left, a disk that
// fails) says nothing of what the site has.
func contentMissing(err error) bool {
	var number syscall.Errno
	if !errors.As(err, &number) {
		return true // Go's, for a link that leads outside, or openSiteFile's
	}
	for _, missing := range missingContentErrors {
		if number == missing {
			return true
		}
	}
	return false
}

// contentUnreadable answers 503, and logs why, when a file may be there but can't be read: caches would keep a 404, and
// search engines drop the page. So is answered a site whose @ can't be opened, whatever the error: it is in use until
// checkSites deactivates it.
func contentUnreadable(responseWriter customNetHttp.ResponseWriter, root string, path string, err error) {
	if reason := unreadableReason(err); logDueOnceAMinute(root + "|unreadable|" + reason) {
		slog.Error("File or folder of a site that can't be read: 503 (reported once a minute)", "site", root, "path", path, "reason", reason)
	}
	if errors.Is(err, fs.ErrPermission) {
		giveUnreadable(root)
	}
	responseWriter.Header().Set("Retry-After", "2")
	siteErrorMsg(responseWriter, 503)
}

// unreadableReason is what the system says, without the name of the file.
func unreadableReason(err error) string {
	var number syscall.Errno
	if errors.As(err, &number) {
		return number.Error()
	}
	return err.Error()
}

// open opens name and keeps it, in the place of the one kept before.
func (opened *openedFileFS) open(name string) (fs.FileInfo, error) {
	opened.close()
	file, info, err := openSiteFile(opened.root, name)
	if err != nil {
		return nil, err
	}
	opened.name, opened.file = name, file
	return info, nil
}

// Open hands over the kept file once: whoever opens it closes it.
func (opened *openedFileFS) Open(name string) (fs.File, error) {
	if file := opened.file; file != nil && name == opened.name {
		opened.file = nil
		return file, nil
	}
	file, _, err := openSiteFile(opened.root, name)
	if err != nil {
		return nil, err
	}
	return file, nil
}

func (opened *openedFileFS) close() {
	if opened.file != nil {
		opened.file.Close() // #nosec G104 -- read-only file
		opened.file = nil
	}
}

// rootName turns a clean request path ("/a/b") into a name of an os.Root ("a/b", or "." for "/").
func rootName(requestPath string) string {
	if name := strings.Trim(requestPath, "/"); name != "" {
		return name
	}
	return "."
}

func onlyDigits(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return text != ""
}

// headerValueAllowed says whether a header value has no control characters but the tab.
func headerValueAllowed(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// foldRewrites is set where file names ignore case: the rewrites of "/private/" must take "/PRIVATE/x" too, which opens
// the same file. What else a disk takes for the same is asked of it (rewriteLookalikes).
var foldRewrites = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// rewriteKey looks key up among the rewrites of a site: as written or else in folded, what rewriteFolds returns.
func rewriteKey(rewrites map[string]string, folded map[string]string, key string) (string, bool) {
	if _, found := rewrites[key]; found || folded == nil {
		return key, found
	}
	match, found := folded[foldKey(key)]
	return match, found
}

// rewriteFolds returns the rewrites of a site by foldKey, or nil where names don't fold. Callers hold the global lock.
func rewriteFolds(domain string, subdomain string) map[string]string {
	if foldRewrites || sitesDirFolds.Load() {
		return foldedRewritesOf(domain, subdomain)
	}
	return nil
}

// rewrite finds the rewrite of a decoded, clean request path: the path itself, then the folder named without its final
// "/" ("/private" would serve the index of "/private/"), then each folder that contains it, longest first. It returns
// the target and the key that matched. Callers hold the global lock.
//
// Where names fold, the path is folded once, and each folder is looked up as its start: no character folds to "/".
// Folding each folder by itself would make thousands of texts for a long path, with the lock held; it is done only if
// both don't have as many "/", which shouldn't happen.
func rewrite(requestURI string, domain string, subdomain string) (string, string) {
	rewrites := sitesMap[domain][subdomain]
	if len(rewrites) == 0 {
		return "", ""
	}
	if target, found := rewrites[requestURI]; found {
		return target, requestURI
	}
	folded := rewriteFolds(domain, subdomain)
	foldedPath := ""
	if folded != nil {
		foldedPath = foldKey(requestURI)
		if key, found := folded[foldedPath]; found {
			return rewrites[key], key
		}
	}
	if requestURI == "/" {
		return "", ""
	}
	if !strings.HasSuffix(requestURI, "/") {
		withSlash := requestURI + "/"
		if _, found := rewrites[withSlash]; found {
			return rewrites[withSlash], withSlash
		}
		if folded != nil {
			if key, found := folded[foldedPath+"/"]; found {
				return rewrites[key], key
			}
		}
	}
	path := requestURI // Each folder is its beginning: no text is made for it
	if folded != nil && strings.Count(foldedPath, "/") != strings.Count(path, "/") {
		for rest := path[1:]; ; { // Each folder folded by itself
			slash := strings.LastIndexByte(rest, '/')
			if slash == -1 {
				break
			}
			if key, found := rewriteKey(rewrites, folded, path[:slash+2]); found {
				return rewrites[key], key
			}
			rest = rest[:slash]
		}
	} else {
		rest, foldedRest := path[1:], ""
		if folded != nil {
			foldedRest = foldedPath[1:]
		}
		for {
			slash := strings.LastIndexByte(rest, '/')
			if slash == -1 {
				break
			}
			folder := path[:slash+2]
			if target, found := rewrites[folder]; found {
				return target, folder
			}
			if folded != nil {
				foldedSlash := strings.LastIndexByte(foldedRest, '/')
				if key, found := folded[foldedPath[:foldedSlash+2]]; found {
					return rewrites[key], key
				}
				foldedRest = foldedRest[:foldedSlash]
			}
			rest = rest[:slash]
		}
	}
	if key, found := rewriteKey(rewrites, folded, "/"); found {
		return rewrites[key], key
	}
	return "", ""
}

// redirectHostStarters can't start the host of a redirection: a browser skips "/" and "\" after the scheme, and "?" and
// "#" leave it empty.
const redirectHostStarters = `/\?#`

// rewriteRedirect answers with a 302 to what rewriteURL gives.
func rewriteRedirect(secure bool, target string, query string, fragment string, site string, source string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	if address, ok := rewriteURL(secure, target, query, fragment, site, source, responseWriter, request); ok {
		customNetHttp.Redirect(responseWriter, request, address, 302)
	}
}

// rewriteURL is the exact target of a redirection or of a proxy, or, if it is a host alone, it followed by the original
// URI. target is the host and the path; query and fragment come with their "?" and "#". site and source name the
// rewrite in the log. It returns false once it has answered 500, when the host isn't one.
func rewriteURL(secure bool, target string, query string, fragment string, site string, source string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) (string, bool) {
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	// A placeholder gave nothing, or a browser would skip the start and take what follows for the host
	if target == "" || strings.IndexByte(redirectHostStarters, target[0]) != -1 {
		// With the request's host in the key, each one would write a line
		if logDueOnceAMinute("redirect|" + site + "|" + source) {
			slog.Warn("Rewrite without a host when responding: 500 (reported once a minute)", "site", site, "source", source)
		}
		reqMsg(responseWriter, 500)
		return "", false
	}
	// "https://{SUBDOMAIN}.example.com/" in the site's root gives "https://.example.com/", where no browser goes.
	if redirectHostMalformed(target) {
		if logDueOnceAMinute("redirect|" + site + "|" + source) {
			slog.Warn(`Rewrite whose host would start with a "." or have ".." when responding (a value before a "." gave nothing): 500 (reported once a minute)`, "site", site, "source", source)
		}
		reqMsg(responseWriter, 500)
		return "", false
	}
	// As the target is written: values are encoded, so these characters are of a text. "https://example.com?" +
	// QUERY('q') isn't a host alone, even when q gives nothing.
	if strings.IndexByte(target, '/') == -1 && query == "" && fragment == "" {
		return scheme + target + request.RequestURI, true
	}
	if query != "?" { // Alone, it only says that the target isn't a host alone
		target += query
	}
	return scheme + target + fragment, true
}

// redirectHostMalformed reports whether the host name of a target is empty, starts with a "." or has "..". An IPv6
// address between brackets isn't a name, and a final "." is allowed.
func redirectHostMalformed(target string) bool {
	host := target
	if end := strings.IndexAny(host, "/?#"); end != -1 {
		host = host[:end]
	}
	if at := strings.LastIndexByte(host, '@'); at != -1 {
		host = host[at+1:]
	}
	if strings.HasPrefix(host, "[") {
		return false
	}
	name, _, _ := strings.Cut(host, ":")
	return name == "" || name[0] == '.' || strings.Contains(name, "..")
}

// splitFragment cuts a target at its first "#", which the fragment keeps. Values are encoded: only a text has one.
func splitFragment(target string) (string, string) {
	if at := strings.IndexByte(target, '#'); at != -1 {
		return target[:at], target[at:]
	}
	return target, ""
}

// splitQuery cuts a target without its fragment at its first "?", which the query keeps, also with nothing after it.
func splitQuery(target string) (string, string) {
	if at := strings.IndexByte(target, '?'); at != -1 {
		return target[:at], target[at:]
	}
	return target, ""
}

// chosenPath is what choose found: the path to serve and the query a rewrite adds, the rewrite key that matched, the
// decoded, clean path the request named, and the headers that the expression of the rewrite read (Vary).
type chosenPath struct {
	path      string
	query     string
	rewritten bool
	match     string
	requested string
	backend   string
	vary      []string
}

// choose returns the path to serve, and whether to go on: false once it has answered, or if the disk has to say first
// which rewrite is for what the path opens in root, the content folder of the site (look). Callers hold the global read
// lock.
func choose(overTLS bool, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, site siteMatch, root string, look *diskLookup) (chosenPath, bool) {
	rawPath := cutAt(request.RequestURI, '?')
	pathWithoutQuery, isFile := cleanRequestPath(rawPath)
	if !isFile { // It names no file, but a backend may take it
		var ok bool
		if pathWithoutQuery, ok = decodedRequestPath(rawPath, false); !ok {
			reqMsg(responseWriter, 404) // Whether the file exists or not
			return chosenPath{}, false
		}
	}
	rewriteResult, matchedRewrite := rewrite(pathWithoutQuery, site.siteDomain, site.siteSubdomain)
	if !isFile && !isProxy(rewriteResult) {
		reqMsg(responseWriter, 404)
		return chosenPath{}, false
	}
	if !isFile {
		// The disk has nothing to say of it
	} else if alike := rewriteLookalikes(pathWithoutQuery, matchedRewrite, site.siteDomain, site.siteSubdomain); len(alike) > 0 {
		if look.lookalikes.root != root { // Not asked yet, or the host is of another site since then
			look.lookalikes = lookalikeLookup{root: root, rewrites: alike}
			return chosenPath{}, false
		}
		if source := look.lookalikes.first(alike); source != "" {
			rewriteResult, matchedRewrite = sitesMap[site.siteDomain][site.siteSubdomain][source], source
		}
	}
	if rewriteResult == "" {
		return chosenPath{path: pathWithoutQuery, requested: pathWithoutQuery}, true
	}
	var vary []string
	rewriteResult, proxied := strings.CutPrefix(rewriteResult, "P")
	if proxied && coveredSpelledOtherwise(pathWithoutQuery, matchedRewrite, request, site) {
		reqMsg(responseWriter, 404)
		return chosenPath{}, false
	}
	if source, isExpression := strings.CutPrefix(rewriteResult, "X"); isExpression {
		read := &expressionRequest{request: request, site: site, rewriteMatch: matchedRewrite, requestPath: pathWithoutQuery, overTLS: overTLS}
		var answered bool
		if rewriteResult, vary, answered = expressionTarget(responseWriter, read, source, proxied); answered {
			return chosenPath{}, false
		}
		if rewriteResult == "" { // No rewrite for this request
			if !isFile {
				reqMsg(responseWriter, 404)
				return chosenPath{}, false
			}
			return chosenPath{path: pathWithoutQuery, requested: pathWithoutQuery, vary: vary}, true
		}
	} else if problem := textTargetProblem(rewriteResult); problem != "" { // Refused when added and read: checked again
		siteName := joinedSite(site.siteSubdomain, site.siteDomain)
		if logDueOnceAMinute(siteName + "|rewrite|" + matchedRewrite) {
			slog.Error("Rewrite whose target can't be answered: 500 (reported once a minute)", "site", siteName, "source", matchedRewrite, "reason", problem)
		}
		reqMsg(responseWriter, 500)
		return chosenPath{}, false
	} else {
		var hostKept bool
		if rewriteResult, hostKept = shortcutWordsChecked(request, rewriteResult, site, matchedRewrite, pathWithoutQuery); !hostKept {
			// A keyword after the client's labels gave nothing ({FIRST_DOMAIN} without an alias).
			siteName := joinedSite(site.siteSubdomain, site.siteDomain)
			if logDueOnceAMinute(siteName + "|rewrite|" + matchedRewrite) {
				slog.Error("Rewrite whose host would end with labels that the client chose: 500 (reported once a minute)", "site", siteName, "source", matchedRewrite, "reason", "a keyword after {SUBDOMAIN} or {FIRST_SUBDOMAIN} gave nothing for the request")
			}
			reqMsg(responseWriter, 500)
			return chosenPath{}, false
		}
	}
	// A "?" in the fragment ("#tab?x=1") is no query
	rewriteResult, fragment := splitFragment(rewriteResult)
	rewriteResult, query := splitQuery(rewriteResult)
	switch rewriteResult[0] {
	case 'H', 'S':
		if !isFile && !proxied {
			reqMsg(responseWriter, 404)
			return chosenPath{}, false
		}
		siteName := joinedSite(site.siteSubdomain, site.siteDomain)
		if !proxied {
			addVary(responseWriter.Header(), vary)
			rewriteRedirect(rewriteResult[0] == 'S', rewriteResult[1:], query, fragment, siteName, matchedRewrite, responseWriter, request)
			return chosenPath{}, false
		}
		// The backend gets no fragment, and the parameters of the target win, as in a script
		_, sent, _ := strings.Cut(request.RequestURI, "?")
		sent = strings.ReplaceAll(sent, "#", "%23") // As writeQueryAsSent writes it
		if own, both := strings.CutSuffix(query, "&"+sent); both && sent != "" {
			query = own
			if kept := clientParameters(sent, own[1:]); kept != "" {
				query += "&" + kept
			}
		}
		backend, ok := rewriteURL(rewriteResult[0] == 'S', rewriteResult[1:], query, "", siteName, matchedRewrite, responseWriter, request)
		if !ok {
			return chosenPath{}, false
		}
		if strings.Contains(strings.ToLower(rawPath), "%2f") && !strings.HasSuffix(backend, request.RequestURI) {
			reqMsg(responseWriter, 404) // Without its source, "%2F" would reach the backend as "/"
			return chosenPath{}, false
		}
		return chosenPath{backend: backend, requested: pathWithoutQuery, match: matchedRewrite, vary: vary}, true
	case 'N':
		rewriteResult = rewriteResult[1:]
	}
	if !isFile {
		reqMsg(responseWriter, 404)
		return chosenPath{}, false
	}
	if rewriteResult == "" { // Its placeholders gave nothing
		rewriteResult = "/"
	}
	// Placeholders may have produced ".." or "\\"
	cleanPath, ok := cleanRequestPath(rewriteResult)
	if !ok {
		addVary(responseWriter.Header(), vary)
		reqMsg(responseWriter, 404)
		return chosenPath{}, false
	}
	return chosenPath{path: cleanPath, query: strings.TrimPrefix(query, "?"), rewritten: true, match: matchedRewrite, requested: pathWithoutQuery, vary: vary}, true
}

// shortcutWordsChecked replaces the placeholders of a rewrite target, as stored ("N<path>", or "H" or "S" and the host
// for http:// or https://). requestPath is the decoded, clean path that matched the key rewriteMatch. Unknown
// placeholders give nothing.
//
// It also reports whether the host of a redirection, with the values of this request, keeps the rule of the client's
// labels (textTargetProblem): a keyword after them may give nothing.
func shortcutWordsChecked(request *customNetHttp.Request, input string, site siteMatch, rewriteMatch string, requestPath string) (string, bool) {
	writer := newTargetWriter(request, input != "" && (input[0] == 'H' || input[0] == 'S'))
	remaining := input
	labels, hostKept := 0, true // labels: 1 right after labels that the client may choose, 2 after them and a "."
	text := func(literal string) {
		if writer.position == targetInHost {
			var ok bool
			if labels, ok = hostAfterLabels(labels, literal); !ok {
				hostKept = false
			}
		}
		writer.text(literal)
	}
	for {
		// The first "}" after the "{", as unknownPlaceholder reads it: one before it ("/a}b/{DOMAIN}") is text.
		openBraceIdx := strings.IndexByte(remaining, '{')
		if openBraceIdx == -1 {
			break
		}
		closeBraceIdx := strings.IndexByte(remaining[openBraceIdx:], '}')
		if closeBraceIdx == -1 {
			break
		}
		closeBraceIdx += openBraceIdx
		text(remaining[:openBraceIdx])
		placeholder := remaining[openBraceIdx+1 : closeBraceIdx]
		remaining = remaining[closeBraceIdx+1:]
		replacer, placeholderExists := shortcutWordReplacers[placeholder]
		if !placeholderExists {
			continue
		}
		value := replacer(request, site, rewriteMatch, requestPath)
		if writer.position == targetInHost && value != "" { // One that gives nothing changes nothing
			if class, _ := expr.ClassOf(placeholder); class == expr.Labels {
				labels = 1
			} else {
				if labels == 1 { // It would start another name with them
					hostKept = false
				}
				labels = 0
			}
		}
		writer.value(placeholder, value)
	}
	text(remaining)
	if labels != 0 {
		hostKept = false
	}
	return writer.finish(), hostKept
}

// labelsBeforeAnAliasKeyword reports whether the host of a redirection, as stored, has the client's labels, a "." and a
// keyword that gives nothing without an alias or a wildcard domain: those requests get 500 (shortcutWordsChecked).
// Turbo only warns of it, as through an alias it is right.
func labelsBeforeAnAliasKeyword(target string) bool {
	if target == "" || target[0] != 'H' && target[0] != 'S' {
		return false
	}
	host := target[1:]
	if end := strings.IndexAny(host, "/?#"); end != -1 {
		host = host[:end]
	}
	for _, labels := range []string{"{SUBDOMAIN}.", "{FIRST_SUBDOMAIN}."} {
		for _, keyword := range []string{"{FIRST_DOMAIN}", "{FIRST_SITE}"} {
			if strings.Contains(host, labels+keyword) {
				return true
			}
		}
	}
	return false
}

// textTargetProblem says why a target written as a text, as stored, can't be answered, or "". The host of a redirection
// only gets keywords of the names of the site and its wildcards: with one of what the client sends ({FILE}…), the
// client would choose where the visitors go. {SUBDOMAIN} and {FIRST_SUBDOMAIN}, which a wildcard lets the client choose
// ("evil.example" of evil.example.mysite.com), only start the host, with a "." and the rest of it after them.
// {TURBO_CURRENT_DIR} would put a folder of the server in a URL. Unknown keywords are unknownPlaceholder's.
func textTargetProblem(target string) string {
	if target == "" {
		return ""
	}
	inHost := target[0] == 'H' || target[0] == 'S'
	labels := 0 // As in shortcutWordsChecked
	text := func(literal string) bool {
		if !inHost {
			return true
		}
		var ok bool
		if labels, ok = hostAfterLabels(labels, literal); !ok {
			return false
		}
		inHost = !strings.ContainsAny(literal, "/?#") // As targetWriter moves
		return true
	}
	remaining := target[1:]
	for { // As shortcutWordsChecked reads it
		open := strings.IndexByte(remaining, '{')
		if open == -1 {
			break
		}
		closing := strings.IndexByte(remaining[open:], '}')
		if closing == -1 {
			break
		}
		closing += open
		if !text(remaining[:open]) {
			return textTargetLabelsAtTheEnd
		}
		name := remaining[open+1 : closing]
		remaining = remaining[closing+1:]
		if name == currentDirPlaceholder {
			return "{" + currentDirPlaceholder + "} can't be in a rewrite: it would put a folder of the server in a URL"
		}
		if _, known := shortcutWordReplacers[name]; !known || !inHost {
			continue
		}
		if name == "REWRITE" { // It starts with "/": encoded in the host, it gives no URL
			return textTargetRewriteInTheHost
		}
		switch class, _ := expr.ClassOf(name); class {
		case expr.Labels:
			labels = 1
		case expr.Config, expr.Host:
			if labels == 1 { // "{SUBDOMAIN}{DOMAIN}": they would start another name
				return textTargetLabelsAtTheEnd
			}
			labels = 0
		default:
			return "The host of a redirection can't have {" + name + "}: the client chooses it"
		}
	}
	if !text(remaining) || inHost && labels != 0 {
		return textTargetLabelsAtTheEnd
	}
	return ""
}

// labelsBeforeOneLabel reports whether the host of a redirection, as stored, ends with the client's labels, a "." and
// one label ("{SUBDOMAIN}.com"): under a wildcard, the visitor chooses the whole domain. Turbo only warns of it: a site
// may want it, with a suffix of its own.
func labelsBeforeOneLabel(target string) bool {
	if target == "" || target[0] != 'H' && target[0] != 'S' {
		return false
	}
	host := target[1:]
	if end := strings.IndexAny(host, "/?#"); end != -1 {
		host = host[:end]
	}
	for _, keyword := range []string{"{SUBDOMAIN}", "{FIRST_SUBDOMAIN}"} {
		at := strings.Index(host, keyword)
		if at == -1 {
			continue
		}
		rest, hasDot := strings.CutPrefix(host[at+len(keyword):], ".")
		rest, _, _ = strings.Cut(rest, ":")
		rest = strings.TrimSuffix(rest, ".")
		if hasDot && rest != "" && !strings.ContainsAny(rest, ".{") {
			return true
		}
	}
	return false
}

// textTargetValueJoins reports whether a target written as a text, as stored, may have "//" or ".." where a keyword
// gives nothing: "/{EXT}/x" is "//x" for a request without an extension. Turbo only warns of it.
// Program.ValueMayJoinTexts is for an expression.
func textTargetValueJoins(target string) bool {
	if target == "" {
		return false
	}
	var before byte // The last character of the last text, while only keywords that may give nothing follow
	joins := func(literal string) bool {
		if literal == "" {
			return false
		}
		joined := (before == '/' || before == '.') && literal[0] == before
		before = literal[len(literal)-1]
		return joined
	}
	remaining := target[1:]
	for { // As shortcutWordsChecked reads it
		open := strings.IndexByte(remaining, '{')
		if open == -1 {
			break
		}
		closing := strings.IndexByte(remaining[open:], '}')
		if closing == -1 {
			break
		}
		closing += open
		if joins(remaining[:open]) {
			return true
		}
		switch remaining[open+1 : closing] { // Those that always give something
		case "DOMAIN", "SITE", "WILDCARD_DOMAIN", "WILDCARD_SITE", "REWRITE", "FIRST_REQUEST":
			before = 0
		}
		remaining = remaining[closing+1:]
	}
	return joins(remaining)
}

const valueJoinsTextsWarning = `Rewrite whose target has, between a "/" and a "/" (or a "." and a "."), only values that may give nothing for a request (EXT, FILE, a parameter…): for such a request the two meet as "//" or "..". A path of the site is cleaned as a request's (a ".." segment answers 404), a redirection keeps its path as it is, and one whose host is left so answers 500`

const textTargetLabelsAtTheEnd = "{SUBDOMAIN} and {FIRST_SUBDOMAIN}, which a wildcard lets the client choose, can't end the host of a redirection: write a \".\" and the rest of the host after them"

const textTargetRewriteInTheHost = `{REWRITE} starts with "/": it can't be in the host of a redirection; write the host alone (the path asked for is added) or the path after it`

// targetPosition is where the next piece of a rewrite's target goes.
type targetPosition uint8

const (
	targetInHost targetPosition = iota
	targetInPath
	targetInQuery
	targetInFragment
)

// targetWriter writes the target of a rewrite: its texts as they are, and its values encoded for where they go, so that
// none changes the shape of the URL. A "/" of a text goes from the host to the path, a "?" to the query, and a "#" to
// the fragment, which nothing leaves (RFC 3986). The target starts with its mode: "N", "H" or "S"
// (shortcutWordsChecked).
type targetWriter struct {
	request     *customNetHttp.Request
	result      strings.Builder
	position    targetPosition
	redirection bool
	addQuery    bool // For REWRITE_COMPLEMENT in the path of a redirection
	// For one in the fragment: "/legacy/a/b?x=1" to "#{REWRITE_COMPLEMENT}" is "#a/b?x=1"
	addQueryToFragment bool
}

func newTargetWriter(request *customNetHttp.Request, redirection bool) *targetWriter {
	writer := &targetWriter{request: request, position: targetInPath, redirection: redirection}
	if redirection {
		writer.position = targetInHost
	}
	return writer
}

func (writer *targetWriter) text(literal string) {
	for _, char := range literal {
		switch {
		case writer.position == targetInFragment:
		case char == '#':
			writer.position = targetInFragment
		case char == '/' && writer.position == targetInHost:
			writer.position = targetInPath
		case char == '?' && writer.position != targetInQuery:
			writer.position = targetInQuery
		}
		writer.result.WriteRune(char)
	}
}

// value writes the value of the placeholder name, encoded: in the host, so that "/", "?" or "@" can't change the URL;
// in the path and in the fragment, by segments, keeping "/"; in the query, as one value.
func (writer *targetWriter) value(name string, value string) {
	switch writer.position {
	case targetInHost:
		if ip := net.ParseIP(value); ip != nil && strings.IndexByte(value, ':') != -1 { // {DOMAIN}, where the site * serves an IP address
			writer.result.WriteString("[" + value + "]")
			return
		}
		writer.result.WriteString(url.QueryEscape(value))
	case targetInPath:
		if name == "REWRITE_COMPLEMENT" {
			value, _ = writer.complementParts(value)
			writer.addQuery = writer.redirection // An internal target already gets that query
		}
		writePathSegments(&writer.result, value)
	case targetInFragment:
		// A page may read its fragment as a path ("#/a/b?x=1").
		if name == "REWRITE_COMPLEMENT" {
			value, _ = writer.complementParts(value)
			writer.addQueryToFragment = writer.redirection // An internal target is served without its fragment
		}
		writePathSegments(&writer.result, value)
	default:
		writer.result.WriteString(url.QueryEscape(value))
	}
}

// complementParts cuts the value of REWRITE_COMPLEMENT into its path and the request's query at its end, with its "?"
// (or ""). A "?" before it comes from the decoded path (%3F). An expression may have changed the capitals of the query,
// which goes on as the request sent it.
func (writer *targetWriter) complementParts(value string) (string, string) {
	if queryStart := strings.IndexByte(writer.request.RequestURI, '?'); queryStart != -1 {
		if query := writer.request.RequestURI[queryStart:]; len(value) >= len(query) && strings.EqualFold(value[len(value)-len(query):], query) {
			return value[:len(value)-len(query)], query
		}
	}
	return value, ""
}

// writePathSegments writes value encoded, keeping its "/".
func writePathSegments(result *strings.Builder, value string) {
	for {
		end := strings.IndexByte(value, '/')
		if end == -1 {
			result.WriteString(url.PathEscape(value))
			return
		}
		result.WriteString(url.PathEscape(value[:end]))
		result.WriteByte('/')
		value = value[end+1:]
	}
}

// writeQueryAsSent writes a query as the request sent it, but for its control characters, and its "#": a request has no
// fragment, and one would cut there what the target adds.
func writeQueryAsSent(result *strings.Builder, query string) {
	for i := 0; i < len(query); i++ {
		if c := query[i]; c < 0x20 || c == 0x7f || c == '#' {
			fmt.Fprintf(result, "%%%02X", c)
		} else {
			result.WriteByte(c)
		}
	}
}

// encoded writes, outside the host, what urlencode made: it can't change the shape of the URL, and as a value it would
// be encoded again.
func (writer *targetWriter) encoded(text string) {
	writer.result.WriteString(text)
}

// finish returns the target, with the request's query where a REWRITE_COMPLEMENT asked for it: before the fragment, or
// at its end.
func (writer *targetWriter) finish() string {
	_, query, hasQuery := strings.Cut(writer.request.RequestURI, "?")
	if !writer.addQuery && !writer.addQueryToFragment || !hasQuery || query == "" {
		return writer.result.String()
	}
	target, fragment := splitFragment(writer.result.String())
	var placed strings.Builder
	placed.Grow(len(target) + 2*len(query) + len(fragment) + 2)
	placed.WriteString(target)
	if writer.addQuery {
		placed.WriteByte(querySeparator(target))
		writeQueryAsSent(&placed, query)
	}
	placed.WriteString(fragment)
	if writer.addQueryToFragment {
		placed.WriteByte(querySeparator(fragment))
		writeQueryAsSent(&placed, query)
	}
	return placed.String()
}

// querySeparator is what goes before a query added to text.
func querySeparator(text string) byte {
	if strings.IndexByte(text, '?') == -1 {
		return '?'
	}
	return '&'
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// sortedKeyUnion returns the keys of both maps in byte order.
func sortedKeyUnion[V any, W any](a map[string]V, b map[string]W) []string {
	keys := make([]string, 0, len(a)+len(b))
	for key := range a {
		keys = append(keys, key)
	}
	for key := range b {
		if _, inA := a[key]; !inA {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}
