/*
Turbo - A cross-platform, high-performance HTTP web server with a real-time, visual management interface. Manage unlimited domains and multi-level wildcard subdomains, SSL certificates, URI rewrites, request preprocessing, fine-grained request rate and size limiting, as well as custom aliases, headers, MIMEs, and indexes.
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

// Package server is Turbo: the HTTP server, its panel and all they need, with their tests. The program, in the root
// of the module, only calls Main.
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
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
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

// Locks: globalMutex guards the maps of this block (signedInTokens, charReplacements, fixedCharReplacements,
// sitesMap, siteSSLConfig, mimeTypes, customHeaders, preprocessors, indexFiles, domainAliases, dormantSites), together with
// siteCertificates, currentCertDomain and configFileStamp: read them with RLock and change
// them with Lock (lockedCheck, withGlobalLock), never outside, as a concurrent map read and write ends the
// process. Values read on every request without it are atomic or published copies (atomicString,
// atomic.Pointer, sync.Map, atomic counters), and logMutex guards the log files.
var (
	servers               = make([]*customNetHttp.Server, 2) // Current servers
	signedInTokens        = make(map[string]int64)           // Signed-in tokens: when each session ends without requests
	sessionDeadlines      = make(map[string]int64)           // When each session ends however it is used (sessionMaxLifetime)
	deniedIPs             atomic.Pointer[map[string]int64]   // IPs denied by the administrator until a UNIX date (saved as "@"; published copy, see setDeniedIPs)
	panelUser             atomicString                       // Panel username
	panelPasswordHash     atomicString                       // Panel password hash, saved as "PH" (see setPanelPassword)
	userFromEnv           bool                               // TURBO_USER set: it has priority over turbo.config
	passwordFromEnv       bool                               // TURBO_PASSWORD set: it has priority over turbo.config
	sitesDir              atomicString                       // Sites directory, resolved (see resolveSitesDir)
	sitesDirValue         atomicString                       // Sites directory as written (TURBO_DIR or "M"), saved as such so the configuration isn't tied to this machine
	startDir              string                             // Directory where turbo.config is read first (working directory or TURBO_DIR), resolved
	charReplacements      = make(map[string]string)          // Characters to encode
	fixedCharReplacements = make(map[string]bool)            // Fixed character replacements

	sitesMap      = make(map[string]map[string]map[string]string) // Sites map and rewrites
	siteSSLConfig = make(map[string]*siteSettings)                // The settings of each site ("!"), by its key
	mimeTypes     = make(map[string]map[string]string)            // MIME types
	customHeaders = make(map[string]map[string]string)            // Custom headers
	preprocessors = make(map[string]map[string]string)            // Preprocessors
	indexFiles    = make(map[string]map[string]int)               // Index files: name -> position (tried from the lowest)
	domainAliases = make(map[string]string)                       // Domain aliases
	dormantSites  = make(map[string]map[string]string)            // Sites whose folder isn't there: site -> subdomain -> its section of turbo.config (JSON), applied when the folder appears

	serverTimeLimits    = &customNetHttp.TurboTimeLimits     // Server time limits (published copy, see setTimeLimits)
	serverRequestLimits requestLimits                        // Per-IP limits (CIL, CIS, CII)
	maxBodySize         = &customNetHttp.TurboMaxBodySize    // Server upload/body limit (MBB), read by the server on each request
	maxHeaderBytes      = &customNetHttp.TurboMaxHeaderBytes // Maximum header bytes to read (MHB)
	maxURILength        = &customNetHttp.TurboMaxURILength   // Maximum URI length (MUB)

	globalRequestLimit  atomic.Int64  // CGL: requests per second for the whole server; 0 = no limit
	fileWriteTimeout    atomic.Int64  // WFT: how long the response of a site's file may take to be written, in nanoseconds; 0 = WT
	cgiProcesses        atomic.Int64  // CGP: CGI processes at a time; 0 = automatic (see cgiProcessLimit)
	globalRequestWindow atomic.Uint64 // Unix second (high 32 bits) and the requests counted in it (low 32 bits)

	configCheckTicker = time.NewTicker(30 * time.Second)
	cleanupTicker     = time.NewTicker(60 * time.Second)

	// TLS 1.2 only with forward secrecy and AEAD suites (decision D4): none with CBC, whose padding and MAC have been
	// attacked more than once (Lucky 13). TLS 1.3 has only AEAD suites, which Go doesn't let configure.
	tlsConfig = &tls.Config{NextProtos: []string{"h2", "http/1.1"}, Certificates: []tls.Certificate{}, MinVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}}

	currentCertDomain string              // Certificate domain currently being processed
	currentCertEpoch  uint64              // The sites directory (certSitesEpoch) of the attempt of currentCertDomain
	certRetryDelay    = 30 * time.Second  // Delay before retrying a certificate while another one is being issued
	certPending       = map[string]bool{} // Sites with a certificate retry waiting (one each); guarded by globalMutex
	configFileStamp   configStamp         // turbo.config as it was when last read; the zero value reads it again
	// certSitesEpoch counts the changes of sites directory (resetSitesLocked): an attempt of Certbot, or a retry of one,
	// started for another directory has its folders, and applies nothing to the sites of this one. Guarded by
	// globalMutex.
	certSitesEpoch uint64
	// certbotStopping is set when Turbo stops (stopCertbot): no attempt of Certbot starts any more. certbotAttempts
	// counts the attempts started and not over (waitCertbot). Atomic: shutdown never waits for the global lock, which a
	// slow disk may hold (a second signal had nothing to end then).
	certbotStopping atomic.Bool
	certbotAttempts atomic.Int32
	// certbotContext is the context of every attempt, which certbotStop cancels when Turbo stops; both are guarded by
	// certbotContextMutex, never held with another lock taken after it.
	certbotContextMutex         sync.Mutex
	certbotContext, certbotStop = context.WithCancel(context.Background())

	httpResponses = &customNetHttp.TurboErrorTemplates // HTTP responses (published copy, see setHTTPResponses)
	// fixedHTTPResponses are the HTTP responses that are always there, each with its built-in text, the one it has while
	// neither turbo.config nor the panel gives it another: 0 is that of the codes without their own. Never changed.
	fixedHTTPResponses = map[int]string{0: serverName + `\n{TURBO_RESPONSE_CODE}`}

	visitsLogFile  *os.File // Visits log file pointer
	denialsLogFile *os.File // Denials log file pointer

	globalMutex  stateLock  // Global mutex for shared state, which counts its write locks
	logMutex     sync.Mutex // Guards the log file pointers, apart from globalMutex so logging never waits for it
	ipReferences sync.Map   // References per IP
)

// Limits of a site's custom headers (addHeader): the name and the value, in bytes.
const (
	maxHeaderKeyLength   = 48
	maxHeaderValueLength = 512
)

// Fixed names and texts (they were the keys of stringStore).
const (
	serverName          = customNetHttp.TurboServerName // Server header and default error template
	adminPathPrefix     = "admin"                       // Panel path: /admin:
	adminInsideName     = "inside"                      // Authenticated panel: /admin:inside:
	sessionHeaderName   = "ok"                          // Session header and login token prefix
	certificatesDirName = "turbo.certificates"          // Certbot's work directory
	panelCertDirName    = "turbo.panel"                 // Certificate of the panel's own host
	acmeWebrootDirName  = "webroot"                     // Inside turbo.panel: Certbot's webroot for the panel's certificate
	publicDirName       = "@"                           // Public content of each site
	certFileName        = "fullchain.pem"               // Certificate of each site
	keyFileName         = "privkey.pem"                 // Private key of each site
	configFileName      = "turbo.config"                // Configuration
	denialsLogName      = "turbo.denials"               // Denials log
	visitsLogName       = "turbo.visits"                // Visits log
	panelPageName       = "#.html"                      // Panel page
	contentTypeHeader   = "Content-Type"                // Header name
	msgMissingData      = "Missing data"                // Generic API error
	devGUIDirName       = "turbo.dev"                   // GUI override directory
)

// turboVersion is the release: what the program gives to Main, which release.sh sets in it with
// -ldflags "-X main.turboVersion=<version>".
var turboVersion string

// buildDescription says what this binary is: the release ("development" when built from the source without
// release.sh), the commit it was built from ("+modified" if the tree had changes; "unknown" without
// version control information) and the Go it was built with.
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

// Main is the program: it starts Turbo and serves until the process ends. version is the release, empty in a
// build made without release.sh.
func Main(version string) {
	turboVersion = version
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, nil))) // Levels and timestamps; systemd keeps stdout in the journal
	version, commit, goVersion := buildDescription()
	slog.Info("Starting", "server", serverName, "version", version, "commit", commit, "go", goVersion) // Which advisories apply

	// GUI access username & password
	panelUser.Set(defaultPanelUser)
	envValue, envExists := os.LookupEnv("TURBO_USER")
	if envExists && envValue == "" { // Set by mistake: an empty username or password would let anyone in
		slog.Error("TURBO_USER is set but empty: Turbo does not start")
		os.Exit(1)
	}
	if envExists && !panelUserValid(envValue) { // Saved as "U", turbo.config would be refused once it is unset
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

	sitesDirValue.Set("{" + currentDirPlaceholder + "}")
	envValue, envExists = os.LookupEnv("TURBO_DIR")
	if envExists {
		slog.Info("Sites directory taken from TURBO_DIR", "directory", envValue)
		sitesDirValue.Set(envValue)
	}
	resolvedDir, err := resolveSitesDir(sitesDirValue.Get())
	if err != nil {
		slog.Error("Invalid sites directory: Turbo does not start", "directory", sitesDirValue.Get(), "error", err)
		os.Exit(1)
	}
	sitesDir.Set(resolvedDir)
	startDir = resolvedDir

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

	setHTTPResponses(func(responses map[int]string) { maps.Copy(responses, fixedHTTPResponses) })

	charReplacements[";"] = "-.-" // Fixed replacements, also sent to the panel
	charReplacements["#"] = "-,-"
	charReplacements["&"] = "-_-"
	fixedCharReplacements = map[string]bool{";": true, "#": true, "&": true}

	if err := updateSettings(false); err != nil { // applying defaults would lose the configuration
		fmt.Fprintln(os.Stderr, configErrorMessage(err, true))
		os.Exit(1)
	}
	if cleanInterruptedWork(sitesDir.Get(), startDir) { // What a stop cut halfway, before Turbo serves
		logConfigError(updateSettings(true)) // A site whose @ was put back is activated now, and a certificate finished is loaded
	}
	warnDefaultCredentials()
	warnUnlimitedTimeouts()
	clearInheritedCapabilities() // Before any CGI can run; opening the ports needs only Turbo's effective set
	servers[0] = createSafeServer(tlsConfig)
	servers[1] = createHTTPServer()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM) // Ctrl+C, and what systemd sends to stop the service
	renewTicker := time.NewTicker(24 * time.Hour)
	// The renewals due at start are checked first in the goroutine of the periodic work: checked here, a disk that
	// didn't answer right at the start held the signal, caught already and with no one to read it
	renewAtStart := func() { runRecovering("renewCertificates", renewCertificates) }
	runMaintenance(stop, renewAtStart, renewTicker.C, configCheckTicker.C, cleanupTicker.C)
}

// runMaintenance does the periodic work of Turbo until a signal arrives in stop, which shuts the servers down: first
// atStart, if it isn't nil; then, with each tick of renew, the certificates that are due are renewed; of config,
// turbo.config and the sites directory are read again; of cleanup, what has expired is forgotten (sessions, denied
// IPs, failed logins, the limiter's entries). A panic in one of them is logged, and the rest goes on (runRecovering).
//
// The periodic work has a goroutine of its own, one thing at a time, and the signal is waited for here: a reload or a
// check of the renewals that hung (a disk that doesn't answer) held the signal with it, and Turbo didn't stop until
// it came back, nor heard a second signal.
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

// maintenanceStopping reports whether Turbo is stopping: no periodic work starts then.
func maintenanceStopping(stopping <-chan struct{}) bool {
	select {
	case <-stopping:
		return true
	default:
		return false
	}
}

// shutdownGrace is how long the requests in progress have to finish when Turbo is stopped (a variable so that tests
// can shorten it), and cgiEndWait how long, after it, the CGIs that were ended have to be gone.
var shutdownGrace = 10 * time.Second

const cgiEndWait = 3 * time.Second

// shutdown stops both servers: they stop accepting connections and wait up to shutdownGrace for the requests in
// progress. Then the connections still open are closed, which ends their CGIs with all they started (P12): without
// systemd, nothing else would, and they would go on after Turbo. Then the logs are closed, and main returns (exit
// code 0). A second signal (from again, if it isn't nil) ends that wait at once: it was ignored until the wait ended.
// The rest goes on as always, so no CGI is left behind. Certbot first: no attempt starts any more, the one in
// progress is cancelled, and it is waited for once the requests are, with the certificate it may be putting in place.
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
				_ = server.Close() // Its error is that of a listener already closed by Shutdown
			}
		}()
	}
	wg.Wait()
	waitCGIsEnded(cgiEndWait)
	stopPreprocessorModes(cgiEndWait)     // What the modes keep running, once no request uses it
	waitCertbot(certbotStopWait())        // Cancelled when the stop began
	errorLines.close()                    // The errors counted and not written yet, and then each one at once
	scriptLines.close()                   // So do the lines of the scripts
	serverSetLogState(visitsLogName, nil) // Closed, so the last lines are written
	serverSetLogState(denialsLogName, nil)
	slog.Info("Stopped")
}

// waitCGIsEnded waits, up to wait, until no CGI is running (each releases its slot once it is gone) and their
// outputs have ended, with their temporary files: a CGI frees its slot when it is done, before its output has reached
// its client.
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

// runRecovering runs a periodic task of Main() and logs a panic instead of ending the process.
func runRecovering(taskName string, task func()) {
	defer func() {
		if p := recover(); p != nil {
			slog.Error("Panic in "+taskName, "error", p)
		}
	}()
	task()
}

// setTimeLimits publishes a modified copy of the server time limits. Callers hold the global lock, so
// writes don't overlap, while connections read the published value without it.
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

// httpResponsesLoading are the error templates being built while applySiteConfig applies a turbo.config: as with the
// denied IPs, the published ones stay in use meanwhile, and are replaced once, whole (publishLoadedHTTPResponses). An
// error page sent in between had another template. Guarded by globalMutex.
var httpResponsesLoading map[int]string

// httpResponsesInUse are the error templates as the validators see them: the ones being built while a turbo.config is
// applied, or else the published ones, which must not be modified. Callers hold the global lock.
func httpResponsesInUse() map[int]string {
	if httpResponsesLoading != nil {
		return httpResponsesLoading
	}
	return *httpResponses.Load()
}

// setHTTPResponses publishes a modified copy of the error templates, or changes the ones being built while a
// turbo.config is applied. Callers hold the global lock, so writes don't overlap, while the server reads the published
// map without it.
func setHTTPResponses(change func(map[int]string)) {
	if httpResponsesLoading != nil {
		change(httpResponsesLoading)
		return
	}
	responses := maps.Clone(*httpResponses.Load())
	change(responses)
	httpResponses.Store(&responses)
}

// publishLoadedHTTPResponses publishes, once, the error templates built while a turbo.config was applied. Callers hold
// the global lock.
func publishLoadedHTTPResponses() {
	if responses := httpResponsesLoading; responses != nil {
		httpResponsesLoading = nil
		httpResponses.Store(&responses)
	}
}

// deniedIPList returns the published list of denied IPs, which must not be modified.
func deniedIPList() map[string]int64 {
	if list := deniedIPs.Load(); list != nil {
		return *list
	}
	return nil
}

// deniedIPsLoading is the list of denied IPs being built while applySiteConfig applies a turbo.config: the
// published one stays in use meanwhile, and is replaced once, whole (publishLoadedDeniedIPs). Guarded by
// globalMutex.
var deniedIPsLoading map[string]int64

// deniedIPsInUse is the list of denied IPs as the validators see it: the one being built while a turbo.config is
// applied, or else the published one. Callers hold the global lock.
func deniedIPsInUse() map[string]int64 {
	if deniedIPsLoading != nil {
		return deniedIPsLoading
	}
	return deniedIPList()
}

// setDeniedIPs publishes a modified copy of the denied IPs, or changes the list being built while a turbo.config
// is applied. Callers hold the global lock, so writes don't overlap, while the rate limiter reads the published
// list without it.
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

// publishLoadedDeniedIPs publishes, once, the list built while a turbo.config was applied. Callers hold the global
// lock.
func publishLoadedDeniedIPs() {
	if list := deniedIPsLoading; list != nil {
		deniedIPsLoading = nil
		publishDeniedIPs(list)
	}
}

// deniedNetworks is, for the denied IPv6 addresses, the /64 of each (limiterKey) with the latest of their dates:
// the rate limits count a /64 as one client, whose addresses change by themselves (privacy addresses), so a
// denial covers the whole /64. Published with deniedIPs.
var deniedNetworks atomic.Pointer[map[string]int64]

// publishDeniedIPs publishes a list of denied IPs, which mustn't be modified afterwards, and its /64s.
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

// deniedUntil returns the UNIX date until which the client is denied: its IP, or a denied IPv6 address of its
// /64; 0 if it isn't. Without the global lock, like the rest of the limiter.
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

// withReadLock runs fn holding the global read lock, releasing it even if fn panics.
func withReadLock(fn func()) {
	globalMutex.RLock()
	defer globalMutex.RUnlock()
	fn()
}

// withGlobalLock runs fn holding the global write lock, releasing it even if fn panics.
func withGlobalLock(fn func()) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	fn()
}

func createSafeServer(tlsConfig *tls.Config) *customNetHttp.Server {
	server := newHTTPSServer(tlsConfig)
	if len(siteCertificates) > 0 || panelCertificate != nil {
		return safeServerStart(server, tlsConfig)
	}

	return server
}

// newHTTPSServer builds the HTTPS server, without listening yet. Its time limits aren't set here: the server reads
// them from TurboTimeLimits on each connection (P6), so that a change from the panel applies at once.
func newHTTPSServer(tlsConfig *tls.Config) *customNetHttp.Server {
	return &customNetHttp.Server{
		ConnState: connHandler,
		Handler:   customNetHttp.HandlerFunc(serverHandlerFn(true)),
		ErrorLog:  serverErrorLog, // Connection errors (TLS, HTTP/2)
		TLSConfig: tlsConfig,
		HTTP2: &customNetHttp.HTTP2Config{
			MaxConcurrentStreams: http2MaxStreams,
			WriteByteTimeout:     http2WriteByteTimeout,
			SendPingTimeout:      http2SendPingTimeout,
			PingTimeout:          http2PingTimeout,
		},
	}
}

// The time limits of an HTTP/2 connection, besides those of its streams (P6). A connection has a single writer: a
// client that stops reading blocks it, and the write deadline of a stream (WT) only queues a reset that can't be
// written either, so every handler of the connection, with its CGI and its slot, waited for as long as the client
// kept the connection open. http2WriteByteTimeout closes a connection to which nothing could be written for that
// long; http2SendPingTimeout pings a connection from which nothing arrived for that long, and http2PingTimeout closes
// it if the ping isn't answered, so that a client gone without closing doesn't keep its streams open. Variables so
// that tests can shorten them.
var (
	http2WriteByteTimeout = 30 * time.Second
	http2SendPingTimeout  = 60 * time.Second
	http2PingTimeout      = 15 * time.Second
)

// safeServerStart serves HTTPS on httpsAddr (:443). While it isn't open (it couldn't be opened, or the server
// stopped with an error), nothing is redirected to HTTPS (httpsListening) and Turbo tries to open it again every
// httpsRetryDelay.
func safeServerStart(server *customNetHttp.Server, tlsConfig *tls.Config) *customNetHttp.Server {
	// One at a time: a second one (the retry, while a certificate just loaded opens it too) found the address taken,
	// logged that as an error and left another retry waiting.
	if !httpsStarting.CompareAndSwap(false, true) {
		return server
	}
	defer httpsStarting.Store(false)
	if httpsListening.Load() {
		return server
	}
	listener, err := tls.Listen("tcp", httpsAddr, tlsConfig) // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTPS_ADDR narrows it
	if err != nil {
		slog.Error("Can't open the HTTPS address: will retry", "address", httpsAddr, "error", err)
		retryHTTPS(server, tlsConfig)
		return server
	}
	httpsListening.Store(true)

	go func() {
		err := server.Serve(listener)
		httpsListening.Store(false)
		if errors.Is(err, customNetHttp.ErrServerClosed) { // Stopped on purpose (shutdown)
			return
		}
		slog.Error("HTTPS server stopped: will retry", "error", err)
		_ = listener.Close() // After a failure: the error that matters is the one logged
		retryHTTPS(server, tlsConfig)
	}()

	return server
}

// httpsRetrying is set while a retry of safeServerStart is waiting: one at a time.
var httpsRetrying atomic.Bool

// httpsStarting is set while safeServerStart opens httpsAddr.
var httpsStarting atomic.Bool

// retryHTTPS opens httpsAddr again after httpsRetryDelay, unless it is open by then.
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

// createHTTPServer builds the HTTP server and starts it. Like the HTTPS one, it reads its time limits from
// TurboTimeLimits (P6).
func createHTTPServer() *customNetHttp.Server {
	server := &customNetHttp.Server{
		ConnState: connHandler,
		Handler:   customNetHttp.HandlerFunc(serverHandlerFn(false)),
		ErrorLog:  serverErrorLog, // Connection errors
	}

	return httpServerStart(server)
}

// http2MaxStreams is the maximum of concurrent HTTP/2 streams per connection (Go's default is 250).
const http2MaxStreams = 50

// httpsRetryDelay is how long Turbo waits before trying again to open httpsAddr.
var httpsRetryDelay = 30 * time.Second

// Listening addresses: ":80" and ":443", or TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR (for example
// "127.0.0.1:8080" behind a proxy). Set once at start.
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
	// The port as a number writes it: "+443" or "0443" listened on 443, and went as they came into the redirections
	return net.JoinHostPort(host, strconv.Itoa(portNumber)), nil
}

// sameListenAddress reports whether two addresses that listenAddress returned take the same port on a same
// interface: the same port, and the same host, or either of them on every interface (no host, 0.0.0.0 or ::).
// TURBO_HTTP_ADDR and TURBO_HTTPS_ADDR so were accepted, and the HTTPS address, which HTTP had opened first, was
// tried again every 30 s for good.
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

// httpServerStart serves on httpAddr (:80). Without it Turbo can't work, so it ends with an error instead of
// staying alive without serving (systemd and the like then see the failure and restart it).
func httpServerStart(server *customNetHttp.Server) *customNetHttp.Server {
	listener, err := net.Listen("tcp", httpAddr) // #nosec G102 -- a web server listens on every interface by default; TURBO_HTTP_ADDR narrows it
	if err != nil {
		slog.Error("Can't open the HTTP address", "address", httpAddr, "error", err)
		os.Exit(1)
	}

	go func() {
		err := server.Serve(listener)
		if errors.Is(err, customNetHttp.ErrServerClosed) { // Stopped on purpose (shutdown)
			return
		}
		slog.Error("HTTP server stopped: Turbo exits", "error", err) // Without :80 Turbo can't work (as above)
		_ = listener.Close()
		os.Exit(1)
	}()

	return server
}

// serverHandlerFn returns the handler of the requests of a server: the one of HTTPS (overTLS), or the one of HTTP.
func serverHandlerFn(overTLS bool) func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
	return func(w customNetHttp.ResponseWriter, r *customNetHttp.Request) {
		currentTimestamp := time.Now().Unix()
		// A request in absolute form (GET http://host/x) is served as the same one in origin form; Go already took
		// its host as r.Host. ("OPTIONS *" never gets here: Go answers it.) The target of a CONNECT, a host and a port
		// (the authority form), names no file of a site: it stays as it is, and is refused below. Taken for an
		// absolute form, it was served as GET /.
		if r.RequestURI != "" && r.RequestURI[0] != '/' && r.URL.IsAbs() {
			r.RequestURI = r.URL.RequestURI()
		}

		if status, retryAfter := rateLimited(clientOf(r.RemoteAddr)); status != 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			reqMsg(w, status)
			return
		}

		serverWriteLogs(visitsLogName, r, currentTimestamp, "Visit")

		// The Host as it chooses the site (canonicalHost), so that a CGI's HTTP_HOST and SERVER_NAME, and the port of a
		// redirection, never carry what the choice of the site left out. One that isn't a host gets 400: it was served
		// as another host ("[example.com]x" as example.com), or carried any text to a CGI (the zone of an IPv6 address).
		canonical, valid := canonicalHost(r.Host)
		if !valid {
			reqMsg(w, 400)
			return
		}
		// HTTP/2 may carry a host field besides :authority, which is the host Go gives and the one that chooses
		// the site: one that names another host is malformed (RFC 9113, 8.3.1), and the same one is dropped, so the
		// CGI's HTTP_HOST is always the host that chose the site.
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
		if panelAccess.Load().hosts[panelHostName(r)] { // The panel's own host, named as PA names it: only its pages run scripts
			w.Header().Set("Content-Security-Policy", panelCSP)
		}

		// A target that doesn't start with "/" (an opaque one, such as x:@evil.com, or "*" outside OPTIONS) names no
		// file of a site, and after the host of a redirection it would change the URL: refused.
		if r.RequestURI == "" || r.RequestURI[0] != '/' {
			reqMsg(w, 400)
			return
		}

		if panelACMEChallenge(w, r) || console(w, r) {
			return
		}

		// The read lock covers only resolving the request: the file or CGI is served after releasing it, and a
		// redirect or an error written meanwhile is held and sent after it too, so a slow response, or a client
		// that doesn't read, doesn't hold back the panel nor, through its pending Lock, other requests. What needs the
		// disk (the file of an ACME challenge, a rewrite that looks like the path) stops the pass to have it looked at
		// without the lock.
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

// heldResponse is the response while the global read lock is held: what resolveRequest writes (a redirect or an
// error, both small) is kept here and written to the client after the lock is released.
type heldResponse struct {
	w      customNetHttp.ResponseWriter // The response itself, for its headers
	header customNetHttp.Header         // A copy of them, made when the first one is asked for
	status int
	body   bytes.Buffer
}

func newHeldResponse(w customNetHttp.ResponseWriter) *heldResponse {
	return &heldResponse{w: w}
}

// Header returns the headers held, which start as a copy of those of the response. The copy waits for the first
// call: a request that gets a plan, as most do, writes nothing here.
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

// sendTo writes to w what was held: the headers, if any was asked for, and the response if one was written.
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
		_, _ = w.Write(held.body.Bytes()) // A client that went away: nothing else to do
	}
}

// resolveRequest reads what the request needs from the shared settings. It writes redirects and errors
// itself and returns nil; otherwise it returns a plan that serves the response without the lock. For what only the disk
// knows, it first only leaves the question in look, and returns nil (diskLookup). Callers hold the global read lock.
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

	if _, siteFound = domainAliases[fullHost]; siteFound { // The target is a site key ("*.example.com"), not a Host
		validHost, wildcardDomain, subdomain, domain = hostExist(domainAliases[fullHost])
		fullHost = subdomain
		if fullHost != "" {
			fullHost += "." + domain
		} else {
			fullHost = domain
		}
	}

	if !siteFound && wildcardDomain == "" { // Reset {FIRST_SITE} & {FIRST_SUBDOMAIN} if no Alias or Wildcard
		firstDomain = ""
		firstSubdomain = ""
	}

	effectiveDomain := domain
	if wildcardDomain != "" { // Change domain & site reference if wildcard is detected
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

	// An ACME challenge whose file is in the site goes straight to it, so that Certbot can validate a site with a
	// front controller or redirections; without the file, everything goes on as always.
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

	// Through an alias of a wildcard site there is no domain to redirect to (it was "www.*.example.com"): it is served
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

// acmeChallengePath starts the requests of the ACME http-01 challenges.
const acmeChallengePath = "/.well-known/acme-challenge/"

// acmeChallengeFilePath returns, for an ACME challenge, where its file would be in the public folder of the site
// (domain, subdomain), where serve would look for it; "" for any other request. Whether the file is there (a
// regular one) is looked at without the lock. Callers hold the global read lock.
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

// constructSiteWithoutIndex creates the entries of a site (rewrites, preprocessors, indexes, MIME types, headers and
// settings), all empty: its section of turbo.config fills them, indexes included, or newSiteContentLocked for a
// site that no section describes. Callers hold the global lock.
func constructSiteWithoutIndex(domain string, subdomain string) {
	if _, exists := sitesMap[domain]; !exists {
		sitesMap[domain] = make(map[string]map[string]string)
	}
	sitesMap[domain][subdomain] = make(map[string]string) // Rewrites
	if subdomain != "" {
		domain = subdomain + "." + domain
	}
	preprocessors[domain] = make(map[string]string) // Preprocessors
	indexFiles[domain] = make(map[string]int)       // Indexes
	mimeTypes[domain] = make(map[string]string)     // MIME types
	customHeaders[domain] = make(map[string]string) // Headers
	siteSSLConfig[domain] = &siteSettings{}         // Site settings: all off, without e-mail nor adapter
}

// siteSettings are the settings of a site, the "!" of its section in turbo.config and in the panel, each with the
// letter that names it there.
type siteSettings struct {
	https       bool             // "S": its HTTP requests are redirected to HTTPS, with its certificate
	certificate certificateState // "C": whether it has a certificate in its time, or why Certbot didn't get it
	wwwToRoot   bool             // "R": www.<site> is redirected to <site>
	rootToWWW   bool             // "W": <site> is redirected to www.<site>
	email       string           // "E": the e-mail of its certificate; with one, Turbo renews it
	adapter     string           // "A": the DNS adapter of Certbot for it ("dns-<provider>"), or empty for the webroot
	// "Z": a request that accepts br or gzip is answered with the file.br or file.gz that is next to the file it
	// names, when there is one (servePrecompressed)
	precompressed bool
}

// certificateState is the "C" of a site: whether its certificate is there (active), and until when it counts (until, when
// it is due for its renewal; zero, not known) or, after an attempt of Certbot that failed, why (failure), which the next
// "Create SSL" answers, once.
type certificateState struct {
	active  bool
	until   time.Time
	failed  bool
	failure string
}

// certificateStateIn is the state that a pair of certificate files gives, as they were loaded (cert and err): active if
// they could be, until it is due for its renewal (certificateDueAt). It went by the date of the files: one that had
// expired, or whose key wasn't its own, counted while they had less than 75 days, and one for a year didn't after them.
func certificateStateIn(cert *tls.Certificate, err error) certificateState {
	if leaf := certificateLeaf(cert); err == nil && leaf != nil {
		return certificateState{active: true, until: certificateDueAt(leaf)}
	}
	return certificateState{}
}

// current reports whether the certificate is there and isn't due for its renewal: "Create SSL" then has nothing to do,
// and the panel offers "Delete SSL". It changes with time, without another look at the files.
func (state certificateState) current() bool {
	return state.active && (state.until.IsZero() || time.Now().Before(state.until))
}

// certificateStateOf is the state that an attempt of Certbot leaves: true, or why it failed (startCertbot).
func certificateStateOf(status interface{}) certificateState {
	switch result := status.(type) {
	case bool:
		return certificateState{active: result}
	case string:
		return certificateState{failed: true, failure: result}
	}
	return certificateState{failed: true, failure: "Invalid certificate response"}
}

// asSetting is the state as "C" has it in a section of turbo.config: a bool, or the text of the failure.
func (state certificateState) asSetting() interface{} {
	if state.failed {
		return state.failure
	}
	return state.current()
}

// settingsOf returns the settings of a site, or those of a new one for a key without them (a domain that only
// has subdomains). Callers hold the global lock.
func settingsOf(siteKey string) siteSettings {
	if settings := siteSSLConfig[siteKey]; settings != nil {
		return *settings
	}
	return siteSettings{}
}

// asSection returns the settings as a "!" section of turbo.config gives them to its checker
// (subdomainContentCheckers), or none for a site without them.
func (settings *siteSettings) asSection() map[string]interface{} {
	if settings == nil {
		return nil
	}
	https := 0
	if settings.https {
		https = 1
	}
	return map[string]interface{}{
		"S": https, "C": settings.certificate.asSetting(), "R": settings.wwwToRoot, "W": settings.rootToWWW,
		"E": settings.email, "A": settings.adapter, "Z": settings.precompressed,
	}
}

// constructSiteLocked adds a site created from the panel, with index.html as its index: its folder, created after
// it, has no certificate yet. A site whose folder is already there and that no section of turbo.config describes
// gets newSiteContentLocked; one read from a section keeps what the section says, indexes included. Callers hold
// the global lock.
func constructSiteLocked(domain string, subdomain string) {
	constructSiteWithoutIndex(domain, subdomain)
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	addIndex(siteKey, "index.html")
}

// newSiteContentLocked gives a site just built with constructSiteWithoutIndex, whose folder is there and which no
// section of turbo.config describes, what a new site has: index.html as its index and, with the other settings at
// their defaults, the state of its certificate (C). It is for a site found on disk, and for one that turbo.config
// names without a "" section (only through its subdomains, or as {} or null), which, built with nothing, answered
// 404 to "/". The reload looked at its certificate files before taking the lock (lookAheadSettings). Callers hold
// the global lock.
func newSiteContentLocked(domain string, subdomain string) {
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	addIndex(siteKey, "index.html")
	subdomainContentCheckers["!"](false, siteSSLConfig[siteKey].asSection(), true, domain, subdomain)
}

// addIndex appends an index to a site, after the existing ones. An index already there keeps its place.
// Callers hold the global lock.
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

// deleteSite deletes a site (deleteSiteFromPanel), active or only kept without its folder, with anything kept of it
// (dormantSites): a folder with its name, later, is a new site.
func deleteSite(domain string, subdomain string) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	deleteSiteLocked(domain, subdomain)
	forgetDormantLocked(domain, subdomain)
}

// deleteSiteLocked is deleteSite for callers that hold the global lock. Deleting a root domain deletes its
// subdomains too, as their folders go with it: the panel deletes the folder of the domain (deleteSiteFromPanel).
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

// deleteSiteEntryLocked deletes one site, a root or a subdomain, with the settings of its key (never what another
// site keeps there), and its domain once none of its sites is left. A root goes alone: its subdomains have folders of
// their own, and are served without it. Callers hold the global lock.
func deleteSiteEntryLocked(domain string, subdomain string) {
	delete(sitesMap[domain], subdomain)
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	if siteKeyOwner(siteKey, domain, subdomain) == "" {
		forgetSiteKey(siteKey)
	}
	if len(sitesMap[domain]) == 0 {
		delete(sitesMap, domain)
	}
}

// undoSiteCheckLocked undoes constructSiteLocked for a site that addSite or addSubdomain built to check it, or that
// can't stay: its entry and the settings of its key, and the entry of its domain only if constructSiteLocked made it
// (domainExisted false). Not deleteSiteLocked, which for a root deletes the whole domain: a domain can have subdomains
// without its root (a folder whose root was refused while another site had its key), and they lost their
// preprocessors, headers, certificate and aliases. Callers hold the global lock.
func undoSiteCheckLocked(domain string, subdomain string, domainExisted bool) {
	delete(sitesMap[domain], subdomain)
	if !domainExisted {
		delete(sitesMap, domain)
	}
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	if siteKeyOwner(siteKey, domain, subdomain) == "" { // Never what another site keeps there
		forgetSiteKey(siteKey)
	}
}

// reservedSiteNames are the files and folders that Turbo keeps in the sites directory: a site with one of these
// names would have its folder there.
var reservedSiteNames = map[string]bool{devGUIDirName: true, certificatesDirName: true, panelCertDirName: true, configFileName: true, visitsLogName: true, denialsLogName: true}

// reservedSubdomainNames are the files that Turbo keeps in the folder of a site, where the folder of a subdomain with
// one of these names would be: its certificate and its key, also while a new pair is put in place (installCertificate).
// With that folder there, no certificate of the site could be installed.
var reservedSubdomainNames = map[string]bool{certFileName: true, keyFileName: true, certFileName + ".new": true, keyFileName + ".new": true}

// siteNameProblem says why the site (domain, subdomain) can't be activated, or "": a folder that Turbo keeps for
// itself (also for its subdomains), or a key that another site already has (the site "c.a.b" and the subdomain
// "c" of "a.b" would share their settings). Callers hold the global lock.
func siteNameProblem(domain string, subdomain string) string {
	if reservedSiteNames[changeWildcards(domain)] {
		return "Name reserved by Turbo: " + domain
	}
	if reservedSubdomainNames[subdomain] {
		return "Name reserved by Turbo: " + subdomain
	}
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	if owner := siteKeyOwner(siteKey, domain, subdomain); owner != "" {
		return "The key " + siteKey + " already belongs to another site (" + owner + ")"
	}
	return ""
}

// newSiteProblem is siteNameProblem for a site created from the panel, which also can't take the host of an
// alias (aliases are looked up first: the site would never be served). Callers hold the global lock.
func newSiteProblem(domain string, subdomain string) string {
	siteKey := domain
	if subdomain != "" {
		siteKey = subdomain + "." + domain
	}
	if siteNamedAsIP(siteKey) {
		return "Only the site * serves an IP address: a site named " + siteKey + " would never be reached"
	}
	if target, isAlias := domainAliases[siteKey]; isAlias {
		return siteKey + " is an alias of " + target + ": delete it first"
	}
	return siteNameProblem(domain, subdomain)
}

// siteNamedAsIP reports whether a site key is an IP address ("192.168.1.10"): only the site "*" serves an IP
// address (host), so such a site is never reached.
func siteNamedAsIP(siteKey string) bool {
	_, err := netip.ParseAddr(siteKey)
	return err == nil
}

// warnSiteNamedAsIPLocked warns, once, of a site named as an IP address that a folder or turbo.config activates: it
// is activated, as before, but never reached. addSite and addSubdomain refuse one (newSiteProblem). Callers hold the
// global lock.
func warnSiteNamedAsIPLocked(siteKey string) {
	if key := "ip:" + siteKey; siteNamedAsIP(siteKey) && !warnedDiskSites[key] {
		warnedDiskSites[key] = true
		slog.Warn("Site named as an IP address: only the site * (the folder #) serves an IP address, so it is never reached", "site", siteKey)
	}
}

// siteKeyOwner returns the site (as "subdomain.domain", or the domain) other than (domain, subdomain) whose
// settings are kept under siteKey, or "". Callers hold the global lock.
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

// warnedDiskSites are the site folders found on disk that can't be activated, already logged once. Guarded by
// globalMutex.
var warnedDiskSites = make(map[string]bool)

// dropAliasesOfSites removes, with a warning, the aliases whose host a site serves: the site wins. Callers hold
// the global lock.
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

// checkSites deactivates the sites whose folder, or its public folder (@), is gone, keeping their settings for
// when it comes back (keepDormantLocked). Callers have checked that the sites directory can be read: if it can't,
// the disk says nothing about the sites. It returns which site served each host of the panel (panelHostSites) before, if
// any site is deactivated: the panel doesn't delete one that keeps a host of its own from another site (panelHostProblem),
// but nobody asks it for this.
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

	// hardUpload swaps @ for the uploaded files holding the lock, between two renames during which @ isn't there:
	// a look made while it did that says nothing, and the site stays active until the next one.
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
	listings = folderListings{} // Looked at again, also without the lock (a slow disk would hold every request)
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
			// That site alone: a root without its @ (a deploy that replaces it) took its subdomains with it, whose
			// folders were there, and every *.example.com answered 404 until it came back
			keepDormantLocked(site.domain, site.subdomain)
			deleteSiteEntryLocked(site.domain, site.subdomain)
			deleted = true
		})
		if !deleted {
			continue
		}

		name := site.domain
		if site.subdomain != "" {
			name = site.subdomain + "." + site.domain
		}
		slog.Info("Site folder gone: the site is deactivated, and its settings are kept for when the folder comes back", "site", name)
	}
	return panelHosts
}

// publicSwaps counts the swaps of a site's public folder (@) by hardUpload, each made holding the global lock: a
// look of checkSites made while one happened says nothing about the site.
var publicSwaps atomic.Int64

// siteDirRead lists a folder for checkSites (a variable so that tests can make it fail).
var siteDirRead = os.ReadDir

// namesIgnoreCase is whether the file names of the system ignore case, as they do by default on Windows and macOS.
var namesIgnoreCase = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// sitesDirFolds is set when the sites directory in use was found to take a name in other capitals for the same file
// (probeNameFolding), on any system: a volume of Windows (NTFS, FAT, a share) mounted on Linux, or a folder with
// casefold. Turbo then treats names there as Windows and macOS always do: the rewrites of "/private/" also take
// "/PRIVATE/", which opens the same folder, and, outside macOS, the names that Windows takes specially (short names,
// streams, devices) are refused, as those volumes have them.
var sitesDirFolds atomic.Bool

// namesFold reports whether names that differ in their capitals are the same file in the sites directory.
func namesFold() bool {
	return namesIgnoreCase || sitesDirFolds.Load()
}

// windowsNamesApply reports whether the names that Windows takes specially are refused in the paths of the requests:
// on Windows, and where the sites directory folds names (sitesDirFolds) outside macOS, whose own volumes fold them
// without having those names.
func windowsNamesApply() bool {
	return runtime.GOOS == "windows" || runtime.GOOS != "darwin" && sitesDirFolds.Load()
}

// probeNameFolding looks at whether the sites directory baseDir takes a name in other capitals for the same file: the
// folder of one of its sites (a host name, in lower case), asked for in capitals, is the same folder. Without a
// site whose name has letters, or if it can't be looked at, it reports false: the default of the system applies.
func probeNameFolding(baseDir string, sites []diskSite) bool {
	folds, _ := probeNameFoldingKnown(baseDir, sites)
	return folds
}

// probeNameFoldingKnown is probeNameFolding, and whether it could look: not without a site whose name has letters and
// whose folder is there, and whose name in capitals is found or "not found". Another error for it (an I/O error of a
// share, a loop of links) is no answer: it was taken as a sure "doesn't fold", and the protections of the systems
// that ignore case were left off. A reload that can't look keeps what the one before found.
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
		// Another folder, or the same one on a disk that gives each of its names a number, which lists only one (listedApart)
		entries, err := siteDirRead(baseDir)
		if err != nil {
			continue
		}
		return !slices.ContainsFunc(entries, func(entry os.DirEntry) bool { return entry.Name() == upper }), true
	}
	return false, false
}

// folderListings are the folders that a pass of checkSites, a look at the panel's certificate or the deletion of a site
// listed, each once.
type folderListings map[string]folderListing

type folderListing struct {
	names map[string]bool // In lower case, where names ignore case
	err   error
}

// has reports whether the folder parent has an entry called name, listing it the first time.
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

// siteFolderGone reports whether the folder of a site or its public folder (@) is no longer there (folderGone). Where
// that can't be known, it isn't: the site is left as it is.
func siteFolderGone(domain string, subdomain string, listings folderListings) bool {
	gone, err := siteOwnFolderGone(domain, subdomain, listings)
	if !gone && err == nil {
		gone, _ = folderGone(sitesDir.Get()+siteFolder(domain, subdomain)+publicDirName, listings)
	}
	return gone
}

// siteOwnFolderGone reports whether the folder of a site, with or without its @, is no longer there, or why that can't be
// known (folderGone). For a subdomain, the folder of its domain first: gone, the subdomain's went with it, and its parent
// can't be listed then.
func siteOwnFolderGone(domain string, subdomain string, listings folderListings) (gone bool, err error) {
	if subdomain != "" {
		if gone, err = siteOwnFolderGone(domain, "", listings); gone || err != nil {
			return gone, err
		}
	}
	return folderGone(sitesDir.Get()+strings.TrimSuffix(siteFolder(domain, subdomain), "/"), listings)
}

// folderGone reports whether a folder is no longer there: path isn't a folder, or it doesn't exist and its parent folder,
// which can be listed, doesn't have it. Any other answer says nothing about it, and err is why: permissions, I/O, a disk
// that isn't mounted, a network share that doesn't answer, whose errors Windows also gives as "not found".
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

// sitesDirProblem is why nothing can be made, saved or forgotten now in the sites directory in use, with undone, which says
// so of what was asked for, or "": its disk isn't there. That directory can't be listed then (it doesn't exist, a network
// share is down), or it is another one, the folder where the disk is mounted: it has neither the turbo.config nor the sites
// of the one that there was (sitesDirSeen). What was made there was hidden by the disk once it was back: a site, the panel's
// certificate, or a configuration said to be saved, with which the panel deleted the sites of the disk again
// (deleteSiteFromPanel). A directory left without them, but still the same one, is in use as it is: saving writes its
// turbo.config again. Callers don't hold the global lock, and those that go on to make or save something hold
// settingsUpdateMutex: it stays the one in use.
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
	if seen == nil { // It has never had anything of theirs: there is nothing to know it by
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

// makeSiteFolder makes a folder of the sites directory in use, with the parents that it lacks, as os.MkdirAll does, but
// never that directory: it isn't there while its disk isn't, and the disk hides what is made in its place once it is back.
func makeSiteFolder(path string, mode os.FileMode) error {
	baseDir := sitesDir.Get()
	folder, inside := strings.CutPrefix(strings.TrimSuffix(path, "/"), baseDir)
	if !inside {
		return &fs.PathError{Op: "mkdir", Path: path, Err: errors.New("it isn't a folder of the sites directory")}
	}
	return mkdirUnder(baseDir, folder, mode)
}

// keepDormantLocked keeps the settings of a site whose folder or @ is gone, as turbo.config has them, before it is
// deactivated: they come back with its folder, instead of the defaults (with which its scripts were served as text),
// and saving keeps them in turbo.config. That site alone: the subdomains of a domain have folders of their own, which
// checkSites looks at one by one. Callers hold the global lock.
func keepDormantLocked(domain string, subdomain string) {
	if _, active := sitesMap[domain][subdomain]; active {
		setDormantLocked(domain, subdomain, createSubdomainData(domain, subdomain))
	}
}

// keepDormantFromFile keeps, for a site of the turbo.config being applied whose folder or public folder isn't
// there, or can't be looked at, its section, to be applied when the folder can be used; saving keeps it in
// turbo.config. That site alone: applySiteConfig looks at each subdomain of a domain on its own. Any error of the disk counts: permissions, I/O or a network disk that
// doesn't answer say nothing about the site, which, readable again, would otherwise come from the disk with the
// defaults (its scripts served as text). A name that can't be a site's, or a folder and an @ that are there (the
// check of the site logs why it can't be used), keeps nothing. Callers hold the global lock, within
// applySiteConfig.
func keepDormantFromFile(domain string, subdomain string) {
	name := domain
	if subdomain != "" {
		name = subdomain + "." + changeWildcards(domain, "x")
	}
	if valid, _ := hostOk(name, false); !valid || reservedSiteNames[changeWildcards(domain)] || siteFolderPresentWith(diskStat, domain, subdomain) {
		return
	}
	section, isMap := rawConfigMap[domain][subdomain].(map[string]interface{})
	if _, content := subdomainContentCheckers[subdomain]; content || !isMap {
		return // A site without a section ({}, null) has nothing to keep: its folder brings it as a new site
	}
	setDormantLocked(domain, subdomain, jsonSection(section))
	slog.Info("turbo.config site whose folder isn't there or can't be read: its settings apply when it can be used", "site", domain, "subdomain", subdomain)
}

// siteFolderPresentWith reports, looking with stat, whether the folder of a site and its public folder (@) are both
// there as folders.
func siteFolderPresentWith(stat func(string) (os.FileInfo, error), domain string, subdomain string) bool {
	folder := sitesDir.Get() + siteFolder(domain, subdomain)
	for _, path := range []string{strings.TrimSuffix(folder, "/"), folder + publicDirName} {
		if info, err := stat(path); err != nil || !info.IsDir() {
			return false
		}
	}
	return true
}

// jsonSection is the JSON of a site's section of turbo.config as it was read, keys in byte order.
func jsonSection(section map[string]interface{}) string {
	var builder strings.Builder
	encoder := json.NewEncoder(&builder)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(section) != nil { // Decoded from JSON: it always encodes
		return "{}"
	}
	return strings.TrimSuffix(builder.String(), "\n")
}

// setDormantLocked keeps the section of turbo.config of an inactive site. Callers hold the global lock.
func setDormantLocked(domain string, subdomain string, section string) {
	if dormantSites[domain] == nil {
		dormantSites[domain] = make(map[string]string)
	}
	dormantSites[domain][subdomain] = section
}

// forgetDormantLocked drops what is kept of a site (for a domain, also of its subdomains): one deleted, with its
// folder, starts anew if a folder with its name comes later. Callers hold the global lock.
func forgetDormantLocked(domain string, subdomain string) {
	delete(dormantSites[domain], subdomain)
	if subdomain == "" || len(dormantSites[domain]) == 0 {
		delete(dormantSites, domain)
	}
}

// keptSiteMessage is the answer to creating, from the panel, a site that Turbo keeps without its folder: created
// anew, it lost its settings with the session alone (its preprocessors included, its scripts then served as text
// when its folder came back), and the settings of its subdomains with it.
func keptSiteMessage(name string) string {
	return name + " is kept, with its settings, while its folder or its @ isn't there or can't be read: make them usable again or, once its folder is gone, forget it first (Sites without their folder)"
}

// restoreDormantLocked activates a site whose folder is back with the settings kept for it, applied as when
// turbo.config is read. Callers hold the global lock.
func restoreDormantLocked(domain string, subdomain string, kept string) {
	delete(dormantSites[domain], subdomain) // Only this one: its subdomains come back with their own folders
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
}

// dormantSectionsFound returns, decoded, the settings kept for the inactive sites among those found on disk, which
// activating them restores: the reload looks at their files before taking the lock, as it does for turbo.config's.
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

// beforeMissingSitesDeleted runs when checkSites has found sites missing on disk and is about to deactivate them
// (a hook for tests).
var beforeMissingSitesDeleted = func() {}

// httpsEnabled reports whether the site has HTTPS redirection on. A host that isn't a configured site has none.
func httpsEnabled(siteKey string) bool {
	return settingsOf(siteKey).https
}

// requestScheme is the scheme of the requests that a server gets: "https" for the one of TLS.
func requestScheme(overTLS bool) string {
	if overTLS {
		return "https"
	}
	return "http"
}

// redir redirects to the same request on subdomain.host, with the scheme given and the port of the Host header.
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

// httpsPortSuffix is ":<port>" of TURBO_HTTPS_ADDR for the redirections to HTTPS, or "" for the default 443.
func httpsPortSuffix() string {
	if _, port, err := net.SplitHostPort(httpsAddr); err == nil && port != "443" {
		return ":" + port
	}
	return ""
}

// servePlan is what serving a request needs from the shared settings, read under the read lock. Those of its site
// are the ones of its view (siteView), which the plans of the site share: nothing writes to them.
type servePlan struct {
	root          string            // Content directory of the site
	path          string            // Rewritten path
	rewritten     bool              // The path is the target of a rewrite, not the one the request named
	queryString   string            // Query added by the rewrite (for CGI)
	indexes       []string          // Index file names
	headers       map[string]string // Site headers written as they are, for the files and CGI responses it serves
	mimeTypes     map[string]string // MIME types by extension
	preprocessors map[string]string // Preprocessors by extension
	precompressed bool              // The site answers with file.br or file.gz to those that accept them ("Z")

	// What the expressions of the site's headers read and need (computeHeaders): the site and the names that led to
	// it, the rewrite key that matched and the decoded, clean path the request named, whether it came by TLS, and
	// whether it is the file of an ACME challenge, which is served without them.
	headerExpressions []headerExpression
	brokenHeader      string
	brokenWhy         string
	vary              []string
	rewriteVary       []string // What the expression of the rewrite read: also on the answers given before the file
	site              siteMatch
	rewriteMatch      string
	requestPath       string
	overTLS           bool
	acmeChallenge     bool
}

// cloneOrNil copies a site map, or returns nil for an empty one to save the allocation.
func cloneOrNil(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	return maps.Clone(values)
}

// siteMatch is the site that serves a request and the names that led to it, each with the placeholder of the
// rewrites that it fills. The site is named as sitesMap has it, which is where its rewrites are; the host, as the
// request named it or, for an alias, as its target does: with its "*" when that is a wildcard (servedName).
type siteMatch struct {
	siteDomain     string // The site in sitesMap: a domain, or the wildcard that took the host ("*.example.com", "*"). {WILDCARD_DOMAIN}
	siteSubdomain  string // Its subdomain there: "" for the site itself, a name ("api") or a wildcard ("*", "*.api"). {WILDCARD_SUBDOMAIN}
	domain         string // The domain of the host served. {DOMAIN}
	subdomain      string // The labels of the host before its domain. {SUBDOMAIN}
	firstDomain    string // The domain of the host as the request named it, when an alias or a wildcard took it; else empty. {FIRST_DOMAIN}
	firstSubdomain string // Its labels before that domain, in the same cases. {FIRST_SUBDOMAIN}
}

// servedName returns name (the host served, or its domain) or, when it has a "*", the alias that the request named: its
// target is a wildcard, and no host takes the place of that "*". The redirections went to https://%2A.example.com/.
func (site siteMatch) servedName(name string) string {
	if strings.IndexByte(name, '*') == -1 {
		return name
	}
	return joinedSite(site.firstSubdomain, site.firstDomain)
}

// serve returns the plan to serve the request with the site that resolveRequest found for its host (site, still
// without its subdomain in sitesMap, which is looked for here), or answers it, or leaves in look what the disk has to say
// first, and returns nil. Callers hold the global read lock.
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

	// The content directory, and the key of the site's settings ("sub.example.com", or "example.com" for the domain)
	root, siteKey := "", site.siteDomain
	if site.subdomain != "" {
		root = sitesDir.Get() + changeWildcards(site.siteDomain) + "/" + changeWildcards(site.siteSubdomain) + "/" + publicDirName
		siteKey = site.siteSubdomain + "." + site.siteDomain
	} else {
		root = sitesDir.Get() + changeWildcards(site.siteDomain) + "/" + publicDirName
	}

	var chosen chosenPath
	continueServe := false
	if acmeChallenge { // Neither redirections nor rewrites: the file of the challenge, as it is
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
		requestPath:       chosen.requested,
		overTLS:           overTLS,
		acmeChallenge:     acmeChallenge,
	}
}

// serve answers with the file of the plan, or runs its preprocessor, without the global lock. Files are looked
// up and opened through an os.Root of the site's content directory, so that nothing outside it is reached, not
// even through a symbolic link. The file is opened once and served from that handle.
func (plan *servePlan) serve(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	rewrittenPath := plan.path
	// An answer given before the file (a 404, the redirection of a folder) depends on what the expression of the
	// rewrite read as much as the file does: a shared cache would keep it for everyone.
	varyEarly := func() { addVary(responseWriter.Header(), plan.rewriteVary) }
	contentRoot, err := os.OpenRoot(plan.root)
	if err != nil { // The site is in use: not even "not found" says that it has no pages (contentUnreadable)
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
		indexFile := " " // Hide default indexes when indexFiles is empty

		for _, indexName := range plan.indexes {
			indexFile = trailingSlash + indexName
			indexInfo, err := opened.open(rootName(rewrittenPath + indexFile))
			if err == nil && !indexInfo.IsDir() {
				rewrittenPath += indexFile
				indexFile = ""
				break
			}
			if err != nil && !contentMissing(err) { // It may be there: the next one was served in its place, as the page of the folder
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
		// "/docs" for the folder "/docs/": served there, as it was, the relative links of its index led to the folder
		// above ("/logo.png" for "logo.png"). The target of a rewrite is a path of the site, not the visitor's.
		if trailingSlash != "" && !plan.rewritten {
			varyEarly()
			folderRedirect(responseWriter, request, plan.path)
			return
		}
	}

	extension := ext(rewrittenPath)
	// V-04: with preprocessors, a name that some file system takes for another one's is never served. The extension
	// of the name asked for chooses the preprocessor, but the file that opens may be a script under another name: its
	// short name where the volume has them (NTFS, FAT or a share of Windows mounted on Linux: "LONGNA~1.PHT" for
	// "longname.phtml"), one of its streams ("x.php:$DATA"), or a name that differs in characters the file system
	// folds or ignores (an extension outside ASCII). Windows refuses the first two for every site (cleanRequestPath).
	// And one with the extension of a script where a character that stands for a "." is one (a ZFS with
	// normalization=formKC or formKD).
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
	for name, value := range plan.headers { // The site's headers, only for what is served
		setSiteHeader(responseHeaders, name, value)
	}
	for _, header := range computed {
		setSiteHeader(responseHeaders, header.name, header.value)
	}
	vary := plan.vary
	if plan.acmeChallenge {
		vary = nil
	}

	if preprocessor := plan.preprocessors[extension]; preprocessor != "" && !plan.acmeChallenge { // Verify preprocessors; an ACME challenge is a file to give as it is, also without an extension
		mode, executable, problem := preprocessorParts(preprocessor)
		if problem == "" {
			if info, err := os.Stat(executable); err != nil || info.IsDir() {
				problem = "the executable does not exist or is a folder"
			}
		}
		if problem != "" { // Fail closed: never serve the source of a preprocessed file
			if missingPreprocessorLogDue(plan.root + "|" + extension) {
				slog.Error("Preprocessor unavailable (reported once a minute)", "site", plan.root, "extension", extension, "reason", problem, "preprocessor", strings.TrimLeft(preprocessor, invalidPreprocessorMark))
			}
			siteErrorMsg(responseWriter, 500)
			return
		}
		// The script opens its file itself. Neither the file nor @ stays open here while it waits for its slot and runs, and
		// while its client reads the answer: on Windows a folder can't be moved while something of it is open, and every
		// upload of the site was refused meanwhile (swapPublicDir), also with a script that had nothing of @ open.
		opened.close()
		_ = contentRoot.Close()
		dynamic(mode, plan.root, rewrittenPath, plan.queryString, executable, vary, responseWriter, request)
		return
	}

	addVary(responseHeaders, vary)
	if mimeType, found := plan.mimeTypes[extension]; found {
		responseHeaders.Set(contentTypeHeader, mimeType)
	}
	// WFT: a file gets its own time to be written, counted from here. WT, the time of every response, is also how long
	// a CGI may run: raised for the downloads that take longer than it (which it cuts), it was raised for the CGIs too.
	// With 0, WT applies as it always did. The server clears the deadline after each response (HTTP/1), and in HTTP/2
	// it is the stream's.
	if limit := fileWriteTimeout.Load(); limit > 0 {
		writeWithin(responseWriter, time.Duration(limit))
	}
	if plan.precompressed && plan.servePrecompressed(responseWriter, request, opened, rewrittenPath) {
		return
	}
	file, asked := newFileResponse(responseWriter, request)
	// Go's file server redirects a URL that ends in "/index.html" to its folder ("./"), which serves the site's index.
	// Where index.html isn't an index of the site, or another index of that folder goes before it, that led to another
	// file or to 404, and it was never served; and a rewrite of that URL to another file was never applied. There the
	// file opened is served as it is.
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

// fileResponse is the response of a file. The headers of its site are set before what the request asks of the file is
// looked at, which Go's code does: a condition that it doesn't meet (412) or a range that it doesn't have (416) is an
// error of Turbo, and goes out without the headers about keeping and decoding a body, as its error pages do
// (withoutBodyHeaders). With them, a request with "If-Match: "x"", from anyone, was answered with an empty 412 that a
// cache in front of Turbo could keep in the place of the file, for as long as the site said.
//
// Nor does Go's code look at how its copy of the file ends. One that opens and then can't be read (a disk that fails, a
// network one that is gone, a part of it that another program keeps for itself) was a 200 cut halfway, with nothing in
// the log; and where the answer declares no length (that of a site with a Content-Encoding of its own) it looked whole, to
// the caches too. The headers wait for the first piece of the file: if it can't be read, the answer is the 503 of a file
// that doesn't open. What fails after it is cut so that it is seen, and the log says why (end).
type fileResponse struct {
	customNetHttp.ResponseWriter
	headOnly bool          // The request is a HEAD
	waiting  int           // The status of the answer, while its headers wait for the first piece
	failure  error         // Why what was asked for of the file couldn't be read whole
	system   io.ReaderFrom // The server, where the system copies a file to a connection by itself (sendfile)
}

// newFileResponse returns the response of a file, and the request that Go's code looks at: for a HEAD, that of a GET, so
// that both have the same answer. Only the first piece of the file is read for it, and nothing of it is sent.
//
// The system copies a file by itself over HTTP/1 without TLS. Not on Windows: Go does it on its server editions only, and
// a copy that fails there doesn't say how far it went, so whether the file was to blame couldn't be told.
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

// begin sends the headers that wait, if they do.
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

// filePiece is how much of a file is read, and sent, at a time.
type filePiece [32 << 10]byte

var filePieces = sync.Pool{New: func() any { return new(filePiece) }}

// ReadFrom sends what the request asks for of the file: Go's code hands it over limited to the bytes that the answer has.
// What fails is the file's fault only if it is the reading of it: a visitor that goes away, or takes too long, is none.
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
			break // Nothing of it is sent: a 503, or the headers of a HEAD (end)
		}
		written, err := response.Write(piece[:size])
		sent += int64(written)
		if err != nil {
			return sent, err
		}
		if bySystem && part.N > 0 && response.failure == nil {
			copied, err := response.system.ReadFrom(part)
			if part.N > 0 { // It stopped where the file can't be read, or its visitor doesn't read: the next byte says which
				_, readErr := part.Read(piece[:1])
				response.failure = fileFailure(part, readErr)
			}
			return sent + copied, err
		}
	}
	return sent, response.failure
}

// errFileShorter is why a file that is written again in its place while it is being sent, now shorter, isn't sent whole.
var errFileShorter = errors.New("the file is shorter than when it was opened")

// fileFailure is why a part of a file couldn't be read whole, by the error of reading it: nil if it could.
func fileFailure(part *io.LimitedReader, err error) error {
	switch {
	case err != io.EOF && err != io.ErrUnexpectedEOF:
		return err
	case part.N > 0:
		return errFileShorter
	}
	return nil
}

// unread reports whether the file couldn't be read, with nothing of its answer sent yet.
func (response *fileResponse) unread() bool {
	return response.failure != nil && response.waiting != 0
}

// end ends the answer of the file at path of the site at root, once Go's code is done with it.
func (response *fileResponse) end(root string, path string) {
	if response.failure == nil {
		response.begin() // Nothing had to be sent: a HEAD, or an empty file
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
	// Its visitor gets what there is of it, and sees it cut, as with a script that writes less than it declared (dynamic):
	// also over HTTP/2, where the other answers of the connection go on.
	_ = customNetHttp.NewResponseController(response.ResponseWriter).Flush()
	panic(customNetHttp.ErrAbortHandler)
}

// Unwrap gives the response itself to what looks for it (ResponseController).
func (response *fileResponse) Unwrap() customNetHttp.ResponseWriter {
	return response.ResponseWriter
}

// folderServesIndexHTML reports whether the folder of filePath ("/a/index.html") serves its index.html: it is an index
// of the site and no index before it is in that folder.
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

// folderRedirect answers a request that names a folder without its final "/" with a redirection to the same path
// with it, and the same query: 301 for GET and HEAD, and 308 for the rest, which keep their method and body. The
// target is the clean path, which starts with a single "/" (never "//host"), each segment encoded.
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

// ambiguousScriptName reports whether the path of a file, with its extension as ext gives it, could be another
// file's on some file system: a segment with "~" and a digit (a short name) or with ":" (a stream), or an extension
// with characters outside ASCII.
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

// scriptLookalike reports whether the path of a file, with its extension as ext gives it, looks like that of a script of the
// site, which has another one.
func (plan *servePlan) scriptLookalike(filePath string, extension string) bool {
	alike := ext(lookalikeKey(filePath[strings.LastIndexByte(filePath, '/')+1:]))
	return alike != extension && plan.preprocessors[alike] != ""
}

// Missing preprocessors are logged at most once a minute per site and extension: each request to that extension
// would add a line otherwise.
var (
	missingPreprocessorMutex  sync.Mutex
	missingPreprocessorLogged = make(map[string]int64) // Site root and extension -> monotonic time of the last line
)

// missingPreprocessorLogDue reports whether the missing preprocessor of key should be logged now.
func missingPreprocessorLogDue(key string) bool {
	now := monotonicNow()
	missingPreprocessorMutex.Lock()
	defer missingPreprocessorMutex.Unlock()
	if last, found := missingPreprocessorLogged[key]; found && now-last < int64(time.Minute) {
		return false
	}
	if len(missingPreprocessorLogged) > 10000 { // Bounded: forgotten all at once, at worst one more line each
		clear(missingPreprocessorLogged)
	}
	missingPreprocessorLogged[key] = now
	return true
}

// openedFileFS is the fs.FS that serve hands to ServeFileFS: it gives back the file already opened through the
// site's os.Root, so that ServeFileFS doesn't look it up and open it again, and opens any other name through the
// Root.
type openedFileFS struct {
	root *os.Root
	name string
	file *os.File
}

// notServedTypes are the types of what a site never serves: a FIFO, a socket or a device isn't content, and reading
// one waits, or takes what was meant for another program.
const notServedTypes = fs.ModeNamedPipe | fs.ModeSocket | fs.ModeDevice | fs.ModeCharDevice

// openSiteFile opens name through the Root of a site, and returns it with its information, unless it is one of
// notServedTypes, which is answered as a name that isn't there. Opening a FIFO waits for a writer, and held a thread of
// the server for each request: on Unix the name is opened without waiting (siteOpenFlags), and what was opened is
// looked at, in one walk of its path. Looking at the name before opening it walked the path twice through the Root, for
// every file: half as long again to serve one on Windows, which has no FIFO in a folder, and a fifth on Linux.
func openSiteFile(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	file, err := root.OpenFile(name, siteOpenFlags, 0)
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

// contentMissing reports whether err, that of opening a name of a site, says that the site has no content by that name:
// there is nothing, the file system takes no such name, or it is something that a site never serves (a link that leads out
// of its folder, a socket). Any other error says nothing of what the site has: its permissions, a file that another program
// keeps for itself, no descriptors left, a disk that fails or a network one that doesn't answer (contentUnreadable).
func contentMissing(err error) bool {
	var number syscall.Errno
	if !errors.As(err, &number) {
		return true // Not of the system: Go's, of a link that leads out of the folder, or openSiteFile's
	}
	for _, missing := range missingContentErrors {
		if number == missing {
			return true
		}
	}
	return false
}

// contentUnreadable answers a request whose file, or a folder on the way to it, may be there but can't be read now: 503,
// and why goes to the log. It was the 404 of a page that doesn't exist, which the caches in front of Turbo may keep, and
// for which the search engines drop the page, with nothing in the log. path, without the query, is what says which file it
// is. So is answered, whatever the error, a site whose public folder (@) can't be opened: it is in use, and Turbo deactivates
// it if its folder is gone (checkSites), which a disk that isn't there, or a deploy that makes it again, also looks like.
// And a file that opens and can't be read, whose headers and those of its site are set already (fileResponse).
func contentUnreadable(responseWriter customNetHttp.ResponseWriter, root string, path string, err error) {
	if reason := unreadableReason(err); logDueOnceAMinute(root + "|unreadable|" + reason) {
		slog.Error("File or folder of a site that can't be read: 503 (reported once a minute)", "site", root, "path", path, "reason", reason)
	}
	responseWriter.Header().Set("Retry-After", "2")
	siteErrorMsg(responseWriter, 503)
}

// unreadableReason is what err, that of opening or reading a file, says: the system's words, without the name of the file.
func unreadableReason(err error) string {
	var number syscall.Errno
	if errors.As(err, &number) {
		return number.Error()
	}
	return err.Error()
}

// open opens name through the Root, keeping it (and closing the one kept before), and returns its information. Only a
// file or a folder is opened (openSiteFile).
func (opened *openedFileFS) open(name string) (fs.FileInfo, error) {
	opened.close()
	file, info, err := openSiteFile(opened.root, name)
	if err != nil {
		return nil, err
	}
	opened.name, opened.file = name, file
	return info, nil
}

// Open hands over the kept file once, for whoever opens it to close it.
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

// close closes the kept file, if it wasn't handed over.
func (opened *openedFileFS) close() {
	if opened.file != nil {
		opened.file.Close() // #nosec G104 -- read-only file
		opened.file = nil
	}
}

// rootName turns a clean request path ("/a/b") into a name inside an os.Root ("a/b", or "." for "/").
func rootName(requestPath string) string {
	if name := strings.Trim(requestPath, "/"); name != "" {
		return name
	}
	return "."
}

// onlyDigits says whether a text is one or more ASCII digits.
func onlyDigits(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return text != ""
}

// headerValueAllowed says whether a header value can go in a response: no control characters but the tab (bytes
// above 0x7f, the obs-text of HTTP, are allowed).
func headerValueAllowed(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// foldRewrites is set where the file system ignores case (Windows, macOS): there "/PRIVATE/x" opens the file of
// "/private/x", so the rewrites of "/private/" must take it too. What a disk takes for the same otherwise, it says itself
// (rewriteLookalikes).
var foldRewrites = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// rewriteKey looks key up among the rewrites of a site: as written and, where names fold, else the first, in byte
// order, that differs from it only in case. That one is found by foldKey in folded, which has those of the site by
// it (rewriteFolds); it is nil where names don't fold.
func rewriteKey(rewrites map[string]string, folded map[string]string, key string) (string, bool) {
	if _, found := rewrites[key]; found || folded == nil {
		return key, found
	}
	match, found := folded[foldKey(key)]
	return match, found
}

// rewriteFolds returns what rewriteKey needs to look up, among the rewrites of a site that has some, a key written
// in other capitals: those rewrites by foldKey where names fold (foldRewrites, or a sites directory that does), nil
// where they don't. Callers hold the global lock.
func rewriteFolds(domain string, subdomain string) map[string]string {
	if foldRewrites || sitesDirFolds.Load() {
		return foldedRewritesOf(domain, subdomain)
	}
	return nil
}

// rewrite finds the rewrite of a decoded, clean request path: the path itself, then the folder named without its
// final "/" (a rewrite of "/private/" takes "/private", which would serve that folder's index), then each folder
// that contains it, longest first, then "/". It returns the target and the key that matched. What doesn't depend on
// the key is found once: a site without rewrites, as most are, has nothing to look for, and whether names fold is the
// same for every key of a request, asked once its path isn't a rewrite as it is written.
//
// Where names fold, the path is folded once (foldedPath), and each folder is looked up in folded as the start of
// that, up to its own "/": folding goes character by character, none folds to "/", and "/" composes with nothing in
// NFC, so the key of a folder is the start of the key of the path. Each folder was folded by itself, a text as long
// as it for each one: a path of 10 KiB in capitals made thousands, with the global lock held. If both don't have as
// many "/" (which no folding should do), each folder is folded by itself, as before.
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
	if requestURI == "/" { // Nothing else to try for the root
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
	path := requestURI // Each folder is its beginning, up to a "/": no text is made for it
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
			if folded != nil { // The same folder, up to the same "/" of the folded path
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
	} // At the end of large unmatched string is obligatory to check if match with a top level rewrite
	return "", ""
}

// redirectHostStarters are what the host of a redirection can't start with: a browser skips "/" and "\" after the
// scheme, and "?" and "#" leave it empty.
const redirectHostStarters = `/\?#`

// rewriteRedirect answers a rewrite to "http(s)://" with a 302: to the exact target when it has a path, a query or a
// fragment, or to the target domain followed by the original URI when it is only a domain. target is the host and the
// path, query the query with its "?", and fragment the fragment with its "#". site and source name the rewrite, for
// the log.
func rewriteRedirect(secure bool, target string, query string, fragment string, site string, source string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	// A placeholder for the host gave nothing (no alias, for example), or the host starts with what a browser skips
	// ("/", "\"), and would take what follows for it: kept by an earlier version, or given by an expression
	if target == "" || strings.IndexByte(redirectHostStarters, target[0]) != -1 {
		// Once a minute for each rewrite, and with nothing of the request: a key of what the client sends (its host, with
		// any port) wrote a line for each request
		if logDueOnceAMinute("redirect|" + site + "|" + source) {
			slog.Warn("Rewrite without a host when responding: 500 (reported once a minute)", "site", site, "source", source)
		}
		reqMsg(responseWriter, 500)
		return
	}
	// A value before a "." gave nothing for this request: "https://{SUBDOMAIN}.example.com/" in the site's root, where
	// there is no SUBDOMAIN, gave "https://.example.com/", and "https://app.{SUBDOMAIN}.example.com/" a host with "..".
	// No browser goes to such a host.
	if redirectHostMalformed(target) {
		if logDueOnceAMinute("redirect|" + site + "|" + source) {
			slog.Warn(`Rewrite whose host would start with a "." or have ".." when responding (a value before a "." gave nothing): 500 (reported once a minute)`, "site", site, "source", source)
		}
		reqMsg(responseWriter, 500)
		return
	}
	// Only a domain as it is written, whatever its values give for this request: they are encoded, so a "/", a "?" or a
	// "#" is of a text. A "?" with nothing after it was taken for no query, and "https://example.com?" + QUERY('q') sent
	// a request without that parameter to the path asked for, with all the others, which the target leaves out
	if strings.IndexByte(target, '/') == -1 && query == "" && fragment == "" {
		customNetHttp.Redirect(responseWriter, request, scheme+target+request.RequestURI, 302)
		return
	}
	if query != "?" { // Alone, it only says that the target isn't a domain alone: it isn't sent
		target += query
	}
	customNetHttp.Redirect(responseWriter, request, scheme+target+fragment, 302)
}

// redirectHostMalformed reports whether the host name of a redirection's target, as it is placed (the host and the
// path), is empty, starts with a "." or has "..": without its userinfo nor its port. An IPv6 address between brackets
// isn't a name. A "." that ends the name is no label more, and stays.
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

// splitFragment cuts a target at its fragment: what is before the first "#", and the fragment with its "#". Only a text
// written in the target places a "#" as it is: every value placed in it is encoded.
func splitFragment(target string) (string, string) {
	if at := strings.IndexByte(target, '#'); at != -1 {
		return target[:at], target[at:]
	}
	return target, ""
}

// splitQuery cuts a target without its fragment at its query: what is before the first "?", and the query with its "?",
// which is there also when nothing follows it. As a "#", a "?" is only of a text, or starts the request's query, which
// REWRITE_COMPLEMENT adds after a path.
func splitQuery(target string) (string, string) {
	if at := strings.IndexByte(target, '?'); at != -1 {
		return target[:at], target[at:]
	}
	return target, ""
}

// chosenPath is what choose found for a request: the path to serve and the query a rewrite adds, whether that path is
// the target of a rewrite, the rewrite key that matched, the decoded, clean path the request named, and the headers
// that the expression of the rewrite read (Vary).
type chosenPath struct {
	path      string
	query     string
	rewritten bool
	match     string
	requested string
	vary      []string
}

// choose returns the path to serve (chosenPath), and whether to go on: false once it has answered (a redirection, or a path
// that can't be served), or if the disk has to say first which rewrite is for what the path opens in root, the content
// folder of the site (look).
func choose(overTLS bool, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, site siteMatch, root string, look *diskLookup) (chosenPath, bool) {
	pathWithoutQuery, ok := cleanRequestPath(cutAt(request.RequestURI, '?')) // Decoded and inside the site
	if !ok {
		reqMsg(responseWriter, 404) // The same answer whether the file exists or not
		return chosenPath{}, false
	}
	rewriteResult, matchedRewrite := rewrite(pathWithoutQuery, site.siteDomain, site.siteSubdomain)
	if alike := rewriteLookalikes(pathWithoutQuery, matchedRewrite, site.siteDomain, site.siteSubdomain); len(alike) > 0 {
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
	} // This is for unmatched URIs for rewrite
	var vary []string
	if source, isExpression := strings.CutPrefix(rewriteResult, "X"); isExpression {
		read := &expressionRequest{request: request, site: site, rewriteMatch: matchedRewrite, requestPath: pathWithoutQuery, overTLS: overTLS}
		var answered bool
		if rewriteResult, vary, answered = expressionTarget(responseWriter, read, source); answered {
			return chosenPath{}, false
		}
		if rewriteResult == "" { // The expression gave nothing: no rewrite for this request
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
			// The keywords written passed textTargetProblem, and what they gave for this request didn't: one after the
			// labels and their "." gave nothing ({FIRST_DOMAIN} without an alias), and the client's labels were the host
			siteName := joinedSite(site.siteSubdomain, site.siteDomain)
			if logDueOnceAMinute(siteName + "|rewrite|" + matchedRewrite) {
				slog.Error("Rewrite whose host would end with labels that the client chose: 500 (reported once a minute)", "site", siteName, "source", matchedRewrite, "reason", "a keyword after {SUBDOMAIN} or {FIRST_SUBDOMAIN} gave nothing for the request")
			}
			reqMsg(responseWriter, 500)
			return chosenPath{}, false
		}
	}
	// The fragment first: a "?" in it ("#tab?x=1") is no query
	rewriteResult, fragment := splitFragment(rewriteResult)
	rewriteResult, query := splitQuery(rewriteResult)
	switch rewriteResult[0] {
	case 'H', 'S':
		addVary(responseWriter.Header(), vary)
		rewriteRedirect(rewriteResult[0] == 'S', rewriteResult[1:], query, fragment, joinedSite(site.siteSubdomain, site.siteDomain), matchedRewrite, responseWriter, request)
		return chosenPath{}, false
	case 'N':
		// Without its fragment, which a browser never sends: "/index.html#top" served no file but one named so
		rewriteResult = rewriteResult[1:]
	}
	if rewriteResult == "" { // A rewrite whose placeholders expand to nothing
		rewriteResult = "/"
	}
	// Placeholders may have produced ".." or "\\": the target is cleaned as a request path
	cleanPath, ok := cleanRequestPath(rewriteResult)
	if !ok {
		addVary(responseWriter.Header(), vary)
		reqMsg(responseWriter, 404)
		return chosenPath{}, false
	}
	return chosenPath{path: cleanPath, query: strings.TrimPrefix(query, "?"), rewritten: true, match: matchedRewrite, requested: pathWithoutQuery, vary: vary}, true
}

// shortcutWords replaces the placeholders of a rewrite target, as stored ("N<path>", or "H"/"S" with the host for
// http:// and https://), for a request served by site. requestPath is the decoded, clean path that rewriteMatch, the
// matched rewrite key, was compared with. Each value is encoded for where it goes: in the path, segment by segment, keeping "/"; in the
// query, as one value; in the host, so that it can't change the shape of the URL. {REWRITE_COMPLEMENT} in the path
// takes the path alone, and in a redirection the request's query is added to the target's (an internal target
// already gets it). Unknown placeholders give nothing.
func shortcutWords(request *customNetHttp.Request, input string, site siteMatch, rewriteMatch string, requestPath string) string {
	target, _ := shortcutWordsChecked(request, input, site, rewriteMatch, requestPath)
	return target
}

// shortcutWordsChecked is shortcutWords, and whether the host of a redirection keeps the rule of the labels that the
// client may choose ({SUBDOMAIN}, {FIRST_SUBDOMAIN}) with the values of this request, as expressionTarget checks it
// for an expression: after them, a "." and the rest of the host. textTargetProblem looks at the keywords written, and
// one that gives nothing for a request ({FIRST_DOMAIN} and {FIRST_SITE}, without an alias or a wildcard domain) left
// "https://{SUBDOMAIN}.{FIRST_DOMAIN}/" as the client's labels and a dot: the host that the client chose.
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
		// The first "}" after the "{", as the validator reads a target (unknownPlaceholder): with the first "}" of
		// all, one before the "{" ("/a}b/{DOMAIN}", accepted) left every placeholder of the target as it was written.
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
		if writer.position == targetInHost && value != "" { // One that gives nothing places nothing: what was before it still is
			if class, _ := expr.ClassOf(placeholder); class == expr.Labels {
				labels = 1
			} else {
				if labels == 1 { // Right after the labels, it would start another name with them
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

// labelsBeforeAnAliasKeyword reports whether the host of a redirection written as a text (as it is kept) has
// {SUBDOMAIN} or {FIRST_SUBDOMAIN}, a "." and then {FIRST_DOMAIN} or {FIRST_SITE}, which give nothing for a request
// that comes through no alias and no wildcard domain: those requests answer 500 (shortcutWordsChecked). Turbo warns of
// it when the rewrite is added or read: through an alias it is what is meant.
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

// textTargetProblem says why a target written as a text (as it is kept: "N/…", or "H" or "S" and the host) can't be
// answered, or "". As in an expression (§6.3 of the API), the host of a redirection only gets keywords of the names of
// the site, of its wildcards and of the rewrite's key: a keyword of what the client sends ({FILE}, {FIRST_REQUEST}…)
// there chose where the visitors go. {SUBDOMAIN} and {FIRST_SUBDOMAIN}, which a wildcard subdomain lets the client
// choose ("evil.example" of evil.example.mysite.com), only start the host, with a "." and the rest of it after them.
// And {TURBO_CURRENT_DIR} is never in a target: it put a folder of the server in a URL. Unknown keywords are
// unknownPlaceholder's.
func textTargetProblem(target string) string {
	if target == "" {
		return ""
	}
	inHost := target[0] == 'H' || target[0] == 'S'
	labels := 0 // In the host: 1 right after labels that the client may choose, 2 after them and a "."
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
	for { // As shortcutWords reads it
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
		if name == "REWRITE" { // A key of a rewrite always starts with "/": encoded in the host, it gave no URL
			return textTargetRewriteInTheHost
		}
		switch class, _ := expr.ClassOf(name); class {
		case expr.Labels:
			labels = 1
		case expr.Config, expr.Host:
			if labels == 1 { // "{SUBDOMAIN}{DOMAIN}": the client's labels would start another name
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

// labelsBeforeOneLabel reports whether the host of a redirection written as a text (as it is kept: "H" or "S" and the
// host) has {SUBDOMAIN} or {FIRST_SUBDOMAIN} followed by a "." and one label only, and nothing else: "{SUBDOMAIN}.com"
// passes textTargetProblem, but under a wildcard subdomain the visitor chooses that label, and so the whole domain
// (evil.yoursite.net to evil.com). Turbo warns of it (decision D6 of the review of v2.5): a site may want it, with a
// suffix of its own; the rest of the host is meant to be a domain of the site's.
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
		rest, _, _ = strings.Cut(rest, ":")  // Without its port
		rest = strings.TrimSuffix(rest, ".") // Nor the dot that may end a host, which is no label more
		if hasDot && rest != "" && !strings.ContainsAny(rest, ".{") {
			return true
		}
	}
	return false
}

// textTargetValueJoins reports whether a target written as a text (as it is kept) has, between a text that ends in
// "/" or "." and one that starts with the same character, only keywords that may give nothing for a request, as
// Program.ValueMayJoinTexts for an expression: "/{EXT}/x" is "//x" for a request without an extension, and
// "https://app.{SUBDOMAIN}.example.com/" a host with ".." in the site's root. Turbo warns of it when the rewrite is
// added or read: a path of the site is cleaned as a request's, a redirection gets its path as it is, and one whose
// host is left so answers 500.
func textTargetValueJoins(target string) bool {
	if target == "" {
		return false
	}
	var before byte // The last character of the last text, while only keywords that may give nothing follow it
	joins := func(literal string) bool {
		if literal == "" {
			return false
		}
		joined := (before == '/' || before == '.') && literal[0] == before
		before = literal[len(literal)-1]
		return joined
	}
	remaining := target[1:]
	for { // As shortcutWords reads it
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
		switch remaining[open+1 : closing] { // Those that always give something: nothing meets across them
		case "DOMAIN", "SITE", "WILDCARD_DOMAIN", "WILDCARD_SITE", "REWRITE", "FIRST_REQUEST":
			before = 0
		}
		remaining = remaining[closing+1:]
	}
	return joins(remaining)
}

// valueJoinsTextsWarning is the warning of a rewrite whose texts may meet as "//" or ".." where a value gives nothing
// (textTargetValueJoins, Program.ValueMayJoinTexts).
const valueJoinsTextsWarning = `Rewrite whose target has, between a "/" and a "/" (or a "." and a "."), only values that may give nothing for a request (EXT, FILE, a parameter…): for such a request the two meet as "//" or "..". A path of the site is cleaned as a request's (a ".." segment answers 404), a redirection keeps its path as it is, and one whose host is left so answers 500`

// textTargetLabelsAtTheEnd is why a host of a redirection can't end with the labels that the client may choose.
const textTargetLabelsAtTheEnd = "{SUBDOMAIN} and {FIRST_SUBDOMAIN}, which a wildcard lets the client choose, can't end the host of a redirection: write a \".\" and the rest of the host after them"

// textTargetRewriteInTheHost is why {REWRITE} can't be in the host of a redirection (as REWRITE in an expression).
const textTargetRewriteInTheHost = `{REWRITE} starts with "/": it can't be in the host of a redirection; write the host alone (the path asked for is added) or the path after it`

// targetPosition is where the next piece of a rewrite's target goes: the host of a redirection, the path, the query
// or the fragment.
type targetPosition uint8

const (
	targetInHost targetPosition = iota
	targetInPath
	targetInQuery
	targetInFragment
)

// targetWriter writes the target of a rewrite for a request: the texts written in the target as they are, and the
// values placed in it, each encoded for where it goes, so that no value changes the shape of the URL. A "/" of a
// text goes from the host to the path, a "?" to the query, and a "#" to the fragment, which nothing leaves (RFC 3986:
// a "/" or a "?" after it is the fragment's). The target starts with its mode ("N" for a path of the site, "H" or "S"
// for a redirection), which starts it in the path or in the host.
type targetWriter struct {
	request     *customNetHttp.Request
	result      strings.Builder
	position    targetPosition
	redirection bool
	addQuery    bool // The request's query goes at the end (REWRITE_COMPLEMENT in the path of a redirection)
	// The request's query goes at the end of the fragment (REWRITE_COMPLEMENT in the fragment of a redirection), where
	// it went before the fragment was told apart: "/legacy/a/b?x=1" to "#{REWRITE_COMPLEMENT}" is "#a/b?x=1"
	addQueryToFragment bool
}

func newTargetWriter(request *customNetHttp.Request, redirection bool) *targetWriter {
	writer := &targetWriter{request: request, position: targetInPath, redirection: redirection}
	if redirection {
		writer.position = targetInHost
	}
	return writer
}

// text writes a text of the target as it is.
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

// value writes the value of the placeholder name, encoded for where it goes: in the host, so that "/", "?" or "@"
// can't change the URL, and an IPv6 address between brackets; in the path and in the fragment, each segment, keeping
// "/"; in the query, as one value.
func (writer *targetWriter) value(name string, value string) {
	switch writer.position {
	case targetInHost:
		if ip := net.ParseIP(value); ip != nil && strings.IndexByte(value, ':') != -1 { // {DOMAIN} of the site * served by one
			writer.result.WriteString("[" + value + "]") // Encoded, "::1" was "%3A%3A1": no URL
			return
		}
		writer.result.WriteString(url.QueryEscape(value)) // A host name is left as it is; "/", "?" or "@" can't change the URL
	case targetInPath:
		if name == "REWRITE_COMPLEMENT" { // The path here; a redirection adds the query to the target's
			value, _ = writer.complementParts(value)
			writer.addQuery = writer.redirection // An internal target already gets the request's query (CGI, QUERY_STRING)
		}
		writePathSegments(&writer.result, value)
	case targetInFragment:
		// What follows a "#" is the fragment's, which a page reads as it is (the router of a page: "#/a/b?x=1"): a
		// value goes there as in the path, and REWRITE_COMPLEMENT brings the request's query to the end of the
		// fragment, as before the fragment was told apart (written as one value, "/legacy/a/b?x=1" to
		// "#{REWRITE_COMPLEMENT}" was "#a%2Fb%3Fx=1"). Nothing written after a "#" changes the URL; a "#" of its own is
		// encoded.
		if name == "REWRITE_COMPLEMENT" {
			value, _ = writer.complementParts(value)
			writer.addQueryToFragment = writer.redirection // An internal target is served without its fragment
		}
		writePathSegments(&writer.result, value)
	default:
		writer.result.WriteString(url.QueryEscape(value))
	}
}

// complementParts cuts the value of REWRITE_COMPLEMENT into its path and the query that the replacer adds to it, with
// its "?" (or ""): a "?" before that query comes from the decoded path (%3F), and is escaped with the path. In any
// capitals: an expression may have changed them (lower, upper), and the query goes on as the request sent it.
func (writer *targetWriter) complementParts(value string) (string, string) {
	if queryStart := strings.IndexByte(writer.request.RequestURI, '?'); queryStart != -1 {
		if query := writer.request.RequestURI[queryStart:]; len(value) >= len(query) && strings.EqualFold(value[len(value)-len(query):], query) {
			return value[:len(value)-len(query)], query
		}
	}
	return value, ""
}

// writePathSegments writes value encoded as the segments of a path, each with url.PathEscape, keeping its "/".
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

// writeQueryAsSent writes a query as the request sent it, its control characters encoded as in the rest of a target.
func writeQueryAsSent(result *strings.Builder, query string) {
	for i := 0; i < len(query); i++ {
		if c := query[i]; c < 0x20 || c == 0x7f {
			fmt.Fprintf(result, "%%%02X", c)
		} else {
			result.WriteByte(c)
		}
	}
}

// encoded writes, in the path, the query or the fragment, a text that urlencode made: only the characters that a URL
// never encodes and %XX, which change neither where it goes nor the shape of the URL. Written as a value, it was
// encoded again.
func (writer *targetWriter) encoded(text string) {
	writer.result.WriteString(text)
}

// finish returns the target, with the request's query at the end of its own, before its fragment, when a
// REWRITE_COMPLEMENT in the path of a redirection asked for it (after the fragment, it was the fragment's), and at the
// end of the fragment when one in the fragment did.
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

// querySeparator is what goes before a query added to text: "?", or "&" if text has a "?" already.
func querySeparator(text string) byte {
	if strings.IndexByte(text, '?') == -1 {
		return '?'
	}
	return '&'
}

// sortedKeys returns the keys of values in byte order.
func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// sortedKeyUnion returns the keys of both maps, each once, in byte order.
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
