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

package server

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"mime"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"turbo/customNetHttp"
)

const passwordHashIterations = 600000 // PBKDF2-HMAC-SHA256

var (
	// internalAuth authorizes the validators that Turbo runs itself, while loading turbo.config or once the API has
	// checked the request's password. It never leaves the process.
	internalAuth = newSessionToken()

	// verifiedPassword is the last password that matched panelPasswordHash, so checking it again costs no PBKDF2.
	verifiedPassword atomic.Pointer[passwordCheck]

	// verifiedLogin is verifiedPassword for logins, with the username: a wrong username must cost a PBKDF2 too, or the
	// timing would tell that the password is right.
	verifiedLogin atomic.Pointer[passwordCheck]

	// passwordHashSlots bounds the PBKDF2 checks at once to half the CPUs: failed logins don't take every core.
	passwordHashSlots = make(chan struct{}, max(1, runtime.NumCPU()/2))

	// derivePasswordKey is the PBKDF2 of every password hash and check (a variable for tests).
	derivePasswordKey = func(password string, salt []byte, iterations int, keyLength int) ([]byte, error) {
		return pbkdf2.Key(sha256.New, password, salt, iterations, keyLength)
	}
)

type passwordCheck struct {
	hash string   // panelPasswordHash it was checked against
	sum  [32]byte // SHA-256 of hash and password
}

// panelCredentials are the panel's username and the hash of its password. They change with the global lock held, and
// every session is closed with it.
type panelCredentials struct{ user, hash string }

// credentialsInUse returns the panel's credentials. Without the global lock, they may mix an old one and a new one.
func credentialsInUse() panelCredentials {
	return panelCredentials{panelUser.Get(), panelPasswordHash.Get()}
}

func console(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	prefixLen := len(adminPathPrefix) + 2
	if len(request.RequestURI) < prefixLen || request.RequestURI[:prefixLen] != "/"+adminPathPrefix+":" {
		return false
	}
	if request.Method == customNetHttp.MethodPost { // An action, or a login
		writeAfterBody(responseWriter, serverTimeLimits.Load())
		responseWriter = &panelAnswer{ResponseWriter: responseWriter}
	}

	// Also for the 404 outside PA: no framing, caching or guessing of types, and scripts only in the panel's pages
	// (panelCSP).
	panelHeaders := responseWriter.Header()
	panelHeaders.Set("X-Frame-Options", "DENY")
	panelHeaders.Set("Content-Security-Policy", panelCSP)
	panelHeaders.Set("Cache-Control", "no-store")
	panelHeaders.Set("X-Content-Type-Options", "nosniff")
	panelHeaders.Set("Referrer-Policy", "no-referrer")

	if !panelAllowed(request) { // PA: the panel answers only on the listed hosts or networks
		reqMsg(responseWriter, 404)
		return true
	}
	if request.TLS == nil && panelHTTPSRedirect(responseWriter, request) {
		return true
	}
	panelHSTS(responseWriter, request)

	request.RequestURI = cutAt(request.RequestURI[prefixLen:], '?')

	if consoleActions(request.RequestURI, responseWriter, request) {
		return true
	}
	if request.RequestURI == "" {
		request.RequestURI = panelPageName
	}
	consoleFiles(adminPathPrefix, request.RequestURI, responseWriter, request)
	return true
}

// panelAnswer gives the answer to an action of the panel WT from when it starts: counted from the request, a long
// action (a large site deleted) would be done and its answer cut. Until then, only RT limits it, while the body
// arrives.
type panelAnswer struct {
	customNetHttp.ResponseWriter
	started bool
}

// start gives the answer its time, once.
func (answer *panelAnswer) start() {
	if !answer.started {
		answer.started = true
		writeWithin(answer.ResponseWriter, serverTimeLimits.Load().WT)
	}
}

func (answer *panelAnswer) WriteHeader(status int) {
	answer.start()
	answer.ResponseWriter.WriteHeader(status)
}

func (answer *panelAnswer) Write(data []byte) (int, error) {
	answer.start()
	return answer.ResponseWriter.Write(data)
}

// Unwrap lets ResponseController reach the connection's writer.
func (answer *panelAnswer) Unwrap() customNetHttp.ResponseWriter { return answer.ResponseWriter }

// panelHSTS sets Strict-Transport-Security over TLS: a year on a host of PA that a certificate covers; max-age=0 where
// none does, so that the browser can come back by HTTP; none on the other hosts. The actions that may take the
// certificate away, or the host out of PA, call it again before they answer, or the year already set would keep the
// administrator's browser out.
func panelHSTS(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	if request.TLS == nil {
		return
	}
	hostName := panelHostName(request)
	switch {
	case certificateFor(hostName) == nil:
		responseWriter.Header().Set("Strict-Transport-Security", "max-age=0")
	case panelAccess.Load().hosts[hostName]:
		responseWriter.Header().Set("Strict-Transport-Security", "max-age=31536000")
	default: // Drops the year set as the request came in, if the action took the host out of PA
		responseWriter.Header().Del("Strict-Transport-Security")
	}
}

// panelHTTPSRedirect sends a panel request that came over HTTP to HTTPS, when a certificate covers its host and HTTPS
// is open. 308, for what isn't GET or HEAD, keeps the method and the body.
func panelHTTPSRedirect(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	hostname := hostWithoutPort(request)
	if certificateFor(hostname) == nil || !httpsListening.Load() {
		return false
	}
	code := customNetHttp.StatusPermanentRedirect
	if request.Method == customNetHttp.MethodGet || request.Method == customNetHttp.MethodHead {
		code = customNetHttp.StatusMovedPermanently
	}
	customNetHttp.Redirect(responseWriter, request, "https://"+hostname+httpsPortSuffix()+request.RequestURI, code)
	return true
}

// panelCSP is the Content-Security-Policy of what the panel's origin answers besides its pages. An error template is
// HTML, and a script in it could read the panel: without scripts, frames, forms or plugins, it keeps its styles and
// data: images.
const panelCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// panelPageCSP is the Content-Security-Policy of a panel file served from the turbo.dev/ folder: its scripts aren't
// known, so only framing is refused. Such a page can set its own with a <meta> (README).
const panelPageCSP = "frame-ancestors 'none'"

// embeddedPageCSPs are the Content-Security-Policy of each embedded page of the panel, by its path in embeddedGUI: only
// its own inline script and style, by their hashes, and the panel's files, so that a value shown without escaping can't
// run.
var embeddedPageCSPs = sync.OnceValue(func() map[string]string {
	policies := make(map[string]string)
	_ = fs.WalkDir(embeddedGUI, ".", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(name, ".html") {
			if page, readErr := fs.ReadFile(embeddedGUI, name); readErr == nil {
				policies[name] = strictPageCSP(page)
			}
		}
		return nil
	})
	return policies
})

// inlineHashes are the CSP sources ('sha256-…') of the contents of the elements <tag> of page, written without
// attributes (a test checks that there is no other kind).
func inlineHashes(page []byte, tag string) []string {
	var sources []string
	open, close := []byte("<"+tag+">"), []byte("</"+tag+">")
	for rest := page; ; {
		start := bytes.Index(rest, open)
		if start == -1 {
			break
		}
		rest = rest[start+len(open):]
		end := bytes.Index(rest, close)
		if end == -1 {
			break
		}
		sum := sha256.Sum256(rest[:end])
		sources = append(sources, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
		rest = rest[end+len(close):]
	}
	return sources
}

// strictPageCSP is the Content-Security-Policy of an embedded page of the panel (embeddedPageCSPs).
func strictPageCSP(page []byte) string {
	scripts := inlineHashes(page, "script")
	if len(scripts) == 0 {
		scripts = []string{"'none'"}
	}
	styles := append([]string{"'self'"}, inlineHashes(page, "style")...)
	return "default-src 'none'; script-src " + strings.Join(scripts, " ") + "; style-src " + strings.Join(styles, " ") +
		"; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"
}

// panelPageWriter sets the policy of a panel file only when it is served: an error written in its place keeps panelCSP.
type panelPageWriter struct {
	customNetHttp.ResponseWriter
	policy      string
	wroteHeader bool
}

func (w *panelPageWriter) WriteHeader(code int) {
	if !w.wroteHeader && code < 300 {
		w.Header().Set("Content-Security-Policy", w.policy)
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *panelPageWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(customNetHttp.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

// Unwrap lets ResponseController reach the connection's writer.
func (w *panelPageWriter) Unwrap() customNetHttp.ResponseWriter { return w.ResponseWriter }

func consoleFiles(panelName string, requestPath string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	writer := &panelPageWriter{ResponseWriter: responseWriter, policy: panelPageCSP}
	responseWriter = writer
	// The rules of a site's files: without them, a path could leave turbo.dev/<panel>/ (on Windows, one with a leading
	// "/" may be a network path) or open a device.
	cleanPath, ok := cleanRequestPath("/" + requestPath)
	if !ok {
		reqMsg(responseWriter, 404)
		return
	}
	// A file in turbo.dev/<panel>/ replaces the embedded one; what is missing there comes from the embedded copy.
	devPath := sitesDir.Get() + putSlash(devGUIDirName) + putSlash(panelName) + cleanPath[1:]
	if info, err := os.Stat(devPath); err == nil && info.Mode().IsRegular() {
		customNetHttp.ServeFile(responseWriter, request, devPath)
		return
	}

	embeddedName := path.Join(devGUIDirName, panelName, cleanPath)
	if content, err := fs.ReadFile(embeddedGUI, embeddedName); err == nil {
		writer.policy = panelCSP // A stylesheet, a font or an image: no scripts
		if policy, page := embeddedPageCSPs()[embeddedName]; page {
			writer.policy = policy
		}
		customNetHttp.ServeContent(responseWriter, request, requestPath, time.Time{}, bytes.NewReader(content))
		return
	}

	reqMsg(responseWriter, 404)
}

// The panel session cookie, over HTTP and over TLS. Browsers only take a "__Host-" cookie from the host itself, so
// another subdomain can't set it. Its path is "/" because one for "/admin:" wouldn't be sent to "/admin:inside:..."
// (RFC 6265); dynamic removes it before running a CGI.
const (
	sessionCookieName    = "turbo_session"
	sessionCookieNameTLS = "__Host-turbo_session"
)

// Seconds that a session lasts without requests, and at most, so that a stolen token can't be kept alive forever.
const (
	sessionLifetime    = 600
	sessionMaxLifetime = 12 * 3600
)

// loginMaxBodyBytes bounds the body of a login, which is read before anything is checked.
const loginMaxBodyBytes = 4096

// sessionCookie returns the Set-Cookie value for the panel session, without Max-Age, as the server renews the session
// on each request. deleteIt expires it at once.
func sessionCookie(token string, deleteIt bool, request *customNetHttp.Request) string {
	name := sessionCookieName
	if request.TLS != nil {
		name = sessionCookieNameTLS
	}
	cookie := name + "=" + token + "; Path=/; HttpOnly; SameSite=Strict"
	if deleteIt {
		cookie += "; Max-Age=0"
	}
	if request.TLS != nil {
		cookie += "; Secure"
	}
	return cookie
}

// sessionKey is the key of a session in signedInTokens. Neither part has the separator: no other IP and token make the
// same key.
func sessionKey(clientIP string, token string) string {
	return clientIP + "|" + token
}

// panelSession finds the session of a panel request, of the client's IP: in any session cookie (one set by another
// subdomain may come first), or in the "ok" header of API clients, never in the URL. key is "" without one; hasCookie
// says that the request had a session cookie, valid or not.
func panelSession(request *customNetHttp.Request, clientIP string) (key string, viaCookie bool, hasCookie bool) {
	now := time.Now().Unix()
	globalMutex.RLock()
	defer globalMutex.RUnlock()
	valid := func(token string) bool {
		expiry, found := signedInTokens[sessionKey(clientIP, token)]
		return token != "" && found && expiry > now
	}
	for _, cookie := range request.Cookies() {
		if cookie.Name != sessionCookieName && cookie.Name != sessionCookieNameTLS {
			continue
		}
		// The cookie of HTTP has no Secure, so the browser also sends it in the clear: over TLS it is no session.
		if request.TLS != nil && cookie.Name == sessionCookieName {
			continue
		}
		hasCookie = true
		if valid(cookie.Value) {
			return sessionKey(clientIP, cookie.Value), true, true
		}
	}
	if token := request.Header.Get(sessionHeaderName); valid(token) {
		return sessionKey(clientIP, token), false, hasCookie
	}
	return "", false, hasCookie
}

// loginRequired answers a panel request without an open session. The GUI looks for the header, and other pages for the
// body.
func loginRequired(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) {
	responseWriter.Header().Set("X-Turbo-Login", "required")
	consoleHTMLRedir("/"+adminPathPrefix+":", responseWriter)
}

// sessionStillOpen reports whether the session key is still open. An action checks it again once its body has arrived,
// and when it is applied (panelAction).
func sessionStillOpen(key string) (open bool) {
	withReadLock(func() { open = sessionOpenLocked(key) })
	return open
}

// sessionOpenLocked is sessionStillOpen for callers that hold the global lock.
func sessionOpenLocked(key string) bool {
	expiry, found := signedInTokens[key]
	return found && expiry > time.Now().Unix()
}

// renewSession extends a session by sessionLifetime from now, unless it was closed meanwhile. Only requests of the
// panel's own origin, or without Sec-Fetch-Site (API clients), renew it: a resource of the panel loaded by another page
// doesn't.
func renewSession(key string, request *customNetHttp.Request) {
	if fetchSite := request.Header.Get("Sec-Fetch-Site"); fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
		return
	}
	beforeSessionRenewal()
	now := time.Now().Unix()
	withGlobalLock(func() {
		if expiry, found := signedInTokens[key]; found && expiry > now {
			renewed := now + sessionLifetime
			if deadline, bounded := sessionDeadlines[key]; bounded && renewed > deadline {
				renewed = deadline // Never past sessionMaxLifetime from the login
			}
			signedInTokens[key] = renewed
		}
	})
}

// closeSessionsLocked closes every session, with the lock that changes the credentials (panelAction). Callers hold the
// global lock.
func closeSessionsLocked() {
	clear(signedInTokens)
	clear(sessionDeadlines)
}

// openSessionLocked opens a session for clientIP and returns its token. Callers hold the global lock.
func openSessionLocked(clientIP string) string {
	token := newSessionToken()
	now := time.Now().Unix()
	key := sessionKey(clientIP, token)
	signedInTokens[key] = now + sessionLifetime
	sessionDeadlines[key] = now + sessionMaxLifetime
	return token
}

// panelAction is an action of the panel on its way to be applied. Its session may be closed while its password is
// checked or the lock is waited for, so it is applied with the global lock and only if the session is still open
// (whileOpen). That vouches for its password too: whatever changes the credentials closes every session with that same
// lock.
type panelAction struct {
	responseWriter customNetHttp.ResponseWriter
	request        *customNetHttp.Request
	session        string    // Its key in signedInTokens
	viaCookie      bool      // It came in the cookie, not in the "ok" header
	renewed        time.Time // When it was last renewed: by the request, and then by an upload (keepSession)
}

// msgSessionEnded is why an action isn't applied when its session is no longer open. The client gets loginRequired
// instead (refused).
const msgSessionEnded = "The session has ended"

// errSessionEnded is msgSessionEnded for the reload of a setM (setSitesDir).
var errSessionEnded = errors.New("the session has ended")

// beforeActionApplied runs right before an action takes the global lock to be applied (a hook for tests).
var beforeActionApplied = func() {}

// whileOpen makes check, which runs with the global lock, run only if the session of the action is open.
func (action *panelAction) whileOpen(check func() (bool, string)) func() (bool, string) {
	beforeActionApplied()
	return func() (bool, string) {
		if !sessionOpenLocked(action.session) {
			return false, msgSessionEnded
		}
		return check()
	}
}

// lockedCheck is the package's lockedCheck, while the session of the action is open.
func (action *panelAction) lockedCheck(check func() (bool, string)) (bool, string) {
	return lockedCheck(action.whileOpen(check))
}

// lockedCheckLooking is the package's lockedCheckLooking, while the session of the action is open.
func (action *panelAction) lockedCheckLooking(look *diskLook, check func() (bool, string)) (bool, string) {
	return lockedCheckLooking(look, action.whileOpen(check))
}

// refused answers an action that wasn't applied: with message or, if its session was closed, as a request without one.
func (action *panelAction) refused(message string) {
	if !sessionStillOpen(action.session) {
		loginRequired(action.responseWriter, action.request)
		return
	}
	badReq(action.responseWriter, message)
}

// renewCredentialsSessionLocked closes every session, so that a stolen copy of a token is worth nothing, and opens a
// new one for the client of the action. Its token goes in the cookie and, only for an API client, in the "ok" header: a
// page's scripts can read a header, never the HttpOnly cookie. Callers hold the global lock.
func (action *panelAction) renewCredentialsSessionLocked() {
	closeSessionsLocked()
	token := openSessionLocked(ipAddr(action.request.RemoteAddr))
	action.responseWriter.Header().Add("Set-Cookie", sessionCookie(token, false, action.request))
	if !action.viaCookie {
		action.responseWriter.Header().Set(sessionHeaderName, token)
	}
}

// sameOriginRequest reports whether the browser says the request comes from the panel's own origin. SameSite=Strict
// doesn't stop other subdomains, so the actions authenticated with the cookie need this (CSRF). It can't tell the panel
// from a page of the same host: that needs a host of its own in PA (warnPanelOrigin).
func sameOriginRequest(request *customNetHttp.Request) bool {
	if fetchSite := request.Header.Get("Sec-Fetch-Site"); fetchSite != "" {
		return fetchSite == "same-origin" || fetchSite == "none"
	}
	return originMatches(request, request.Header.Get("Origin"))
}

// originMatches reports whether origin, an Origin header, is the request's own: its scheme, and its host in canonical
// form, as the request's Host already is.
func originMatches(request *customNetHttp.Request, origin string) bool {
	scheme := "http://"
	if request.TLS != nil {
		scheme = "https://"
	}
	if len(origin) <= len(scheme) || !strings.EqualFold(origin[:len(scheme)], scheme) {
		return false
	}
	host, valid := canonicalHost(origin[len(scheme):])
	return valid && host == request.Host
}

// crossOriginRequest reports whether the browser says the request comes from another origin; curl or a script says
// nothing. SameSite doesn't guard a login, which needs no session: any page could make the administrator's browser fail
// logins until its IP is locked out.
func crossOriginRequest(request *customNetHttp.Request) bool {
	if fetchSite := request.Header.Get("Sec-Fetch-Site"); fetchSite != "" {
		return fetchSite != "same-origin" && fetchSite != "none"
	}
	if origin := request.Header.Get("Origin"); origin != "" {
		return !originMatches(request, origin)
	}
	return false
}

func consoleActions(actionPath string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	colonIdx := strings.IndexByte(actionPath, ':')
	if colonIdx != -1 {
		request.RequestURI = request.RequestURI[colonIdx+1:]
		actionPath = actionPath[:colonIdx]
	}
	withoutAction := request.RequestURI == "" // The page, for a GET
	if withoutAction {
		request.RequestURI = panelPageName
	}

	// main's periodic task removes the expired sessions, which aren't valid: a panel request takes no lock for that.
	clientIP := ipAddr(request.RemoteAddr)
	currentSession, fromCookie, hasSessionCookie := panelSession(request, clientIP)
	isSessionValid := currentSession != ""

	switch actionPath {
	case "signout":
		if request.Method != customNetHttp.MethodPost { // A link or an image of another page doesn't sign out
			return false
		}
		if hasSessionCookie && !sameOriginRequest(request) { // Another page can't close the session
			reqMsg(responseWriter, 403)
			return true
		}
		if isSessionValid {
			withGlobalLock(func() { delete(signedInTokens, currentSession); delete(sessionDeadlines, currentSession) })
		}
		if hasSessionCookie { // Without one there is nothing to delete, and the form of another page, sent without it, must not delete it
			responseWriter.Header().Add("Set-Cookie", sessionCookie("", true, request))
		}

		consoleHTMLRedir("/"+adminPathPrefix+":", responseWriter)
		return true

	case adminInsideName:
		if isSessionValid {
			if fromCookie && request.Method == customNetHttp.MethodPost && !sameOriginRequest(request) {
				reqMsg(responseWriter, 403)
				return true
			}
			renewSession(currentSession, request)

			if withoutAction && request.Method == customNetHttp.MethodPost { // No action to take
				reqMsg(responseWriter, 400)
				return true
			}
			if consoleActionsAPI(request.RequestURI, currentSession, fromCookie, responseWriter, request) {
				return true
			}

			consoleFiles(adminInsideName, request.RequestURI, responseWriter, request)
			return true
		}
		loginRequired(responseWriter, request)
		return true
	case "":
		// Login: only POST /admin:, with the credentials in a small body, never in the URL, which turbo.visits records.
		if request.Method != customNetHttp.MethodPost || colonIdx != -1 { // Not "/admin::..."
			return false
		}
		if crossOriginRequest(request) { // Before the body is read, and without counting a failure
			reqMsg(responseWriter, 403)
			return true
		}
		request.Body = customNetHttp.MaxBytesReader(unwrapped(responseWriter), request.Body, loginMaxBodyBytes)
		err := request.ParseForm() // ParseMultipartForm drops its error for a urlencoded body
		if err == nil {
			if err = request.ParseMultipartForm(loginMaxBodyBytes); err == customNetHttp.ErrNotMultipart {
				err = nil
			}
		}
		writeWithin(responseWriter, 0) // The check of the password is Turbo's (panelAnswer)
		if err != nil {
			var tooLarge *customNetHttp.MaxBytesError
			if errors.As(err, &tooLarge) || errors.Is(err, customNetHttp.ErrMessageTooLarge) {
				reqMsg(responseWriter, 413)
			} else {
				reqMsg(responseWriter, 400)
			}
			return true
		}
		_, hasUser := request.PostForm["u"]
		_, hasPassword := request.PostForm["p"]
		if hasUser && hasPassword {
			attempt, retryAfter := startLoginAttempt(clientIP)
			if retryAfter > 0 { // no PBKDF2 for a blocked IP
				responseWriter.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
				reqMsg(responseWriter, 429)
				return true
			}
			// Only from this machine: whoever reaches a Turbo just installed, or one that lost its credentials, would
			// get in. And not for the script of a site, which would have every other one.
			opens := request.PostForm["p"][0] != defaultPanelPassword || localUnproxied(request, clientIP) && !openedByScript(request)
			token, loginOK, busy := signIn(request.PostForm["u"][0], request.PostForm["p"][0], clientIP, opens)
			if busy {
				finishLoginAttempt(attempt, false)
				responseWriter.Header().Set("Retry-After", "2")
				reqMsg(responseWriter, 503)
				return true
			}
			if loginOK && !opens {
				finishLoginAttempt(attempt, false) // Not a failure
				responseWriter.Header().Set("X-Turbo-Login", "local-only")
				responseWriter.Header().Set("Content-Type", "text/plain; charset=utf-8")
				responseWriter.WriteHeader(403)
				_, _ = io.WriteString(responseWriter, defaultPasswordLocalOnly) // A client that went away has no one left to tell
				return true
			}
			if loginOK {
				finishLoginAttempt(attempt, false)
				forgetLoginFailures(clientIP)
				// API clients take the token from the body. A browser's page gets "ok" alone, as its scripts can read
				// the body but never the HttpOnly cookie. It is known by Sec-Fetch-Site or, where the browser doesn't
				// send it (HTTP on a host other than localhost), by the Origin of its POST.
				responseWriter.Header().Add("Set-Cookie", sessionCookie(token, false, request))
				if request.Header.Get("Sec-Fetch-Site") != "" || request.Header.Get("Origin") != "" {
					token = ""
				}
				respond(responseWriter, sessionHeaderName+token)
			} else {
				finishLoginAttempt(attempt, true)
				responseWriter.WriteHeader(403)
			}
			return true
		}
		reqMsg(responseWriter, 400) // A login without its credentials (API §10)
		return true
	}
	return false
}

// Failed logins per client: after loginMaxFailures within loginFailureWindow, it gets 429 without any PBKDF2, for a
// time that doubles with each block up to loginLongestBlock. The attempts still being checked count too, so that
// concurrent ones can't add up to more.
const (
	loginMaxFailures   = 5
	loginFailureWindow = 10 * time.Minute
	loginFirstBlock    = time.Minute
	loginLongestBlock  = 15 * time.Minute
)

type loginFailures struct {
	count        int       // Failures in the current window
	inFlight     int       // Attempts started and not finished
	windowEnd    time.Time // End of the window, which starts at its first failure
	blocks       int       // Blocks so far, for the next one's length
	blockedUntil time.Time
}

var (
	loginFailuresMutex sync.Mutex // Guards the failed logins, loginTrusted and sessionPasswordChecks, apart from globalMutex
	loginFailuresByIP  = make(map[string]*loginFailures)
	// loginFailuresPeak is the most entries loginFailuresByIP has had. Go never gives back the room of a map, so
	// cleanLoginFailures makes it anew once it holds far fewer.
	loginFailuresPeak int
)

// loginFailuresLimit bounds loginFailuresByIP against a burst of addresses: beyond it, new clients share
// loginOverflowKey, except the trusted ones. A variable for tests.
var loginFailuresLimit = 100000

// loginOverflowKey is no IP nor network. Its limit is that of a network (loginMaxNetworkFailures).
const loginOverflowKey = "*"

// loginMaxNetworkFailures is how many failed logins an IPv6 /48 may make within loginFailureWindow: one client can have
// a whole /48, which is 65 536 /64s, each with its own loginMaxFailures.
const loginMaxNetworkFailures = 20

// loginLimit is a count of failed logins and its limit: that of a client (an IPv4 address or an IPv6 /64) or of its
// /48.
type loginLimit struct {
	key string
	max int
}

// loginTrustDuration is how long a client (limiterKey) is trusted after a correct login: its logins skip the limit of
// its /48, which a neighbour could hold, and may take passwordReservedSlot.
const loginTrustDuration = 12 * time.Hour

// loginTrusted are the trusted clients (limiterKey), each until when. Guarded by loginFailuresMutex.
var loginTrusted = make(map[string]time.Time)

// trustedClientLocked reports whether the client of ip is trusted. Callers hold loginFailuresMutex.
func trustedClientLocked(ip string) bool {
	until, found := loginTrusted[limiterKey(ip)]
	return found && time.Now().Before(until)
}

// trustedClient reports whether the client of ip is trusted (loginTrustDuration).
func trustedClient(ip string) bool {
	loginFailuresMutex.Lock()
	defer loginFailuresMutex.Unlock()
	return trustedClientLocked(ip)
}

// loginLimitsLocked are the counts a login attempt of ip goes into: its client's and, unless it is trusted, its /48's.
// Callers hold loginFailuresMutex.
func loginLimitsLocked(ip string) []loginLimit {
	limits := []loginLimit{{limiterKey(ip), loginMaxFailures}}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil && !trustedClientLocked(ip) {
		limits = append(limits, loginLimit{parsed.Mask(net.CIDRMask(48, 128)).String() + "/48", loginMaxNetworkFailures})
	}
	return limits
}

// loginAttempt is the counts a login attempt entered, which finishLoginAttempt leaves. Worked out again then, they
// would lack the /48 of a client trusted meanwhile, left with an attempt in flight forever.
type loginAttempt []loginLimit

// startLoginAttempt starts a login attempt of ip, which finishLoginAttempt must end, and returns it and 0; or, without
// starting it, the seconds to wait: the longest of the blocks that hold it, and passwordSlotWait while the failures and
// the attempts being checked reach a limit.
func startLoginAttempt(ip string) (loginAttempt, int64) {
	loginFailuresMutex.Lock()
	defer loginFailuresMutex.Unlock()
	limits := loginLimitsLocked(ip)
	if len(loginFailuresByIP) >= loginFailuresLimit && !trustedClientLocked(ip) {
		// Full: the counts without an entry go to the shared one
		shared := false
		kept := make([]loginLimit, 0, len(limits))
		for _, limit := range limits {
			if _, found := loginFailuresByIP[limit.key]; found {
				kept = append(kept, limit)
			} else if !shared {
				kept, shared = append(kept, loginLimit{loginOverflowKey, loginMaxNetworkFailures}), true
			}
		}
		limits = kept
	}
	now, wait := time.Now(), time.Duration(0)
	// Looked at before any entry is made: an attempt refused by a block of its /48 must not leave one for its /64
	for _, limit := range limits {
		failures, found := loginFailuresByIP[limit.key]
		if !found {
			continue // No failures nor attempts: nothing holds it
		}
		wait = max(wait, failures.blockedUntil.Sub(now))
		count := failures.count
		if now.After(failures.windowEnd) {
			count = 0 // The next failure opens a new window
		}
		if count+failures.inFlight >= limit.max {
			wait = max(wait, passwordSlotWait)
		}
	}
	if wait > 0 {
		return nil, int64((wait + time.Second - 1) / time.Second)
	}
	for _, limit := range limits {
		failures, found := loginFailuresByIP[limit.key]
		if !found {
			failures = &loginFailures{}
			loginFailuresByIP[limit.key] = failures
		}
		if now.After(failures.windowEnd) {
			failures.count = 0
		}
		failures.inFlight++
	}
	loginFailuresPeak = max(loginFailuresPeak, len(loginFailuresByIP))
	return limits, 0
}

// finishLoginAttempt ends an attempt and, if it failed, counts the failure, and blocks what reaches its limit. The
// lines of turbo.denials are written once loginFailuresMutex is released: a slow disk would hold every login.
func finishLoginAttempt(attempt loginAttempt, failed bool) {
	var denials []string
	defer func() {
		for _, line := range denials {
			serverWriteLogs(denialsLogName, nil, 0, line)
		}
	}()
	loginFailuresMutex.Lock()
	defer loginFailuresMutex.Unlock() // Runs before the lines are written
	now := time.Now()
	for _, limit := range attempt {
		failures, found := loginFailuresByIP[limit.key]
		if !found {
			continue
		}
		failures.inFlight = max(failures.inFlight-1, 0)
		if !failed {
			continue
		}
		if now.After(failures.windowEnd) {
			failures.count, failures.windowEnd = 0, now.Add(loginFailureWindow)
		}
		if failures.count++; failures.count < limit.max {
			continue
		}
		block := min(loginFirstBlock<<min(failures.blocks, 4), loginLongestBlock)
		failures.blocks++
		failures.count, failures.windowEnd, failures.blockedUntil = 0, now, now.Add(block)
		denials = append(denials, limit.key+" login denial "+block.String())
	}
}

// forgetLoginFailures clears, after a correct login, the failures of the client of ip, not those of its /48, which
// others may share, and trusts it for loginTrustDuration.
func forgetLoginFailures(ip string) {
	loginFailuresMutex.Lock()
	delete(loginFailuresByIP, limiterKey(ip))
	loginTrusted[limiterKey(ip)] = time.Now().Add(loginTrustDuration)
	loginFailuresMutex.Unlock()
}

// cleanLoginFailures forgets, periodically, the entries whose window and block ended more than loginLongestBlock ago,
// the trusts that ended and the password checks of closed sessions.
func cleanLoginFailures() {
	live := make(map[string]bool)
	withReadLock(func() { // The sessions still open, whose wrong current passwords are kept
		for session := range signedInTokens {
			live[session] = true
		}
	})
	loginFailuresMutex.Lock()
	defer loginFailuresMutex.Unlock()
	now := time.Now()
	forgetBefore := now.Add(-loginLongestBlock)
	for ip, failures := range loginFailuresByIP {
		if failures.inFlight == 0 && failures.windowEnd.Before(forgetBefore) && failures.blockedUntil.Before(forgetBefore) {
			delete(loginFailuresByIP, ip)
		}
	}
	// Far fewer than at its peak: made anew (loginFailuresPeak)
	if loginFailuresPeak >= 1024 && len(loginFailuresByIP)*8 < loginFailuresPeak {
		kept := make(map[string]*loginFailures, len(loginFailuresByIP))
		for ip, failures := range loginFailuresByIP {
			kept[ip] = failures
		}
		loginFailuresByIP, loginFailuresPeak = kept, len(kept)
	}
	for client, until := range loginTrusted {
		if now.After(until) {
			delete(loginTrusted, client)
		}
	}
	for session, checks := range sessionPasswordChecks {
		if !live[session] && checks.inFlight == 0 {
			delete(sessionPasswordChecks, session)
		}
	}
}

// defaultPasswordCheck says whether a hash of the panel's password is that of the default one.
type defaultPasswordCheck struct {
	hash    string
	matches bool
}

var lastDefaultPasswordCheck atomic.Pointer[defaultPasswordCheck]

// defaultPasswordInUse reports whether the panel still has the default password. Only the first time that a password is
// looked at costs a PBKDF2: callers don't hold the global lock.
func defaultPasswordInUse() bool {
	hash := panelPasswordHash.Get()
	if last := lastDefaultPasswordCheck.Load(); last != nil && last.hash == hash {
		return last.matches
	}
	matches, _ := passwordMatchesHash(hash, defaultPanelPassword, 0, true, false)
	lastDefaultPasswordCheck.Store(&defaultPasswordCheck{hash, matches})
	return matches
}

// defaultPasswordJSON is "DEF", for the "." of what the panel gets: "1" while the panel has the default password.
// turbo.config doesn't have it.
func defaultPasswordJSON(forPanel bool) string {
	if !forPanel {
		return ""
	}
	if last := lastDefaultPasswordCheck.Load(); last != nil && last.matches && last.hash == panelPasswordHash.Get() {
		return `,"DEF":"1"`
	}
	return `,"DEF":"0"`
}

// warnDefaultCredentials logs when the panel still has the default password, with the default username or another.
func warnDefaultCredentials() {
	switch {
	case !defaultPasswordInUse():
	case panelUser.Get() == defaultPanelUser:
		slog.Warn("The default credentials (Turbo/Admin) are in use: change them from the panel or with TURBO_USER and TURBO_PASSWORD.")
	default:
		slog.Warn("The default password (Admin) is in use: change it from the panel or with TURBO_PASSWORD.")
	}
}

// panelUserValid says whether a panel username can be used and saved as "U": 1 to 24 bytes, without control characters.
func panelUserValid(user string) bool {
	return len(user) >= 1 && len(user) <= 24 && textAllowed(user, false)
}

func consoleHTMLRedir(redirectURL string, responseWriter customNetHttp.ResponseWriter) {
	responseWriter.Header().Set(contentTypeHeader, "text/html; charset=UTF-8")
	respond(responseWriter, "<meta http-equiv='refresh' content='0; URL="+redirectURL+"'/>")
}

// panelAccessList is the parsed "PA" setting: the hosts the panel answers on, and the client networks it answers to.
// Empty, it restricts nothing.
type panelAccessList struct {
	setting  string
	hosts    map[string]bool
	networks []*net.IPNet
	ipHosts  []string // Hosts that are IP addresses, compared with Host as any host (not with the client's IP)
}

var panelAccess atomic.Pointer[panelAccessList]

func init() {
	panelAccess.Store(&panelAccessList{})
}

// parsePanelAccess reads "PA": comma-separated hosts and CIDR networks; with both kinds, a request needs both. "" or
// "*" means no restriction. The client chooses the Host header: a host gives the panel an origin of its own, and
// networks are what limits who can reach it.
func parsePanelAccess(setting string) (*panelAccessList, string) {
	list := &panelAccessList{hosts: make(map[string]bool)}
	setting = strings.TrimSpace(setting)
	if setting == "" || setting == "*" {
		return list, ""
	}
	if len(setting) > 1024 {
		return nil, "List too long"
	}
	var entries []string
	for _, entry := range strings.Split(setting, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		switch {
		case entry == "*": // Alone it means no restriction; in a list it would match nothing
			return nil, "The * wildcard is only valid as the only value (no restriction)"
		case strings.IndexByte(entry, '*') != -1: // The Host is compared exactly: a wildcard would never match
			return nil, "Wildcards not allowed in panel hosts: " + entry
		case strings.IndexByte(entry, '/') != -1:
			_, network, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, "Invalid network: " + entry
			}
			list.networks = append(list.networks, network)
		default:
			if address, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(entry, "["), "]")); err == nil {
				entry = address.Unmap().String() // As panelAllowed compares it: "[::1]" and "::1" are the same host
				list.ipHosts = append(list.ipHosts, entry)
			} else if valid, _ := hostOk(entry); !valid {
				return nil, "Invalid host: " + entry
			}
			list.hosts[entry] = true
		}
		entries = append(entries, entry)
	}
	if len(entries) > 32 {
		return nil, "More than 32 hosts or networks"
	}
	list.setting = strings.Join(entries, ",")
	return list, ""
}

// isClientIP reports whether denying ip would deny the client of the request: a denial covers the /64 of an IPv6
// address.
func isClientIP(ip string, request *customNetHttp.Request) bool {
	denied := net.ParseIP(strings.TrimSpace(ip))
	return denied != nil && limiterKey(ipAddr(denied.String())) == limiterKey(ipAddr(request.RemoteAddr))
}

// panelAllowed reports whether "PA" lets this request reach the panel.
func panelAllowed(request *customNetHttp.Request) bool {
	return panelAccessProblem(panelAccess.Load(), request) == ""
}

// panelAccessProblem says why list leaves the request out (its host, or its IP), or "" if it lets it in.
func panelAccessProblem(list *panelAccessList, request *customNetHttp.Request) string {
	hostName := panelHostName(request)
	if len(list.hosts) > 0 && !list.hosts[hostName] {
		return "the host " + hostName + " is not in the list"
	}
	if len(list.networks) == 0 {
		return ""
	}
	// DNS rebinding: a page whose name then resolves to Turbo, loaded by someone in those networks, would reach the
	// panel on its own origin. No page can take an IP address or localhost.
	if _, notAddress := netip.ParseAddr(hostName); len(list.hosts) == 0 && notAddress != nil && hostName != "localhost" {
		return "the host " + hostName + " is a name, and PA only has networks: use an IP address, or add the host to PA"
	}
	clientIP := net.ParseIP(ipAddr(request.RemoteAddr))
	for _, network := range list.networks {
		if clientIP != nil && network.Contains(clientIP) {
			return ""
		}
	}
	return "the IP " + ipAddr(request.RemoteAddr) + " is not in any network of the list"
}

// panelRequestRoom is what MBB and MHB leave, at the least, to the panel's own requests. For MHB it is added to the
// headers of the request that sets it: those of others of the panel take more, and HTTPS adds fields.
const panelRequestRoom = 1024

// panelLimitProblem says why the panel can't lower MBB or MHB to value, or "": its own requests wouldn't fit, and it
// couldn't be undone from the panel. A turbo.config may have less, as it is put right by editing it.
func panelLimitProblem(key string, value string, request *customNetHttp.Request) string {
	limit, err := strconv.ParseInt(value, 10, 64)
	if err != nil { // Its validator says so
		return ""
	}
	switch key {
	case "MBB":
		if limit < maxBodySize.Load() && limit < panelRequestRoom {
			return "Less than " + strconv.Itoa(panelRequestRoom) + " bytes: the panel's own requests wouldn't fit, and it couldn't be undone from here. The value is in bytes: 1 MB is 1048576"
		}
	case "MHB":
		headers := headerListSize(request)
		if least := headers + panelRequestRoom; limit < maxHeaderBytes.Load() && limit < least {
			return "Less than " + strconv.FormatInt(least, 10) + " bytes: the headers of this very request take " + strconv.FormatInt(headers, 10) + ", those of others of the panel take more, and it would stop answering this client"
		}
	}
	return ""
}

// headerListSize is what the headers of request take for MHB over HTTP/2, which a browser uses as soon as the panel has
// HTTPS: the name and the value of each field, the pseudo-headers included, and 32 bytes more.
func headerListSize(request *customNetHttp.Request) (size int64) {
	count := func(name string, value string) { size += int64(len(name) + len(value) + 32) }
	count(":method", request.Method)
	count(":scheme", "https")
	count(":authority", request.Host)
	count(":path", request.URL.RequestURI()) // Not RequestURI, of which only the action is left (consoleActions)
	for name, values := range request.Header {
		for _, value := range values {
			if name != "Cookie" {
				count(name, value)
				continue
			}
			for _, cookie := range strings.Split(value, "; ") { // A browser sends each one in a field of its own
				count(name, cookie)
			}
		}
	}
	return size
}

// panelHostConflict says which host of the list serves a site, whose pages would share the panel's origin, or "".
// Callers hold the global lock.
func panelHostConflict(list *panelAccessList) string {
	hosts := make([]string, 0, len(list.hosts))
	for hostName := range list.hosts {
		hosts = append(hosts, hostName)
	}
	sort.Strings(hosts)
	for _, hostName := range hosts {
		if site := servingSite(hostName); site != "" {
			return "The panel host " + hostName + " serves the site " + site + ": use a host that serves no content"
		}
	}
	return ""
}

// panelHostServedBy returns the host of the panel that siteKey serves, or "": one of PA or, with networks only
// (panelAccessProblem), "localhost" or "the IP addresses". Callers hold the global lock.
func panelHostServedBy(siteKey string) string {
	list := panelAccess.Load()
	for hostName := range list.hosts {
		if servingSite(hostName) == siteKey {
			return hostName
		}
	}
	if len(list.hosts) == 0 && len(list.networks) > 0 {
		if servingSite("localhost") == siteKey {
			return "localhost"
		}
		if servingSite("127.0.0.1") == siteKey { // Only the site * serves an IP address (host)
			return "the IP addresses"
		}
	}
	return ""
}

// panelAnswersOn reports whether the panel answers on hostName (in lower case): a host of PA or, with networks only,
// localhost or an IP address.
func panelAnswersOn(hostName string) bool {
	list := panelAccess.Load()
	if list.hosts[hostName] {
		return true
	}
	if len(list.hosts) > 0 || len(list.networks) == 0 {
		return false
	}
	_, notAddress := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(hostName, "["), "]"))
	return hostName == "localhost" || notAddress == nil
}

// warnPanelOrigin logs when the panel shares an origin with the sites, which turbo.config may bring about. Callers hold
// the global lock, at least for reading.
func warnPanelOrigin() {
	list := panelAccess.Load()
	if len(list.hosts) == 0 && len(list.networks) > 0 {
		slog.Warn("PA only has networks: the panel answers on IP addresses and localhost, not on host names. Set a host dedicated to the panel in PA to reach it by name.")
		for _, served := range [][2]string{{"localhost", "localhost"}, {"127.0.0.1", "the IP addresses"}} {
			if site := servingSite(served[0]); site != "" {
				slog.Warn("The site " + site + " serves " + served[1] + ", where the panel answers (PA only has networks): its pages share the panel's origin and could use its session. Set a host dedicated to the panel in PA, or serve that site on other hosts")
			}
		}
	} else if len(list.hosts) == 0 {
		slog.Warn("The panel answers on the same hosts as the sites: a page served by Turbo could use its session. Set a host dedicated to the panel in PA.")
	} else if conflict := panelHostConflict(list); conflict != "" {
		slog.Warn(conflict + " (PA of turbo.config: kept, but the panel shares its origin with that site)")
	}
}

// panelHostSites returns the site that serves each host of the panel, or "": those of PA or, with networks only,
// localhost (only the site * can serve the IP addresses). Callers hold the global lock.
func panelHostSites() map[string]string {
	list := panelAccess.Load()
	sites := make(map[string]string, len(list.hosts))
	for hostName := range list.hosts {
		sites[hostName] = servingSite(hostName)
	}
	if len(list.hosts) == 0 && len(list.networks) > 0 {
		sites["localhost"] = servingSite("localhost")
	}
	return sites
}

// panelHostProblem says why what (a site, or the redirection of its www) can't be taken away, or "": another site's
// wildcard would then serve a host of the panel, and share its origin. A host served already is no reason: deleting
// that site is how it is put right. take takes what away, and putBack leaves everything as it was. Callers hold the
// global lock.
func panelHostProblem(what string, take func(), putBack func()) string {
	before := panelHostSites()
	after := func() map[string]string {
		defer putBack()
		take()
		return panelHostSites()
	}()
	for _, hostName := range sortedKeys(after) {
		if site := after[hostName]; site != "" && before[hostName] == "" {
			return "Without " + what + ", the site " + site + " would serve " + hostName + ", where the panel answers: use another host for the panel (PA) first"
		}
	}
	return ""
}

// warnPanelHostsTaken logs, once a site is gone, the hosts of the panel that another site serves instead
// (panelHostSites).
func warnPanelHostsTaken(before map[string]string) {
	var after map[string]string
	withReadLock(func() { after = panelHostSites() })
	for _, hostName := range sortedKeys(after) {
		if site := after[hostName]; site != "" && site != before[hostName] {
			slog.Warn("The site " + site + " now serves " + hostName + ", where the panel answers: its pages share the panel's origin and could use its session. Set a host dedicated to the panel in PA, or serve that site on other hosts")
		}
	}
}

// newSessionToken returns 32 random bytes in hex.
func newSessionToken() string {
	random := make([]byte, 32)
	rand.Read(random) // Never fails (crypto/rand)
	return hex.EncodeToString(random)
}

// hashPassword returns the "PH" of turbo.config: "pbkdf2-sha256$<iterations>$<salt>$<key>" (standard base64). PBKDF2
// can fail, as in FIPS 140 mode.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt) // Never fails (crypto/rand)
	key, err := derivePasswordKey(password, salt, passwordHashIterations, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$" + strconv.Itoa(passwordHashIterations) + "$" + base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(key), nil
}

// parsePasswordHash splits a hash made by hashPassword.
func parsePasswordHash(hash string) (iterations int, salt []byte, key []byte, ok bool) {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return 0, nil, nil, false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > 10000000 {
		return 0, nil, nil, false
	}
	// Bounded: each login derives a key of this length, a PBKDF2 per 32 bytes, and a huge one would make it cost
	// minutes.
	salt, err = base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return 0, nil, nil, false
	}
	key, err = base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return 0, nil, nil, false
	}
	return iterations, salt, key, true
}

// setPanelPassword replaces the panel password; only its hash is kept. If it can't be hashed, the one in use stays.
func setPanelPassword(password string) error {
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	applyPasswordHash(hash, password)
	return nil
}

// applyPasswordHash makes hash, that of password, the panel's. A login with it and the current username needs no
// PBKDF2.
func applyPasswordHash(hash string, password string) {
	panelPasswordHash.Set(hash)
	verifiedPassword.Store(&passwordCheck{hash, sha256.Sum256([]byte(hash + "\x00" + password))})
	verifiedLogin.Store(&passwordCheck{hash, sha256.Sum256([]byte(hash + "\x00" + panelUser.Get() + "\x00" + password))})
}

// setPasswordHash returns the hash of a new panel password, or why it can't be used (problem) or made (err). current is
// the one in use, which has just matched. Hashing takes a slot, the reserved one too, waiting at most passwordSlotWait
// (busy: none came).
func setPasswordHash(password string, current string) (hash string, problem string, busy bool, err error) {
	if length := len(password); length < minNewPasswordBytes || length > maxPasswordBytes {
		return "", "The password must have " + strconv.Itoa(minNewPasswordBytes) + " to " + strconv.Itoa(maxPasswordBytes) + " bytes", false, nil
	}
	if subtle.ConstantTimeCompare([]byte(password), []byte(current)) == 1 {
		return "", "Password unchanged", false, nil
	}
	release, acquired := acquirePasswordSlot(passwordSlotWait, true)
	if !acquired {
		return "", "", true, nil
	}
	defer release()
	hash, err = hashPassword(password)
	return hash, "", false, err
}

// passwordSlotWait is how long a password check from a request waits for a PBKDF2 slot before giving up with 503.
const passwordSlotWait = 2 * time.Second

// Only a new password (setP) needs the minimum, as the login limits only slow down guessing a short one. One in use
// keeps working, with a warning at startup if it is that of TURBO_PASSWORD.
const (
	minNewPasswordBytes = 12
	maxPasswordBytes    = 64
)

// passwordReservedSlot is a PBKDF2 slot kept for the requests with a panel session and the logins of the trusted
// clients: a flood of logins from elsewhere can't keep the administrator out.
var passwordReservedSlot = make(chan struct{}, 1)

// acquirePasswordSlot takes a PBKDF2 slot, waiting at most wait (0: as long as needed), or passwordReservedSlot with
// priority. It returns how to give it back, or false if there was none in time.
func acquirePasswordSlot(wait time.Duration, priority bool) (release func(), acquired bool) {
	slots, reserved := passwordHashSlots, passwordReservedSlot
	normal := func() { <-slots }
	if wait == 0 {
		slots <- struct{}{}
		return normal, true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	if priority {
		select {
		case slots <- struct{}{}:
			return normal, true
		case reserved <- struct{}{}:
			return func() { <-reserved }, true
		case <-timer.C:
			return nil, false
		}
	}
	select {
	case slots <- struct{}{}:
		return normal, true
	case <-timer.C:
		return nil, false
	}
}

// defaultPanelUser and defaultPanelPassword are the panel's credentials until they are changed.
const (
	defaultPanelUser     = "Turbo"
	defaultPanelPassword = "Admin"
)

// defaultPasswordLocalOnly is the answer to a login with the default password from elsewhere than this machine.
const defaultPasswordLocalOnly = "The default password only signs in from this machine, at http://localhost (or 127.0.0.1, ::1) and without a proxy: sign in there, through an SSH tunnel for example, and change it, or set TURBO_PASSWORD"

// localUnproxied reports whether a request comes from this machine, to a loopback name or address or a host of PA, and
// not through a proxy (proxyHeaders), which would make every client look local. The name stops DNS rebinding: a page
// loaded on this machine whose name then resolves to 127.0.0.1.
func localUnproxied(request *customNetHttp.Request, clientIP string) bool {
	if parsed := net.ParseIP(clientIP); parsed == nil || !parsed.IsLoopback() {
		return false
	}
	if host := requestHostName(request.Host); host != "localhost" && !panelAccess.Load().hosts[panelHostName(request)] {
		if address, err := netip.ParseAddr(host); err != nil || !address.Unmap().IsLoopback() {
			return false
		}
	}
	for _, name := range proxyHeaders {
		if request.Header.Get(name) != "" {
			return false
		}
	}
	return true
}

// proxyHeaders say that there is a proxy in front. One that sends none (a TCP tunnel, or nginx without
// proxy_set_header) makes its clients look local: the README asks for one of them.
var proxyHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "Via", "CF-Connecting-IP", "True-Client-IP"}

// passwordMatches reports whether password is the panel's (or internalAuth), waiting for a PBKDF2 slot as long as
// needed.
func passwordMatches(password string) bool {
	matches, _ := checkPassword(password, 0, false)
	return matches
}

// checkPassword is passwordMatches waiting at most wait for a PBKDF2 slot (acquirePasswordSlot). busy reports that
// there was none in time, and then matches is false.
func checkPassword(password string, wait time.Duration, priority bool) (matches bool, busy bool) {
	if subtle.ConstantTimeCompare([]byte(password), []byte(internalAuth)) == 1 {
		return true, false
	}
	return passwordMatchesHash(panelPasswordHash.Get(), password, wait, true, priority)
}

// signIn checks the credentials of a login of clientIP and, if they match and opens is true, opens its session and
// returns its token. busy is checkPassword's.
//
// The session opens with the lock that changes the credentials, and only if they are still those checked; if not, the
// login is checked again. Their change closes every session, and this one would outlive it.
func signIn(user string, password string, clientIP string, opens bool) (token string, matches bool, busy bool) {
	for {
		credentials := credentialsInUse()
		matches, busy = checkLogin(user, password, credentials, passwordSlotWait, trustedClient(clientIP))
		if !matches || !opens {
			return "", matches, busy
		}
		withGlobalLock(func() {
			if credentialsInUse() == credentials {
				token = openSessionLocked(clientIP)
			}
		})
		if token != "" {
			return token, true, false
		}
	}
}

// checkLogin is checkPassword for a login. Only a pair that already matched skips the PBKDF2: a wrong username costs
// the same as a wrong password.
func checkLogin(user string, password string, credentials panelCredentials, wait time.Duration, priority bool) (matches bool, busy bool) {
	userMatches := subtle.ConstantTimeCompare([]byte(user), []byte(credentials.user)) == 1
	hash := credentials.hash
	sum := sha256.Sum256([]byte(hash + "\x00" + user + "\x00" + password))
	if last := verifiedLogin.Load(); userMatches && last != nil && last.hash == hash && subtle.ConstantTimeCompare(last.sum[:], sum[:]) == 1 {
		return true, false
	}
	passwordOK, busy := passwordMatchesHash(hash, password, wait, false, priority)
	if passwordOK && userMatches {
		verifiedLogin.Store(&passwordCheck{hash, sum})
	}
	return passwordOK && userMatches, busy
}

// passwordMatchesHash compares password with hash. With useCache, the last password that matched needs no PBKDF2; with
// priority, the reserved PBKDF2 slot may be used.
func passwordMatchesHash(hash string, password string, wait time.Duration, useCache bool, priority bool) (matches bool, busy bool) {
	// PBKDF2 pads the password with zeros, as an HMAC key: "x" and "x\x00" would match the same hash. No valid password
	// has a NUL.
	if strings.IndexByte(password, 0) != -1 {
		return false, false
	}
	sum := sha256.Sum256([]byte(hash + "\x00" + password))
	if last := verifiedPassword.Load(); useCache && last != nil && last.hash == hash && subtle.ConstantTimeCompare(last.sum[:], sum[:]) == 1 {
		return true, false
	}
	iterations, salt, key, ok := parsePasswordHash(hash)
	if !ok {
		return false, false
	}
	release, acquired := acquirePasswordSlot(wait, priority)
	if !acquired {
		return false, true
	}
	derived, err := derivePasswordKey(password, salt, iterations, len(key))
	release()
	if err != nil || subtle.ConstantTimeCompare(derived, key) != 1 {
		return false, false
	}
	verifiedPassword.Store(&passwordCheck{hash, sum})
	return true, false
}

// preparedPassword is the hash of the plain "P" of a turbo.config, made by preparePlainPassword.
type preparedPassword struct {
	password, hash string
	err            error // It couldn't be hashed: the password in use stays
}

// preparePlainPassword hashes the plain "P" that loadCredentials will apply, before the reload takes the global lock,
// as a PBKDF2 under it would hold every request. The password in use keeps its hash: another one would close every
// session.
func preparePlainPassword(settings map[string]interface{}) preparedPassword {
	if passwordFromEnv {
		return preparedPassword{}
	}
	if hash, isString := settings["PH"].(string); isString {
		if _, _, _, ok := parsePasswordHash(hash); ok {
			return preparedPassword{}
		}
	}
	password, valid := plainPassword(settings["P"])
	if !valid {
		return preparedPassword{}
	}
	inUse := panelPasswordHash.Get()
	if matches, _ := passwordMatchesHash(inUse, password, 0, true, false); matches {
		return preparedPassword{password: password, hash: inUse}
	}
	hash, err := hashPassword(password)
	return preparedPassword{password: password, hash: hash, err: err}
}

// loadCredentials applies "U" and "PH" of turbo.config, or a plain "P" with its prepared hash, unless TURBO_USER or
// TURBO_PASSWORD are set. What isn't there stays as it is in use (warnCredentialsNotSaved). Callers hold the global
// lock.
func loadCredentials(settings map[string]interface{}, prepared preparedPassword) {
	if user, isString := settings["U"].(string); isString && !userFromEnv && len(user) >= 1 && len(user) <= 24 {
		panelUser.Set(user)
	}
	if passwordFromEnv {
		return
	}
	if hash, isString := settings["PH"].(string); isString {
		if _, _, _, ok := parsePasswordHash(hash); ok {
			panelPasswordHash.Set(hash)
			return
		}
		slog.Warn("Invalid PH in turbo.config: ignored")
	}
	if password, valid := plainPassword(settings["P"]); valid {
		slog.Warn("Plain-text password in turbo.config: only its hash will be saved")
		switch {
		case prepared.password != password: // Not prepared before the lock: hashed here
			if err := setPanelPassword(password); err != nil {
				slog.Error("Can't hash the password of turbo.config: the previous one is kept", "error", err)
			}
		case prepared.err != nil:
			slog.Error("Can't hash the password of turbo.config: the previous one is kept", "error", prepared.err)
		case prepared.hash != panelPasswordHash.Get(): // The same password keeps its hash, and the sessions stay
			applyPasswordHash(prepared.hash, password)
		}
	}
}

// warnCredentialsNotSaved logs that the next start won't have the panel's username or password in use: neither the
// turbo.config just applied nor those that a start reads, through the "M" of each, have them. Callers don't hold the
// global lock: it may read files, and cost a PBKDF2.
func warnCredentialsNotSaved(applied map[string]interface{}) {
	user, password := userFromEnv || panelUser.Get() == defaultPanelUser, passwordFromEnv
	look := func(settings map[string]interface{}) { // In a turbo.config that applies, the ones there can be used (panelSettingsProblem)
		_, hasUser := settings["U"]
		_, hasHash := settings["PH"]
		_, hasPlain := settings["P"]
		user, password = user || hasUser, password || hasHash || hasPlain
	}
	look(applied)
	if password = password || passwordMatches(defaultPanelPassword); user && password {
		return
	}
	if configFileProblem(startDir, false, 0) != nil {
		return // Turbo wouldn't start, and would say why
	}
	sitesDirChainEnd(startDir, look)
	var missing []string
	if !user {
		missing = append(missing, "U")
	}
	if !password {
		missing = append(missing, "PH")
	}
	if len(missing) > 0 {
		slog.Warn("The panel's credentials in use aren't in turbo.config: they stay until Turbo stops, and the next start has the default of what is missing (U: "+defaultPanelUser+", PH: "+defaultPanelPassword+"). Saving the configuration writes them", "missing", strings.Join(missing, ", "))
	}
}

// uploadedFilePath returns where an uploaded file goes inside @: its name without the folder chosen in the browser
// ("site/css/a.css" -> "css/a.css"). It refuses the names that would leave @ and those that a file system can't hold.
func uploadedFilePath(name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	if _, rest, found := strings.Cut(name, "/"); found {
		name = rest
	}
	if name == "" || len(name) > maxUploadPath || strings.HasPrefix(name, "/") || filepath.VolumeName(name) != "" || strings.IndexByte(name, ':') != -1 {
		return "", false
	}
	if !textAllowed(name, false) { // Control characters or invalid UTF-8: cleanRequestPath would never serve it
		return "", false
	}
	for _, segment := range strings.Split(name, "/") {
		// Names that Windows treats specially are refused on every system, so the site can be moved.
		if segment == "" || segment == "." || segment == ".." || len(segment) > maxUploadNameSegment || !pathSegmentAllowed(segment, true) {
			return "", false
		}
	}
	return name, true
}

const (
	maxUploadNameSegment = 255  // Bytes of a file or folder name: what ext4 allows (NTFS, 255 UTF-16 units)
	maxUploadPath        = 1024 // Bytes of a path inside @, well below what Linux allows with the sites directory
)

// charsDecodedByValidator lists, per action, the parameters whose character replacements its validator undoes itself.
var charsDecodedByValidator = map[string]map[string]bool{
	"addRewrite": {"a": true, "b": true}, "addMIME": {"b": true}, "addHeader": {"b": true},
	"addIndex": {"a": true}, "delRewrite": {"a": true}, "delIndex": {"a": true},
}

// literalActions are the actions whose parameters are used exactly as sent, as those of set<KEY> and cfg<KEY>: a
// character replacement inside a name or a path would change what the password confirms (delSite would delete another
// site). hardUpload isn't here, as none of its parameters are replaced.
var literalActions = map[string]bool{
	"addPreprocessor": true, "delPreprocessor": true, "delSite": true,
	"addCharsReplace": true, "delCharsReplace": true, "addHttpCodeResponse": true, "delHttpCodeResponse": true,
	"closeSessions": true,
}

// actionPasswordParams are the parameters of the current password, taken as sent, of the actions whose other parameters
// have their character replacements undone.
var actionPasswordParams = map[string]string{"addMIME": "c", "addHeader": "c", "delMIME": "b", "delHeader": "b", "addRewrite": "c", "delRewrite": "b", "addDenied": "b"}

// externalRewriteTarget reports whether the target of a rewrite may send the visitors to another address: "http://",
// "https://" or an expression. It undoes the character replacements, as the validator does. Callers hold the global
// lock.
func externalRewriteTarget(target string) bool {
	target = replaceURIChars(target)
	if _, isExpression := expressionSource(target); isExpression {
		return true
	}
	lower := strings.ToLower(target)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, proxyMark)
}

// undoCharReplacements undoes the character replacements (API §2.1) in the parameters of a panel action, once, before
// it reads them. The site and the subdomain (s, d) are left as they come: a host name needs no replacement, and a token
// can't be told from a name.
func undoCharReplacements(request *customNetHttp.Request, apiPath string) {
	if literalActions[apiPath] || strings.HasPrefix(apiPath, "set") || strings.HasPrefix(apiPath, "cfg") {
		return
	}
	globalMutex.RLock() // charReplacements
	defer globalMutex.RUnlock()
	for name, values := range request.Form {
		if name == "s" || name == "d" || charsDecodedByValidator[apiPath][name] || actionPasswordParams[apiPath] == name {
			continue
		}
		for i := range values {
			values[i] = replaceURIChars(values[i])
		}
	}
}

// formRejected answers a request whose parameters couldn't be read: 413 if they are larger than allowed (MBB, and at
// most 10 MiB in a urlencoded body), 400 otherwise. One that RT cut is told so, as that is what to change.
func formRejected(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, err error) {
	var tooLarge *customNetHttp.MaxBytesError
	if errors.As(err, &tooLarge) || errors.Is(err, customNetHttp.ErrMessageTooLarge) || strings.Contains(err.Error(), "too large") {
		respondStatus(responseWriter, 413, "Maximum body size exceeded")
		return
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		badReq(responseWriter, "The request took longer to arrive than \"Total request read\" (RT, "+serverTimeLimits.Load().RT.String()+") allows: raise it for a larger upload, or a slower connection. Nothing was changed")
		return
	}
	badReq(responseWriter, "Invalid parameters")
}

// formTextProblem returns the first problem of textProblem in the parameters of a panel request. Those for which
// spanLines is true may have tabs and line breaks (nil: none).
func formTextProblem(request *customNetHttp.Request, spanLines func(name string, value string) bool) string {
	for name, values := range request.Form {
		if problem := textProblem(name, false); problem != "" {
			return problem
		}
		for _, value := range values {
			if problem := textProblem(value, spanLines != nil && spanLines(name, value)); problem != "" {
				return problem
			}
		}
	}
	return ""
}

// addSiteFromPanel creates a site (subdomain "") or a subdomain, with its folder and @: checked with the global lock,
// its folder made without it, as a slow disk would hold every request, and checked again and constructed with it.
// settingsUpdateMutex keeps a reload from taking the folder for a site found on disk, with the defaults.
func (action *panelAction) addSiteFromPanel(domain string, subdomain string) (bool, string) {
	settingsUpdateMutex.Lock()
	defer settingsUpdateMutex.Unlock()
	add := func(folderMade bool) (bool, string) {
		if subdomain == "" {
			return addSite(domain, folderMade)
		}
		return addSubdomain(domain, subdomain, folderMade)
	}
	if applied, message := action.lockedCheck(func() (bool, string) { return add(false) }); !applied {
		return false, message
	}
	if problem := sitesDirProblem("nothing is created"); problem != "" {
		return false, problem
	}
	folder := sitesDir.Get() + changeWildcards(domain) + "/"
	if subdomain != "" {
		folder += changeWildcards(subdomain) + "/"
	}
	_, folderErr := os.Lstat(folder)
	_, publicErr := os.Lstat(folder + publicDirName)
	if siteDirMake(folder+publicDirName+"/", 0755) != nil { // #nosec G301 -- public web content of a site, served by Turbo
		return false, "Error creating"
	}
	applied, message := action.lockedCheck(func() (bool, string) { return add(true) })
	if !applied {
		if errors.Is(publicErr, fs.ErrNotExist) {
			os.Remove(folder + publicDirName) // #nosec G104 -- best effort: empty, made just now
		}
		if errors.Is(folderErr, fs.ErrNotExist) {
			os.Remove(folder) // #nosec G104 -- as above
		}
	}
	return applied, message
}

// addSite creates a site: without folderMade it is only checked, and undone; with it, checked again and kept
// (addSiteFromPanel). Callers hold the global lock.
func addSite(domain string, folderMade bool) (bool, string) {
	if siteExists(domain, "") {
		return false, "Site already exists."
	}
	if _, kept := dormantSites[domain][""]; kept {
		return false, keptSiteMessage(domain)
	}
	if valid, message := hostOk(domain); !valid {
		return false, message
	}
	if problem := newSiteProblem(domain, ""); problem != "" {
		return false, problem
	}
	_, domainExisted := sitesMap[domain] // With subdomains and no root: they stay when the root is undone
	constructSiteLocked(domain, "")
	if panelHost := panelHostServedBy(domain); panelHost != "" { // undone before anything reaches the disk
		undoSiteCheckLocked(domain, "", domainExisted)
		return false, "The site would serve " + panelHost + ", where the panel answers: use another host for the panel (PA) or for the site"
	}
	if !folderMade { // Only checked: its folder is made without the global lock
		undoSiteCheckLocked(domain, "", domainExisted)
		return true, ""
	}
	return true, "Site added"
}

// siteFolderRemove removes the folder of a deleted site, already put aside (a variable for tests).
var siteFolderRemove = removeTree

// sitesLeaving are the sites being deleted from the panel, with how many deletions of each there are. Guarded by
// globalMutex.
var sitesLeaving = make(map[diskSite]int)

// siteLeaving reports whether a site (or subdomain) is being deleted, by itself or with its domain: nothing of it is
// served meanwhile, nor replaced by an upload. Callers hold the global lock.
func siteLeaving(domain string, subdomain string) bool {
	return len(sitesLeaving) > 0 && (sitesLeaving[diskSite{domain, subdomain}] > 0 || sitesLeaving[diskSite{domain, ""}] > 0)
}

// siteDeletion is a deletion of a site (or subdomain), with what each try has to know of the ones before.
type siteDeletion struct {
	diskSite
	leaving bool          // It is counted in sitesLeaving
	held    error         // Why the last try couldn't move the folder of the site, if something of it is open (heldOpen)
	took    time.Duration // How long the disk took to say so
	siteDir string        // Where that folder is, once a try couldn't
	folder  fs.FileInfo   // Which one it is
}

// deleteSiteFromPanel deletes a site (or subdomain) for delSite. Its folder is renamed to moved, which no look at the
// disk takes for a site, for the caller to remove without holding the reloads. Without a folder, its settings are
// forgotten once it is known to be gone: otherwise it could come back as a new site with the defaults, its scripts
// served as text.
//
// Windows doesn't move a folder while something of it is open. So nothing of the site is served from the start
// (siteLeaving), its scripts are ended, and what else was open is waited for without the locks (retryWhileHeld). If that
// isn't enough, nothing is deleted and the site is served again.
func (action *panelAction) deleteSiteFromPanel(domain string, subdomain string) (deleted bool, message string, moved string) {
	deletion := &siteDeletion{diskSite: diskSite{domain, subdomain}}
	defer withGlobalLock(func() {
		if !deletion.leaving {
			return
		}
		if sitesLeaving[deletion.diskSite]--; sitesLeaving[deletion.diskSite] == 0 {
			delete(sitesLeaving, deletion.diskSite)
		}
	})
	deleted, message, moved = action.tryDeletion(deletion)
	if deletion.held == nil {
		return deleted, message, moved
	}
	stopSiteScripts(strings.TrimSuffix(siteFolder(domain, subdomain), "/"))
	action.retryWhileHeld(func(bool) (bool, time.Duration) {
		deleted, message, moved = action.tryDeletion(deletion)
		return deletion.held != nil, deletion.took
	})
	if deletion.held != nil {
		slog.Error("delSite: can't move the folder of the site, which isn't deleted", "folder", deletion.siteDir, "error", deletion.held)
	}
	return deleted, message, moved
}

// tryDeletion is each try of deleteSiteFromPanel. It looks at everything again, as it may have changed since the one
// before. It takes settingsUpdateMutex, before the global lock: a reload that had looked at the disk before the folder
// went would bring the site back, with the defaults.
func (action *panelAction) tryDeletion(deletion *siteDeletion) (deleted bool, message string, moved string) {
	domain, subdomain, waited := deletion.site, deletion.subdomain, deletion.held != nil
	deletion.held = nil
	what, name := "Site", domain
	if subdomain != "" {
		what, name = "Subdomain", subdomain+"."+domain
	}
	settingsUpdateMutex.Lock()
	defer settingsUpdateMutex.Unlock()
	var open, exists, kept, configSeen bool
	var problem string
	var panelHosts map[string]string
	withGlobalLock(func() {
		open = sessionOpenLocked(action.session)
		exists = siteExists(domain, subdomain)
		_, kept = dormantSites[domain][subdomain]
		configSeen = configFileSeen
		panelHosts = panelHostSites()
		if !open || !exists {
			return
		}
		if problem = deletionProblem(domain, subdomain); problem == "" && !deletion.leaving { // From here on, its folder is moved without this lock
			sitesLeaving[deletion.diskSite]++
			deletion.leaving = true
		}
	})
	defer func() {
		if deleted { // It may leave a host of the panel to another site
			warnPanelHostsTaken(panelHosts)
		}
	}()
	if !open {
		return false, msgSessionEnded, ""
	}
	siteDir := sitesDir.Get() + strings.TrimSuffix(siteFolder(domain, subdomain), "/")
	if waited && siteDir != deletion.siteDir { // setM, meanwhile: the site with its name there isn't the one to delete
		return false, "The sites directory changed meanwhile: nothing is deleted", ""
	}
	if !exists && !kept {
		return false, what + " not found", ""
	}
	if problem != "" {
		return false, problem, ""
	}
	if exists {
		began := time.Now()
		folder, _ := os.Lstat(siteDir)
		if waited && folder != nil && !os.SameFile(folder, deletion.folder) { // Deleted by another request, and made again
			return false, "The folder of " + name + " is another one since its deletion was asked for: nothing is deleted", ""
		}
		// Its name is random: a folder can't be moved to where that of another deletion is
		aside := siteDir[:strings.LastIndex(siteDir, "/")+1] + deletedFolderMark + newSessionToken()[:16]
		err := renameFile(siteDir, aside)
		if err == nil {
			deleteSite(domain, subdomain)
			return true, what + " deleted", aside
		}
		if heldOpen(err) {
			if !waited {
				deletion.siteDir, deletion.folder = siteDir, folder
				_ = os.SameFile(folder, folder) // Go asks Windows which folder it is when it is first compared: now, not later
			}
			deletion.held, deletion.took = err, time.Since(began)
			return false, "Error deleting: the folder of " + name + " can't be moved, as while a download, a script or another program has something of it open: nothing is deleted. Try again later", ""
		}
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("delSite: can't move the folder of the site, which isn't deleted", "folder", siteDir, "error", err)
			var link *os.LinkError
			if errors.As(err, &link) { // Without its paths, which the log has
				err = link.Err
			}
			return false, "Error deleting: the folder of " + name + " can't be moved (" + err.Error() + "): nothing is deleted", ""
		}
	}
	// "Not found" isn't enough to forget the site: it is also the answer while its disk isn't there, with which it
	// would come back.
	gone, err := siteOwnFolderGone(domain, subdomain, folderListings{})
	away := ""
	if err == nil && gone { // Also without a turbo.config there: the one in use may be that of another directory, whose "M" names this one
		away = sitesDirProblem("nothing is deleted")
	}
	switch {
	case err != nil:
		return false, "The folder of " + name + " can't be looked at (" + err.Error() + "), and its files may still be there: nothing is deleted. Try again when it can be", ""
	case gone && configSeen && configStampOf(sitesDir.Get()+configFileName).kind == stampMissing: // The empty folder where a disk is mounted
		return false, "The sites directory has neither the folder of " + name + " nor its own turbo.config, as when its disk isn't mounted: nothing is deleted. Try again when it is or, if that file was deleted, once the configuration is saved", ""
	case away != "":
		return false, away, ""
	case gone:
	case exists: // It appeared after the rename
		return false, "Error deleting: the folder of " + name + " wasn't found to be moved, and now it is there: nothing is deleted. Try again", ""
	case subdomain == "": // The folder holds its subdomains, served while only its @ is missing
		return false, name + " still has its folder, without its @: its settings stay until the folder is gone. That folder holds its subdomains too, which are still served: put its @ back and delete the site with its files, or delete the folder and then the site", ""
	default:
		return false, name + " still has its folder, without its @: its settings stay until the folder is gone. Delete that folder, or put its @ back and delete the site with its files", ""
	}
	if applied, message := action.lockedCheck(func() (bool, string) {
		if problem := deletionProblem(domain, subdomain); problem != "" { // One only kept, with a subdomain still active
			return false, problem
		}
		deleteSiteLocked(domain, subdomain) // A site, with its subdomains, active or kept: their folders went with its own
		forgetDormantLocked(domain, subdomain)
		return true, ""
	}); !applied {
		return false, message, ""
	}
	if !exists {
		return true, what + " deleted: Turbo forgets the settings it kept for it (no folder is deleted)", ""
	}
	return true, what + " deleted", ""
}

// deletionProblem is the panelHostProblem of deleting a site, with its subdomains, or a subdomain (and its domain with
// the last one). Callers hold the global lock.
func deletionProblem(domain string, subdomain string) string {
	sites, active := sitesMap[domain]
	if !active { // Only kept: it has no host
		return ""
	}
	rest := maps.Clone(sites)
	delete(rest, subdomain)
	problem := panelHostProblem(joinedSite(subdomain, domain), func() {
		if sitesMap[domain] = rest; subdomain == "" || len(rest) == 0 {
			delete(sitesMap, domain)
		}
	}, func() { sitesMap[domain] = sites })
	if problem != "" {
		problem += ". Nothing is deleted"
	}
	return problem
}

// addSubdomain creates a subdomain of an existing site, as addSite does a site. Callers hold the global lock.
func addSubdomain(domain string, subdomain string, folderMade bool) (bool, string) {
	if _, exists := sitesMap[domain]; !exists {
		return false, "Site not found"
	}
	if valid, message := hostOk(subdomain + "." + changeWildcards(domain, "x")); !valid { // A wildcard is only accepted at the beginning
		return false, message
	}
	if siteExists(domain, subdomain) {
		return false, "Subdomain already exists"
	}
	if _, kept := dormantSites[domain][subdomain]; kept {
		return false, keptSiteMessage(subdomain + "." + domain)
	}
	if problem := newSiteProblem(domain, subdomain); problem != "" {
		return false, problem
	}
	constructSiteLocked(domain, subdomain)
	if panelHost := panelHostServedBy(subdomain + "." + domain); panelHost != "" {
		undoSiteCheckLocked(domain, subdomain, true)
		return false, "The subdomain would serve " + panelHost + ", where the panel answers: use another host for the panel (PA) or for the subdomain"
	}
	if !folderMade {
		undoSiteCheckLocked(domain, subdomain, true)
		return true, ""
	}
	return true, "Subdomain added"
}

// passwordChecks are the current passwords of the actions of a session: wrong ones, and ones being checked.
type passwordChecks struct{ failures, inFlight int }

// sessionPasswordChecks are those of each session (its key in signedInTokens). Guarded by loginFailuresMutex.
var sessionPasswordChecks = make(map[string]passwordChecks)

// currentPasswordOK checks the current password of a panel action. If it isn't accepted, it answers the request and
// reports false. The loginMaxFailures-th wrong one closes the session, and a right one clears the count. It isn't the
// IP's: a stolen session behind the same NAT could then block the administrator's closeSessions.
func currentPasswordOK(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, session string, password string) bool {
	// The ones being checked count too, so that requests sent at once can't try more passwords than the limit.
	loginFailuresMutex.Lock()
	checks := sessionPasswordChecks[session]
	if checks.failures+checks.inFlight >= loginMaxFailures {
		loginFailuresMutex.Unlock()
		responseWriter.Header().Set("Retry-After", "2")
		reqMsg(responseWriter, 429)
		return false
	}
	checks.inFlight++
	sessionPasswordChecks[session] = checks
	loginFailuresMutex.Unlock()
	matches, busy := checkPassword(password, passwordSlotWait, true) // The request has a session: the reserved slot too
	loginFailuresMutex.Lock()
	checks = sessionPasswordChecks[session]
	checks.inFlight = max(checks.inFlight-1, 0)
	switch {
	case matches:
		checks.failures = 0
	case !busy:
		checks.failures++
	}
	closed := checks.failures >= loginMaxFailures
	if closed || checks.failures+checks.inFlight == 0 {
		delete(sessionPasswordChecks, session)
	} else {
		sessionPasswordChecks[session] = checks
	}
	loginFailuresMutex.Unlock()
	switch {
	case busy:
		responseWriter.Header().Set("Retry-After", "2")
		reqMsg(responseWriter, 503)
		return false
	case matches:
		return true
	case closed:
		withGlobalLock(func() { delete(signedInTokens, session); delete(sessionDeadlines, session) })
		serverWriteLogs(denialsLogName, nil, 0, ipAddr(request.RemoteAddr)+" session closed after "+strconv.Itoa(loginMaxFailures)+" wrong current passwords")
		responseWriter.Header().Set("X-Turbo-Login", "required")
		badReq(responseWriter, "Wrong current password: "+strconv.Itoa(loginMaxFailures)+" in this session, which is closed. Sign in again")
	case !sessionStillOpen(session): // Closed meanwhile: it may have been compared with the password that replaced it
		loginRequired(responseWriter, request)
	default:
		badReq(responseWriter, "Wrong current password")
	}
	return false
}

// uploadFieldsBeforeFiles bounds what comes before the first file in the body of hardUpload: the fields s, d and b, and
// the start of its part.
const uploadFieldsBeforeFiles = 64 << 10

// uploadFramingAllowance is what the body of a hardUpload may have after its last part. The framing of each part takes
// less than what the form counts for it against MBB (customNetHttp's readForm).
const uploadFramingAllowance = 16 << 10

// replayedBody is a request body whose first bytes, already read, are read again.
type replayedBody struct {
	io.Reader
	io.Closer
}

// arrivingBody notes whether RT was over before the body of an upload had arrived whole (late). The form's error
// doesn't always tell: a line that RT cut may pass for a whole one, or for a malformed header.
type arrivingBody struct {
	io.ReadCloser
	late bool
}

func (body *arrivingBody) Read(p []byte) (int, error) {
	read, err := body.ReadCloser.Read(p)
	body.late = body.late || errors.Is(err, os.ErrDeadlineExceeded)
	return read, err
}

// uploadPasswordFirst checks the current password (b) of a multipart hardUpload before its files are read, so that a
// wrong one doesn't make Turbo read up to MBB into memory. It puts back what it read. checked: the password matched;
// answered: the answer was given; neither: the rest of hardUpload answers. arriving is the body of request under its
// limit.
func uploadPasswordFirst(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, arriving *arrivingBody, session string) (checked bool, answered bool) {
	mediaType, params, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" {
		return false, false
	}
	original := request.Body
	var consumed bytes.Buffer
	// The reader that reads the form afterwards, with its limits and not those of GODEBUG; on a copy, as
	// MultipartReader marks its request
	peek := request.WithContext(request.Context())
	peek.Body = io.NopCloser(io.TeeReader(io.LimitReader(original, uploadFieldsBeforeFiles), &consumed))
	reader, err := peek.MultipartReader()
	if err != nil {
		return false, false
	}
	fieldsRejected := func() {
		if arriving.late {
			formRejected(responseWriter, request, os.ErrDeadlineExceeded)
			return
		}
		badReq(responseWriter, msgMissingData+": the current password (b), before the files")
	}
	var password []string
	for password == nil {
		part, err := reader.NextPart()
		if err == io.EOF { // Without files: the rest of hardUpload answers
			break
		}
		if err != nil {
			fieldsRejected()
			return false, true
		}
		if part.FileName() != "" {
			badReq(responseWriter, "The current password (b) must come before the files")
			return false, true
		}
		value, err := io.ReadAll(part)
		if err != nil {
			fieldsRejected()
			return false, true
		}
		if part.FormName() == "b" {
			password = []string{string(value)}
		}
	}
	request.Body = replayedBody{io.MultiReader(bytes.NewReader(consumed.Bytes()), original), original}
	if password == nil {
		return false, false
	}
	writeWithin(responseWriter, 0) // Its check is Turbo's (panelAnswer), and the rest of the body has RT
	if !dangerousActionPasswordOK(responseWriter, request, session, map[string][]string{"b": password}, "b") {
		return false, true
	}
	return true, false
}

// What hardUpload and the deletion of a site leave next to a site's folders while they work: "@.upload-…" (the files of
// an upload, or what was made at @ meanwhile), "@.previous-…" (the @ replaced) and ".turbo-deleted-…" (a site or
// subdomain being deleted).
const (
	uploadFolderMark   = ".upload-"
	previousFolderMark = ".previous-"
	deletedFolderMark  = ".turbo-deleted-"
)

// interruptedWorkAge is how old what an interrupted operation left has to be to delete it: another Turbo with the same
// sites directory could still be at it.
const interruptedWorkAge = time.Hour

// cleanInterruptedWork deals, at start, with what an operation cut by a stop of Turbo left in baseDir, the sites
// directory, and in startDir. The only @ left aside by uploads is put back if there is none in place; next to one in
// place, it is only warned about, as it may be the only copy of something. A certificate cut between its key and its
// chain is put in place whole. The other folders and temporary files are deleted once older than interruptedWorkAge. It
// reports whether it put something back, to be read now.
func cleanInterruptedWork(baseDir string, startDir string) bool {
	remove := func(path string, what string) {
		if info, err := os.Lstat(path); err != nil || time.Since(info.ModTime()) < interruptedWorkAge {
			return
		}
		if err := removeTree(path); err != nil {
			slog.Warn("Can't delete what an interrupted "+what+" left", "path", path, "error", err)
			return
		}
		slog.Info("Deleted what an interrupted "+what+" left", "path", path)
	}
	temporaryOf := func(what string, dir string, names ...string) {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			for _, name := range names {
				if strings.HasPrefix(entry.Name(), name+".") && strings.HasSuffix(entry.Name(), ".tmp") {
					remove(dir+entry.Name(), what)
				}
			}
		}
	}
	temporaryOf("save", baseDir, configFileName)
	if startDir != baseDir {
		temporaryOf("save", startDir, configFileName)
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return false
	}
	isFolder := func(path string, entry os.DirEntry) bool { // Or leads to one: the folder of a site may be in another disk
		return entry.IsDir() || !entry.Type().IsRegular() && dirExists(path)
	}
	var folders []string // Those of the sites and of their subdomains
	for _, site := range entries {
		name := site.Name()
		switch {
		case strings.HasPrefix(name, deletedFolderMark):
			remove(baseDir+name, "deletion of a site")
		case name != certificatesDirName && name != devGUIDirName && isFolder(baseDir+name, site):
			folders = append(folders, baseDir+name+"/")
			subdomains, _ := os.ReadDir(baseDir + name)
			for _, subdomain := range subdomains {
				subName := subdomain.Name()
				switch {
				case strings.HasPrefix(subName, deletedFolderMark):
					remove(baseDir+name+"/"+subName, "deletion of a subdomain")
				case subName != publicDirName && !strings.HasPrefix(subName, publicDirName+".") && isFolder(baseDir+name+"/"+subName, subdomain):
					folders = append(folders, baseDir+name+"/"+subName+"/")
				}
			}
		}
	}
	restored := false
	for _, folder := range folders {
		temporaryOf("change of a certificate", folder, certFileName, keyFileName)
		contents, _ := os.ReadDir(folder)
		var previous []string
		for _, entry := range contents {
			switch name := entry.Name(); {
			case strings.HasPrefix(name, publicDirName+uploadFolderMark):
				remove(folder+name, "upload")
			case strings.HasPrefix(name, publicDirName+previousFolderMark):
				previous = append(previous, name)
			case name == certFileName+".new":
				if finished, err := finishInstallation(folder); err != nil {
					slog.Error("Turbo was stopped while it installed a certificate, between its key and its chain, and can't finish it: rename "+name+" to "+certFileName, "folder", folder, "error", err)
				} else if finished {
					slog.Warn("Turbo was stopped while it installed a certificate, between its key and its chain: it is finished now", "folder", folder)
					restored = true
				}
			}
		}
		if len(previous) == 0 {
			continue
		}
		if _, err := os.Lstat(folder + publicDirName); err == nil {
			slog.Warn("What was in @ before an upload is still aside: delete it once checked that the site isn't missing any of it", "folder", folder, "previous", strings.Join(previous, ", "))
			continue
		} else if !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if len(previous) > 1 {
			slog.Warn("A site without @, with several left aside by stopped uploads: none is put back; rename the right one to @", "folder", folder, "previous", strings.Join(previous, ", "))
			continue
		}
		if err := os.Rename(folder+previous[0], folder+publicDirName); err != nil {
			slog.Error("Can't put back the @ that a stopped upload left aside", "folder", folder, "previous", previous[0], "error", err)
			continue
		}
		slog.Warn("An upload stopped between its two renames left the site without @: the previous one is put back", "folder", folder)
		restored = true
	}
	return restored
}

// hardUpload replaces the public folder (@) of a site with the uploaded files, all at once: they are written to a
// folder next to @, which takes its place with the global lock held (swapPublicDir). @ stays if meanwhile the session
// was closed, the site deleted, or baseDir, where siteDir is, changed by a setM. It returns the status and the message
// of the response.
func (action *panelAction) hardUpload(domain string, subdomain string, baseDir string, siteDir string, files []*customNetHttp.FileHeader) (int, string) {
	type upload struct {
		file       *customNetHttp.FileHeader
		name, path string // As sent, and inside @
	}
	var uploads []upload
	var discarded []string
	for _, uploadedFile := range files {
		name := uploadedFile.Filename
		if _, fileMetadata, err := mime.ParseMediaType(uploadedFile.Header.Get("Content-Disposition")); err == nil {
			name = fileMetadata["filename"] // As sent: Filename drops the folders
		}
		if relativePath, ok := uploadedFilePath(name); ok {
			uploads = append(uploads, upload{uploadedFile, name, relativePath})
		} else {
			discarded = append(discarded, name)
		}
	}
	if len(uploads) == 0 {
		return 400, "No valid file; nothing was changed. Discarded: " + strings.Join(discarded, ", ")
	}

	stagingDir, err := os.MkdirTemp(siteDir, publicDirName+uploadFolderMark)
	if err != nil {
		slog.Error("hardUpload: can't create the folder of the upload", "directory", siteDir, "error", err)
		return 500, "Directory inaccessible"
	}
	stagingDir += "/"
	defer removeTree(stagingDir) // #nosec G104 -- after the swap it no longer exists; otherwise, best effort
	// MkdirTemp makes it 0700. With the permissions of the @ it replaces, whoever could read the site (a backup, a
	// deployment by its group) still can.
	publicMode := os.FileMode(0755)
	if info, statErr := os.Stat(siteDir + publicDirName); statErr == nil && info.IsDir() {
		publicMode = info.Mode().Perm()
	}
	if err = os.Chmod(stagingDir, publicMode); err != nil { // #nosec G302 -- the public folder of a site, as its previous one
		slog.Warn("hardUpload: can't give the new public directory the permissions of the previous one", "directory", stagingDir, "error", err)
	}
	afterUploadFolderMade()
	for _, file := range uploads {
		action.keepSession()
		err := writeUploadedFile(file.file, stagingDir, file.path)
		if errors.Is(err, errUploadNameTaken) {
			discarded = append(discarded, file.name)
			continue
		}
		if err != nil {
			// Deleted meanwhile, its folder was moved aside with the upload's in it: no error of the server
			siteGone := false
			withReadLock(func() { siteGone = !siteExists(domain, subdomain) })
			if siteGone {
				return 400, "Site not found"
			}
			slog.Error("hardUpload: can't write the file", "file", file.path, "error", err)
			return 500, "Error writing " + file.path + "; nothing was changed"
		}
	}
	var writable string
	writableNow := func() string { return settingsOf(joinedSite(subdomain, domain)).writable }
	withReadLock(func() { writable = writableNow() })
	permissionsOfUpload(strings.TrimSuffix(siteFolder(domain, subdomain), "/"), stagingDir, writable)
	if info, statErr := os.Stat(stagingDir); statErr == nil { // Those of the user of the site, where it has one
		publicMode = info.Mode().Perm()
	}

	beforeUploadSwap()
	contentDir := siteDir + publicDirName
	previousDir := contentDir + previousFolderMark + newSessionToken()[:16]
	siteGone, leaving, dirChanged, sessionEnded, held, otherWritable := false, false, false, false, false, false
	var waitsFor fs.FileInfo // The @ that is held
	var took time.Duration   // How long the disk took to say so
	var aside string
	var backErr error
	swap := func(insist time.Duration) {
		withGlobalLock(func() {
			waited := held
			held = false
			if sessionEnded = !sessionOpenLocked(action.session); sessionEnded {
				return
			}
			if dirChanged = sitesDir.Get() != baseDir; dirChanged { // setM changes it with this lock held
				return
			}
			if siteGone = !siteExists(domain, subdomain); siteGone {
				return
			}
			if leaving = siteLeaving(domain, subdomain); leaving { // Its folder may be moved at any moment, without this lock
				return
			}
			began := time.Now()
			current, _ := os.Lstat(contentDir)
			if waited && !os.SameFile(waitsFor, current) {
				return // Another upload, that came later, is in place: this one would undo it. err is still why it isn't
			}
			aside, err, backErr = swapPublicDir(contentDir, strings.TrimSuffix(stagingDir, "/"), previousDir, publicMode, insist)
			took = time.Since(began)
			if held = errors.As(err, &publicDirHeld{}); held {
				waitsFor = current
				_ = os.SameFile(waitsFor, waitsFor) // As in tryDeletion
				return
			}
			publicSwaps.Add(1) // Once it ends: a look of checkSites made meanwhile says nothing
			otherWritable = writableNow() != writable
		})
	}
	// On Windows, @ can't be moved while something of it is open. No request starts while the lock is held, so the
	// short answers end while the first try insists. What takes longer, or waits for the lock itself (a script that
	// asks Turbo for a page), is waited for without it.
	swap(publicDirPatience)
	if held {
		action.retryWhileHeld(func(last bool) (bool, time.Duration) {
			if last {
				swap(publicDirPatience)
			} else {
				swap(0)
			}
			return held, took
		})
	}
	if sessionEnded {
		return 400, msgSessionEnded
	}
	if dirChanged {
		return 400, "The sites directory changed during the upload: nothing was replaced"
	}
	if siteGone {
		return 400, "Site not found"
	}
	if leaving {
		return 400, "The site is being deleted: nothing was replaced"
	}
	if aside != "" {
		slog.Warn("hardUpload: what was made in the public directory while it was being replaced is left aside, until a start of Turbo deletes it", "folder", aside)
	}
	if backErr != nil {
		slog.Error("hardUpload: can't replace the public directory, nor leave it as it was: put back in it what is in the backup", "directory", contentDir, "backup", previousDir, "error", err, "backError", backErr)
		return 500, "The public directory could not be replaced, nor left as it was: what the site is missing is in " + previousDir + ". Put it back in " + publicDirName
	}
	if err != nil { // On Windows, for one, a file of @ that is open
		slog.Error("hardUpload: can't replace the public directory", "directory", contentDir, "error", err)
		return 400, "The public directory could not be replaced (open files?); nothing was changed"
	}
	if otherWritable { // Its "D" was changed meanwhile, and the permissions of the upload are for the one before
		resetSiteAccess(strings.TrimSuffix(siteFolder(domain, subdomain), "/"))
	}
	if err = removeTree(previousDir); err != nil {
		slog.Warn("hardUpload: can't delete the previous content", "directory", previousDir, "error", err)
	}
	if len(discarded) > 0 {
		return 200, "Data uploaded. Discarded: " + strings.Join(discarded, ", ")
	}
	return 200, "Data uploaded"
}

// publicDirPatience is how long swapPublicDir insists on putting an upload at @ or on leaving @ as it was, and
// hardUpload, first and last, on moving an @ that has something open. Every request waits meanwhile for the global
// lock. A variable for tests.
var publicDirPatience = 300 * time.Millisecond

// publicDirWait is how long retryWhileHeld waits, without a lock, for what is open in a folder, trying every
// publicDirPause: as long as an answer may take with the default WT. Variables for tests.
var publicDirWait, publicDirPause = 10 * time.Second, 20 * time.Millisecond

// retryWhileHeld has try move again a folder that something open holds (heldOpen), until it isn't held or publicDirWait
// is over: that try is the last one. What holds it may need the locks that try takes, so the pauses grow with took, how
// long the disk took. It gives up if the client leaves: who cancels something must not find it done later.
func (action *panelAction) retryWhileHeld(try func(last bool) (held bool, took time.Duration)) {
	for end, pause := time.Now().Add(publicDirWait), publicDirPause; ; {
		time.Sleep(min(pause, time.Until(end)))
		if action.request.Context().Err() != nil {
			return
		}
		last := !time.Now().Before(end)
		held, took := try(last)
		if !held || last {
			return
		}
		pause = max(publicDirPause, 4*took)
	}
}

// publicDirHeld is the error of an @ that something open holds (heldOpen): nothing was changed, and another try may
// work.
type publicDirHeld struct{ error }

// heldOpen reports whether err is how Windows refuses to move a folder while something of it is open: a file, or the
// folder itself, by a process that works in it. Missing permissions give the same error, and what was held up another
// one (unlessHeldUp). The other systems move it.
func heldOpen(err error) bool {
	const accessDenied, sharingViolation, aborted = syscall.Errno(5), syscall.Errno(32), syscall.Errno(995) // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_OPERATION_ABORTED
	var code syscall.Errno
	return runtime.GOOS == "windows" && errors.As(err, &code) && (code == accessDenied || code == sharingViolation || code == aborted)
}

// swapPublicDir puts stagingDir, the folder of an upload, in the place of contentDir, the @ of its site, which goes to
// previousDir. Between the two renames a running script can make @ again ("mkdir -p @/cache"), and a folder can't take
// the name of one that is there: its contents are poured into it (pourInto). It insists for publicDirPatience, as on
// Windows an antivirus may have a file open; on moving @ away, for insist, and only if that is why it fails.
//
// With err, the upload isn't in place, and @ is as it was; with backErr too, what @ lacks is in previousDir. aside is
// where what was at @ when the upload was given up is left. Callers hold the global lock.
func swapPublicDir(contentDir string, stagingDir string, previousDir string, mode fs.FileMode, insist time.Duration) (aside string, err error, backErr error) {
	place := func(folder string) (err error) {
		for end := time.Now().Add(publicDirPatience); ; time.Sleep(5 * time.Millisecond) {
			err = renameFile(folder, contentDir)
			if err != nil && isFolder(folder) && isFolder(contentDir) {
				if err = pourInto(folder, contentDir); err == nil {
					os.Chmod(contentDir, mode) // #nosec G104 G302 -- best effort: the public folder of a site, as its previous one
				}
			}
			if err == nil || time.Now().After(end) {
				return err
			}
		}
	}
	for end := time.Now().Add(insist); ; time.Sleep(5 * time.Millisecond) {
		if err = renameFile(contentDir, previousDir); err == nil {
			break
		}
		if _, statErr := os.Lstat(previousDir); statErr == nil { // It was moved, though the error says that it wasn't
			break
		}
		if !heldOpen(err) {
			return "", err, nil
		}
		if !time.Now().Before(end) {
			return "", publicDirHeld{err}, nil
		}
	}
	if err == nil {
		if err = place(stagingDir); err == nil {
			return "", nil, nil
		}
	}
	aside = contentDir + uploadFolderMark + newSessionToken()[:16]
	if renameFile(contentDir, aside) != nil {
		aside = ""
	}
	backErr = place(previousDir)
	return aside, err, backErr
}

// pourInto moves what from has into to, replacing what has the same name and merging the folders that both have. With
// an error, what couldn't be moved is still in from.
func pourInto(from string, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		source, target := from+"/"+entry.Name(), to+"/"+entry.Name()
		moveErr := renameFile(source, target)
		if moveErr != nil && isFolder(source) && isFolder(target) {
			moveErr = pourInto(source, target)
		}
		if err == nil { // The others are moved all the same: the more a site has of what it had, the better
			err = moveErr
		}
	}
	if err == nil {
		os.Remove(from) // #nosec G104 -- best effort: it has nothing left
	}
	return err
}

// isFolder reports whether path is a folder itself, and not a link to one, whose content isn't to be touched.
func isFolder(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

// errUploadNameTaken is the error of an uploaded file whose name, or that of one of its folders, an earlier one of the
// upload has.
var errUploadNameTaken = errors.New("another file of the upload has that name")

// writeUploadedFile writes an uploaded file to base+rel, never over another one of the upload (errUploadNameTaken). The
// disk says which names are the same, as each file system has its own rules for capitals and accents.
func writeUploadedFile(uploadedFile *customNetHttp.FileHeader, base string, rel string) error {
	srcFile, err := uploadedFile.Open()
	if err != nil {
		return err
	}
	defer srcFile.Close() // #nosec G307 -- in memory (P10): closing it can't fail

	var dstFile *os.File
	if err = mkdirUnder(base, path.Dir(rel), 0755); err == nil { // Public web content of a site, served by Turbo
		dstFile, err = os.OpenFile(base+rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644) // #nosec G302 G304 -- public web content; uploadedFilePath rejects .. and absolute paths, so it stays under the upload folder
	}
	if err != nil {
		if errors.Is(err, fs.ErrExist) || otherKindInPlace(base, rel) {
			return errUploadNameTaken
		}
		return err
	}
	_, err = io.Copy(dstFile, srcFile)
	if closeErr := dstFile.Close(); err == nil { // A failed close can mean an incomplete file
		err = closeErr
	}
	return err
}

// otherKindInPlace reports whether, under base, rel is a folder, or one of its folders is a file: each system has its
// own errors for writing there.
func otherKindInPlace(base string, rel string) bool {
	for i := range len(rel) + 1 {
		if i == len(rel) || rel[i] == '/' {
			if info, err := os.Lstat(base + rel[:i]); err == nil && info.IsDir() == (i == len(rel)) {
				return true
			}
		}
	}
	return false
}

// mkdirUnder makes the folders of dir (a path with "/"; "." for none) under base, which ends with "/". base itself is
// never made: with its site deleted meanwhile, or its disk not there, this has to fail instead of making it again,
// empty.
func mkdirUnder(base string, dir string, mode os.FileMode) error {
	if dir == "." {
		return nil
	}
	made := base
	for _, segment := range strings.Split(dir, "/") {
		made += segment + "/"
		if err := os.Mkdir(made, mode); err != nil && !dirExists(made) { // Made already, or a link to one
			return err
		}
	}
	return nil
}

// beforeSessionRenewal runs right before a panel request renews its session (a hook for tests).
var beforeSessionRenewal = func() {}

// beforeUploadSwap runs right before hardUpload puts the uploaded files in place of @ (a hook for tests).
var beforeUploadSwap = func() {}

// afterUploadFolderMade runs once hardUpload has made the folder of an upload (a hook for tests).
var afterUploadFolderMade = func() {}

// uploadSessionRenewal is how often an upload renews its session while its body arrives and its files are written.
var uploadSessionRenewal = time.Minute

// keepSession renews the session of an upload, every uploadSessionRenewal: one that takes longer than sessionLifetime
// to arrive, or to be written, isn't an idle session.
func (action *panelAction) keepSession() {
	if time.Since(action.renewed) >= uploadSessionRenewal {
		action.renewed = time.Now()
		renewSession(action.session, action.request)
	}
}

// sessionKeptBody is the body of an upload whose password was already checked: it keeps its session while it arrives.
type sessionKeptBody struct {
	io.ReadCloser
	action *panelAction
}

func (body *sessionKeptBody) Read(p []byte) (int, error) {
	body.action.keepSession()
	return body.ReadCloser.Read(p)
}

// lockedCheck runs a validator holding the global write lock, releasing it even if the validator panics.
func lockedCheck(check func() (bool, string)) (bool, string) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	return check()
}

// lockedCheckLooking is lockedCheck with what look saw of the disk (diskLook). The files that the check decided to
// delete are removed once the lock is released: if one can't be, the change is undone and the answer is that failure.
func lockedCheckLooking(look *diskLook, check func() (bool, string)) (bool, string) {
	applied, message := lockedCheck(func() (bool, string) {
		lookedDisk = look
		defer func() { lookedDisk = nil }()
		return check()
	})
	if failure := look.removeDeferred(); failure != "" {
		return false, failure
	}
	return applied, message
}

// setSitesDir is setM once the current password matched. The directory is checked before taking any lock;
// settingsUpdateMutex keeps the periodic reload from mixing the two. Its turbo.config applies whole, and the answer
// says what it changed of PA and of the credentials. Without one there, or with a pointer in the start directory, the
// settings in use stay, to be written there with the next save. If its "M" leads to another directory, that one is set.
func (action *panelAction) setSitesDir(value string) (bool, string) {
	resolved, err := resolveSitesDir(value)
	if err != nil {
		return false, "Sites directory not found"
	}
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() {
		return false, "Sites directory not found"
	}
	// One whose sites can't be listed (permissions that only let it be crossed) would leave the server without sites.
	if _, err := os.ReadDir(resolved); err != nil {
		return false, "Sites directory can't be read"
	}
	if sameDir(resolved, sitesDir.Get()) {
		return false, msgSitesDirUnchanged
	}
	if problem := sitesDirWithoutUsers(resolved); problem != "" {
		return false, "The sites directory is not changed. " + problem
	}
	// Counted as the next start will: a save leaves the turbo.config of the start directory pointing to this one. Its
	// own "M" isn't followed: going back there stays there.
	start := sameDir(resolved, startDir)
	hops := 1
	if start {
		hops = 0
	}
	// The turbo.config there and every directory it leads to, before anything changes.
	if err := configFileProblem(resolved, start, hops); err != nil {
		return false, "The sites directory is not changed. " + configErrorMessage(err, false)
	}
	// A copy of the directory in use, whose "M" still names it, leads back: nothing would change, though the answer
	// said so.
	if !start {
		if end := sitesDirChainEnd(resolved, nil); !sameDir(end, resolved) && sameDir(end, sitesDir.Get()) {
			return false, "The sites directory is not changed. The turbo.config of " + resolved + " leads back to the sites directory in use (its \"M\"): change that \"M\", or delete that turbo.config to keep the settings in use there"
		}
	}
	settingsUpdateMutex.Lock()
	defer settingsUpdateMutex.Unlock()
	type panelSettings struct{ access, user, hash string }
	current := func() panelSettings {
		return panelSettings{panelAccess.Load().setting, panelUser.Get(), panelPasswordHash.Get()}
	}
	before := current()
	message := "Sites directory set"
	options := reloadOptions{target: resolved, targetValue: value, keepWithoutConfig: true, ignorePointer: start, action: action}
	configBytes, readErr := os.ReadFile(resolved + configFileName) // #nosec G304 -- turbo.config of the sites directory chosen by the administrator
	kept := readErr != nil || start && isSitesDirPointer(configBytes)
	// The directory is put in use with its configuration, at once (updateSettingsFollowing), or nothing changes.
	if err = updateSettingsFollowing(true, hops, options); err != nil {
		if errors.Is(err, errSessionEnded) {
			return false, msgSessionEnded
		}
		slog.Error(configErrorMessage(err, false))
		return false, "The sites directory is not changed. " + configErrorMessage(err, false)
	}
	// With the HTTPS of its sites at once
	loadAutoStore()
	if end := sitesDir.Get(); !sameDir(end, resolved) { // Followed from there
		message += ": " + end + ", where the \"M\" of the turbo.config of " + resolved + " leads"
	}
	if kept {
		return true, message + ". No turbo.config there: the global settings, the credentials and the lists in use are kept, and they will be written there when saving"
	}
	shown := func(access string) string {
		if access == "" {
			return "any host and network"
		}
		return access
	}
	after := current()
	var changes []string
	if after.access != before.access {
		changes = append(changes, "where the panel answers (PA): \""+shown(before.access)+"\" → \""+shown(after.access)+"\"")
	}
	if after.user != before.user || after.hash != before.hash {
		changes = append(changes, "the panel's user or password: those of that directory apply")
	}
	if len(changes) > 0 {
		message += ". Its turbo.config changes " + strings.Join(changes, "; ")
	}
	return true, message
}

// dangerousActionPasswordOK checks the current password, sent in param of values, of an action that a stolen session
// alone must not do: run programs, serve the source of scripts, make a file run as a page, send visitors elsewhere, cut
// the sites off, delete a site or its HTTPS, change what every site serves or what the actions read, or close every
// session. It reports whether to go on; if not, it has answered.
func dangerousActionPasswordOK(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, session string, values map[string][]string, param string) bool {
	password, sent := values[param]
	if !sent || len(password) == 0 {
		badReq(responseWriter, msgMissingData+": the current password ("+param+")")
		return false
	}
	return currentPasswordOK(responseWriter, request, session, password[0])
}

// siteKnown is siteExists for who doesn't hold the global lock.
func siteKnown(domain string, subdomain string) (exists bool) {
	withReadLock(func() { exists = siteExists(domain, subdomain) })
	return exists
}

// certificatePasswordNeeded reports whether cfg<key> with the parameters of form needs the current password, as what
// takes a site down does: deleting a certificate (C and PC with a=0), turning HTTPS off (S with a=0), and what stops a
// renewal: removing the e-mail (E with an empty a) or changing the DNS adapter (A, or y of C and PC). The validators of
// C and S only take "0" or "1", so no other way of writing 0 passes here. What the scripts can write (D) always does.
// Callers hold the global lock.
func certificatePasswordNeeded(key string, form map[string][]string) bool {
	value := func(name string) (string, bool) {
		if values, sent := form[name]; sent && len(values) > 0 {
			return values[0], true
		}
		return "", false
	}
	a, _ := value("a")
	if (key == "C" || key == "PC" || key == "S") && a == "0" {
		return true
	}
	adapter, adapterSent := value("y")
	if key == "PC" {
		return adapterSent && adapter != panelCertAdapter
	}
	siteKey, _ := value("s")
	if subdomain, _ := value("d"); subdomain != "" {
		siteKey = subdomain + "." + siteKey
	}
	settings := siteSSLConfig[siteKey]
	if settings == nil { // No such site: its validator answers
		return false
	}
	switch key {
	case "D": // Its scripts could no longer write, or could change more
		return true
	case "M": // What renews its certificate would stop doing it
		return a != modeAuto
	case "E":
		return a == "" && settings.email != ""
	case "A":
		return a != settings.adapter
	case "C": // An empty y keeps the adapter saved (siteSSLSettingCheckers["C"])
		return adapterSent && adapter != "" && adapter != settings.adapter
	}
	return false
}

// changeSiteUser answers cfgU and cfgK, which change the user of a site: its name or its password (a). They always need
// the current password.
func (action *panelAction) changeSiteUser(change func(site string, value string) (bool, string)) {
	form := action.request.Form
	for _, name := range []string{"a", "s", "d"} {
		if _, sent := form[name]; !sent {
			badReq(action.responseWriter, msgMissingData)
			return
		}
	}
	if !dangerousActionPasswordOK(action.responseWriter, action.request, action.session, form, "b") {
		return
	}
	domain, subdomain := form["s"][0], form["d"][0]
	applied, message := action.lockedCheck(func() (bool, string) { return siteExists(domain, subdomain), missingSiteMessage(subdomain) })
	if applied { // The accounts of the system take a while: without the lock
		applied, message = change(strings.TrimSuffix(siteFolder(domain, subdomain), "/"), form["a"][0])
	}
	if !applied {
		action.refused(message)
		return
	}
	respond(action.responseWriter, message)
}

// consoleActionsAPI runs a panel action of currentSession, which came in the cookie (viaCookie) or in the "ok" header.
func consoleActionsAPI(apiPath string, currentSession string, viaCookie bool, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) (handled bool) {
	if request.Method != customNetHttp.MethodPost {
		return false
	}

	defer func() { // A panic in a validator must not take down the panel
		if p := recover(); p != nil {
			slog.Error("Panic in the panel API", "action", apiPath, "error", p)
			reqMsg(responseWriter, 500)
			handled = true
		}
	}()

	if len(apiPath) < 4 {
		return false
	}
	action := &panelAction{responseWriter: responseWriter, request: request, session: currentSession, viaCookie: viaCookie, renewed: time.Now()}
	// No saved value may have control characters; a response template, or the expression of a header or a rewrite, may
	// span lines. hardUpload reads its body itself.
	if apiPath != "hardUpload" {
		err := request.ParseForm()     // Every action reads its parameters from here on
		writeWithin(responseWriter, 0) // What it does is Turbo's (panelAnswer)
		if err != nil {
			formRejected(responseWriter, request, err)
			return true
		}
		if problem := formTextProblem(request, func(name string, value string) bool {
			return apiPath == "addHttpCodeResponse" || name == "b" && (apiPath == "addHeader" || apiPath == "addRewrite") && sentExpression(value)
		}); problem != "" {
			badReq(responseWriter, problem)
			return true
		}
		undoCharReplacements(request, apiPath)
		if !sessionStillOpen(currentSession) {
			loginRequired(responseWriter, request)
			return true
		}
	}
	switch apiPath[:3] {
	case "set":
		apiPath = apiPath[3:]
		if _, handlerExists := defaultSettingValidators["."][apiPath]; handlerExists {
			if _, paramExists := request.Form["a"]; paramExists {
				argumentList := []string{request.Form["a"][0]}
				currentPassword := ""
				if _, paramExists = request.Form["b"]; paramExists {
					currentPassword = request.Form["b"][0]
				}
				// Every setting needs the current password (b), checked before taking the lock, as a wrong one costs a
				// PBKDF2; the validator then gets internalAuth.
				if _, paramExists = request.Form["b"]; !paramExists {
					badReq(responseWriter, msgMissingData)
					return true
				}
				if !currentPasswordOK(responseWriter, request, currentSession, currentPassword) {
					return true
				}
				// What the environment sets comes back at the next start (loadCredentials): a change here would only
				// last until then.
				if (apiPath == "P" && passwordFromEnv) || (apiPath == "U" && userFromEnv) {
					variable := "TURBO_PASSWORD"
					if apiPath == "U" {
						variable = "TURBO_USER"
					}
					badReq(responseWriter, variable+" sets it at start: change it there and restart Turbo")
					return true
				}
				if apiPath == "M" { // Nothing of the new directory is read before the password matched
					if applied, message := action.setSitesDir(argumentList[0]); applied {
						panelHSTS(responseWriter, request) // The panel's certificate is the one of the new directory, or none
						respond(responseWriter, message)
					} else {
						action.refused(message)
					}
					return true
				}
				argumentList = append(argumentList, internalAuth)
				if apiPath == "P" { // PBKDF2 without the global lock
					hash, problem, busy, err := setPasswordHash(argumentList[0], currentPassword)
					if err != nil {
						slog.Error("Can't hash the new password", "error", err)
						reqMsg(responseWriter, 500)
						return true
					}
					if busy {
						responseWriter.Header().Set("Retry-After", "2")
						reqMsg(responseWriter, 503)
						return true
					}
					if problem != "" {
						badReq(responseWriter, problem)
						return true
					}
					argumentList = append(argumentList, hash)
				}

				if apiPath == "C" { // Saving writes files: it takes the locks itself, without holding the global one meanwhile
					if applied, message := defaultSettingValidators["."]["C"](append(argumentList, currentSession)...); applied {
						respond(responseWriter, message)
					} else {
						action.refused(message)
					}
					return true
				}
				applied, message := action.lockedCheck(func() (bool, string) {
					if problem := panelLimitProblem(apiPath, argumentList[0], request); problem != "" {
						return false, problem
					}
					if apiPath == "PA" { // the panel's host can't be a site's
						if list, _ := parsePanelAccess(argumentList[0]); list != nil {
							if conflict := panelHostConflict(list); conflict != "" {
								return false, conflict
							}
							if problem := panelAccessProblem(list, request); problem != "" { // The administrator would lock themselves out
								return false, "The panel would stop answering this very request: " + problem
							}
						}
					}
					ok, msg := defaultSettingValidators["."][apiPath](argumentList...)
					if ok && (apiPath == "U" || apiPath == "P") {
						action.renewCredentialsSessionLocked()
					}
					if ok && apiPath == "PA" { // Where the panel shares its origin with the sites now, as when turbo.config is read
						warnPanelOrigin()
					}
					return ok, msg
				})
				if !applied {
					action.refused(message)
				} else {
					respond(responseWriter, message)
				}
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true
		}
		return false

	case "add":
		apiPath = apiPath[3:]
		switch apiPath {
		case "Rewrite", "MIME", "Header", "Preprocessor":
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			_, argumentParamExists := request.Form["a"]
			_, valueParamExists := request.Form["b"]
			if sourceParamExists && destinationParamExists && argumentParamExists && valueParamExists {
				// A MIME type (text/html for any extension) or a header (Content-Type) can make a site's file run as a
				// page on the panel's origin
				if (apiPath == "Preprocessor" || apiPath == "MIME" || apiPath == "Header") && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "c") {
					return true
				}
				// A rewrite to another address can send away the visitors of any site, and one in the endpoint of a
				// proxy, or inside it, cuts them off from its backend; the others need only the session.
				passwordChecked := apiPath != "Rewrite"
				if apiPath == "Rewrite" {
					withReadLock(func() {
						passwordChecked = externalRewriteTarget(request.Form["b"][0]) || proxyTakes(request.Form["s"][0], request.Form["d"][0], request.Form["a"][0])
					})
					if passwordChecked && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "c") {
						return true
					}
				}
				look := newDiskLook()
				if apiPath == "Preprocessor" { // The disk is looked at before taking the lock; the path is used as sent (literalActions)
					if executable, problem := preprocessorCommand(request.Form["b"][0]); problem == "" {
						look.stat(executable)
						if looked := look.stats[executable]; looked.err != nil {
							if !closedToTurbo(looked.err) { // That, the validator explains
								badReq(responseWriter, "Preprocessor not found")
								return true
							}
						} else if looked.info.IsDir() {
							badReq(responseWriter, "Invalid preprocessor")
							return true
						}
					}
				}
				kind := "=" // The key of the validator: rewrites
				switch apiPath[0] {
				case 'M':
					kind = "$"
				case 'H':
					kind = "."
				case 'P':
					kind = "?"
				}
				entries := map[string]interface{}{request.Form["a"][0]: request.Form["b"][0]}
				applied, message := action.lockedCheckLooking(look, func() (bool, string) {
					// The character replacements, and the rewrite that is there, may have changed since the password was
					// asked for: judged again as the validator will read them.
					if !passwordChecked && (externalRewriteTarget(request.Form["b"][0]) || proxyTakes(request.Form["s"][0], request.Form["d"][0], request.Form["a"][0])) {
						return false, msgMissingData + ": the current password (c)"
					}
					return subdomainContentCheckers[kind](true, entries, false, request.Form["s"][0], request.Form["d"][0])
				})
				if !applied {
					action.refused(message)
				} else {
					if kind == "?" {
						if _, executable, problem := preprocessorParts(request.Form["b"][0]); problem == "" {
							message += programClosedTo(strings.TrimSuffix(siteFolder(request.Form["s"][0], request.Form["d"][0]), "/"), executable)
						}
					}
					respond(responseWriter, message)
				}
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true

		case "Index", "Alias":
			_, destinationParamExists := request.Form["d"]
			_, sourceParamExists := request.Form["s"]
			_, argumentParamExists := request.Form["a"]
			if destinationParamExists && sourceParamExists && argumentParamExists {
				kind := "-" // The key of the validator: indexes
				if apiPath[0] == 'A' {
					kind = "&"
				}
				argumentValues := map[string]interface{}{request.Form["a"][0]: false}
				applied, message := action.lockedCheck(func() (bool, string) {
					if kind == "&" && panelAnswersOn(strings.ToLower(request.Form["a"][0])) { // The panel's host is never a site's
						return false, "The panel answers on " + request.Form["a"][0] + ": use another host for the panel (PA) or for the alias"
					}
					return subdomainContentCheckers[kind](true, argumentValues, false, request.Form["s"][0], request.Form["d"][0])
				})
				if !applied {
					action.refused(message)
				} else {
					respond(responseWriter, message)
				}
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true

		case "Subdomain":
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if !sourceParamExists || !destinationParamExists {
				badReq(responseWriter, msgMissingData)
				return true
			}
			applied, message := action.addSiteFromPanel(request.Form["s"][0], request.Form["d"][0])
			if !applied {
				action.refused(message)
				return true
			}
			respond(responseWriter, message+settleSite(strings.TrimSuffix(siteFolder(request.Form["s"][0], request.Form["d"][0]), "/")))
			return true

		case "Site":
			if _, sourceParamExists := request.Form["s"]; !sourceParamExists {
				badReq(responseWriter, msgMissingData)
				return true
			}
			applied, message := action.addSiteFromPanel(request.Form["s"][0], "")
			if !applied {
				action.refused(message)
				return true
			}
			respond(responseWriter, message+settleSite(strings.TrimSuffix(siteFolder(request.Form["s"][0], ""), "/")))
			return true

		case "Denied", "HttpCodeResponse", "CharsReplace":
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if sourceParamExists && destinationParamExists {
				// Denying an IP too: that of a proxy in front would cut the sites off.
				if !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
					return true
				}
				kind := "#" // The key of the handler: responses
				switch apiPath[0] {
				case 'C':
					kind = "_"
				case 'D':
					kind = "@"
					if isClientIP(request.Form["s"][0], request) { // The panel would lock itself out
						badReq(responseWriter, "Current IP")
						return true
					}
				}
				applied, message := action.lockedCheck(func() (bool, string) { return adminAddHandlers[kind](request.Form["s"][0], request.Form["d"][0]) })
				if !applied {
					action.refused(message)
					return true
				}
				respond(responseWriter, message)
				return true
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true
		}
		return false

	case "del":
		apiPath = apiPath[3:]
		switch apiPath {
		case "Index", "Alias", "Preprocessor", "Header", "MIME", "Rewrite":
			_, destinationParamExists := request.Form["d"]
			_, sourceParamExists := request.Form["s"]
			_, argumentParamExists := request.Form["a"]
			if destinationParamExists && sourceParamExists && argumentParamExists {
				// Without its preprocessor, the extension's files would be served as text, their source included. MIME
				// types, headers and proxies need the password as when they are added, and so does a rewrite inside the
				// endpoint of a proxy, which may be what covers a part of its backend
				passwordChecked := apiPath == "Preprocessor" || apiPath == "Header" || apiPath == "MIME"
				if apiPath == "Rewrite" {
					withReadLock(func() { passwordChecked = proxyTakes(request.Form["s"][0], request.Form["d"][0], request.Form["a"][0]) })
				}
				if passwordChecked && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
					return true
				}
				kind := "=" // The key of the deleter: rewrites
				switch apiPath[0] {
				case 'A':
					kind = "&"
				case 'I':
					kind = "-"
				case 'P':
					kind = "?"
				case 'H':
					kind = "."
				case 'M':
					kind = "$"
				}
				site, subdomain := request.Form["s"][0], request.Form["d"][0]
				applied, message := action.lockedCheck(func() (bool, string) {
					if !siteExists(site, subdomain) {
						return false, missingSiteMessage(subdomain)
					}
					if apiPath == "Rewrite" && !passwordChecked && proxyTakes(site, subdomain, request.Form["a"][0]) { // Since it was looked at
						return false, msgMissingData + ": the current password (b)"
					}
					return subdomainContentDeleters[kind](request.Form["a"][0], site, subdomain)
				})
				if !applied {
					action.refused(message)
				} else {
					respond(responseWriter, message)
				}
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true

		case "Site":
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if sourceParamExists && destinationParamExists {
				if !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
					return true
				}
				deleted, message, moved := action.deleteSiteFromPanel(request.Form["s"][0], request.Form["d"][0])
				if deleted {
					endSiteScripts(strings.TrimSuffix(siteFolder(request.Form["s"][0], request.Form["d"][0]), "/"))
				}
				if moved != "" { // Its folder, put aside: deleted without holding the reloads
					if err := siteFolderRemove(moved); err != nil {
						slog.Warn("The folder of a deleted site couldn't be removed: delete it by hand", "folder", moved, "error", err)
						message += ", but some of its files couldn't be. They aren't served: delete their folder by hand (" + moved + ")"
					}
				}
				if !deleted {
					action.refused(message)
					return true
				}
				respond(responseWriter, message)
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true

		case "Denied", "HttpCodeResponse", "CharsReplace":
			_, sourceParamExists := request.Form["s"]
			if sourceParamExists {
				if apiPath != "Denied" && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
					return true
				}
				kind := "#" // The key of the handler: responses
				switch apiPath[0] {
				case 'C':
					kind = "_"
				case 'D':
					kind = "@"
				}
				applied, message := action.lockedCheck(func() (bool, string) { return adminDeleteHandlers[kind](request.Form["s"][0]) })
				if !applied {
					action.refused(message)
					return true
				}
				respond(responseWriter, message)
				return true
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true
		}
		return false

	case "cfg":
		apiPath = apiPath[3:]
		if change := map[string]func(string, string) (bool, string){"U": renameSiteUser, "K": setSiteUserPassword}[apiPath]; change != nil {
			action.changeSiteUser(change)
			return true
		}
		if apiPath == "AC" || apiPath == "PM" || apiPath == "N" || apiPath == "PN" {
			action.automaticCertificates(apiPath)
			return true
		}
		if _, handlerExists := siteSSLSettingCheckers[apiPath]; handlerExists || apiPath == "PC" { // PC: the panel's certificate, of no site
			_, argumentParamExists := request.Form["a"]
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if apiPath == "PC" {
				sourceParamExists, destinationParamExists = true, true
			}
			_, zParamExists := request.Form["z"]
			_, yParamExists := request.Form["y"]
			email := ""
			adapter := ""
			if zParamExists {
				email = request.Form["z"][0]
			}
			if yParamExists {
				adapter = request.Form["y"][0]
			}
			if argumentParamExists && sourceParamExists && destinationParamExists {
				needed := false
				withReadLock(func() { needed = certificatePasswordNeeded(apiPath, request.Form) })
				if needed && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
					return true
				}
				// settingsUpdateMutex keeps the reloads from seeing the files of a certificate changed and its state
				// not. The disk is looked at and written before taking the global lock, and the files removed once it
				// is released.
				applied, message := func() (applied bool, message string) {
					if apiPath == "C" || apiPath == "PC" {
						settingsUpdateMutex.Lock()
						defer settingsUpdateMutex.Unlock()
					}
					look := newDiskLook() // The certificate files C and S look at, looked at before the lock
					known := false        // Only the folders of existing sites (PC has no site)
					savedEmail := ""      // The e-mail Certbot would be given: without a valid one, no folder is made for it
					errorPending := false // An error of the last attempt waits to be answered: Certbot doesn't run this time
					certbotEmail := func() bool {
						if email != "" {
							return certbotEmailProblem(email) == ""
						}
						return savedEmail != ""
					}
					if apiPath == "C" || apiPath == "S" {
						withReadLock(func() {
							if known = siteExists(request.Form["s"][0], request.Form["d"][0]); known {
								siteKey := joinedSite(request.Form["d"][0], request.Form["s"][0])
								settings := siteSSLConfig[siteKey]
								if errorPending = settings == nil || settings.certificate.failed; settings != nil {
									savedEmail = settings.email
								}
							}
						})
					}
					certificatesDir := certificatesFolder()
					if known {
						folder := sitesDir.Get() + siteFolder(request.Form["s"][0], request.Form["d"][0])
						look.siteFiles(folder, request.Form["a"][0] != "0")
						look.stat(certificatesDir)
						// Made only when Certbot is going to run, as the validator decides it: with an e-mail, without
						// a certificate in its time or an error waiting to be answered, and with the disk of the sites
						// there.
						pair := look.certificates[folder]
						current := certificateStateIn(pair.cert, pair.err).current()
						if apiPath == "C" && request.Form["a"][0] == "1" && certbotEmail() && !current && !errorPending {
							if look.away = sitesDirProblem("no certificate is asked for"); look.away == "" && look.missing(certificatesDir) {
								look.makeDir(certificatesDir, 0700)
							}
						}
					}
					if writable, valid := cleanWritable(request.Form["a"][0]); apiPath == "D" && valid && siteKnown(request.Form["s"][0], request.Form["d"][0]) {
						for _, folder := range writableFolders(writable) {
							look.stat(sitesDir.Get() + siteFolder(request.Form["s"][0], request.Form["d"][0]) + publicDirName + "/" + folder)
						}
					}
					if apiPath == "PC" {
						panelDir := sitesDir.Get() + panelCertDirName + "/"
						look.siteFiles(panelDir, request.Form["a"][0] == "1")
						if request.Form["a"][0] == "1" {
							hasHosts := false
							withReadLock(func() { savedEmail, hasHosts = panelCertEmail, len(panelOwnHosts()) > 0 })
							look.stat(certificatesDir)
							look.stat(panelDir + acmeWebrootDirName)
							if hasHosts && certbotEmail() {
								look.away = sitesDirProblem("no certificate is asked for")
							}
							for _, dir := range []string{certificatesDir, panelDir + acmeWebrootDirName} {
								if hasHosts && certbotEmail() && look.away == "" && look.missing(dir) {
									look.makeDir(dir, 0700)
								}
							}
						}
					}
					applied, message = action.lockedCheckLooking(look, func() (bool, string) {
						// What is saved may have changed since the password was asked for, or not: judged again as it
						// is applied.
						if !needed && certificatePasswordNeeded(apiPath, request.Form) {
							return false, msgMissingData + ": the current password (b)"
						}
						if apiPath == "PC" {
							return panelCertificateAction(request.Form["a"][0], email, adapter, yParamExists)
						}
						arguments := []string{request.Form["a"][0], request.Form["s"][0], request.Form["d"][0], email, adapter}
						if apiPath == "C" { // x=1, with a=0: the certificate deleted is also taken out of use
							arguments = append(arguments, request.Form.Get("x"))
						}
						return siteSSLSettingCheckers[apiPath](false, arguments...)
					})
					return applied, message
				}()
				if apiPath == "PC" { // With or without its certificate now, whatever the answer says (panelHSTS)
					panelHSTS(responseWriter, request)
				}
				if !applied && isCertificateWait(message) { // In progress, not an error
					responseWriter.Header().Set(contentTypeHeader, jsonContentType)
					responseWriter.WriteHeader(202)
					respond(responseWriter, message)
					return true
				}
				if !applied {
					action.refused(message)
					return true
				}
				if apiPath == "D" { // Also with the value that it had: that sets the permissions again
					site := strings.TrimSuffix(siteFolder(request.Form["s"][0], request.Form["d"][0]), "/")
					resetSiteAccess(site)
					message += settleSite(site)
				}
				respond(responseWriter, message)
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true
		}
		return false

	default:
		switch apiPath {
		case "hardUpload":
			// Bounded whole: a part without a name, or one that isn't form-data, counts for no limit of the form.
			arriving := &arrivingBody{ReadCloser: request.Body}
			request.Body = customNetHttp.MaxBytesReader(unwrapped(responseWriter), arriving, maxBodySize.Load()+uploadFieldsBeforeFiles+uploadFramingAllowance)
			passwordChecked, answered := uploadPasswordFirst(responseWriter, request, arriving, currentSession)
			if answered {
				return true
			}
			if passwordChecked {
				request.Body = &sessionKeptBody{ReadCloser: request.Body, action: action}
			}
			// s and d may come in the URL or in the body, which is read only into memory and up to MBB. A whole site is
			// uploaded at once: up to 10 000 files, each with two headers.
			request = customNetHttp.TurboWithFormLimits(request, 10000, 20000)
			readErr := request.ParseMultipartForm(maxBodySize.Load())
			writeWithin(responseWriter, 0) // Writing the files is Turbo's (panelAnswer)
			if readErr != nil && arriving.late {
				readErr = os.ErrDeadlineExceeded
			}
			if readErr != nil && readErr != customNetHttp.ErrNotMultipart {
				formRejected(responseWriter, request, readErr) // 413 if too large, 400 if malformed or not whole
				return true
			}
			if request.MultipartForm != nil {
				defer request.MultipartForm.RemoveAll()
			}
			if !sessionStillOpen(currentSession) {
				loginRequired(responseWriter, request)
				return true
			}
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if !sourceParamExists || !destinationParamExists {
				badReq(responseWriter, msgMissingData)
				return true
			}
			if !passwordChecked && !dangerousActionPasswordOK(responseWriter, request, currentSession, request.PostForm, "b") { // Only in the body: the URL is logged
				return true
			}
			if problem := formTextProblem(request, nil); problem != "" {
				badReq(responseWriter, problem)
				return true
			}
			var exists bool
			withReadLock(func() { exists = siteExists(request.Form["s"][0], request.Form["d"][0]) })

			if !exists {
				badReq(responseWriter, missingSiteMessage(request.Form["d"][0]))
				return true
			}

			if request.MultipartForm == nil || len(request.MultipartForm.File["f"]) == 0 {
				badReq(responseWriter, "No data")
				return true
			}

			baseDir := sitesDir.Get() // hardUpload replaces nothing if a setM changes it meanwhile
			siteDir := baseDir + changeWildcards(request.Form["s"][0]) + "/"
			if request.Form["d"][0] != "" {
				siteDir += changeWildcards(request.Form["d"][0]) + "/"
			}
			status, message := action.hardUpload(request.Form["s"][0], request.Form["d"][0], baseDir, siteDir, request.MultipartForm.File["f"])
			if message == msgSessionEnded {
				action.refused(message)
				return true
			}
			respondStatus(responseWriter, status, message)
			return true

		case "closeSessions":
			// It needs the password, so that a stolen session can't close the administrator's.
			if !dangerousActionPasswordOK(responseWriter, request, currentSession, request.Form, "b") {
				return true
			}
			applied, message := action.lockedCheck(func() (bool, string) {
				action.renewCredentialsSessionLocked()
				return true, "Every session closed: this one goes on with a new token"
			})
			if !applied {
				action.refused(message)
				return true
			}
			slog.Info("Every session of the panel closed from the panel", "ip", ipAddr(request.RemoteAddr))
			respond(responseWriter, message)
			return true

		case "sites":
			// Built with the read lock and written without it: a client that reads slowly would hold back a pending
			// Lock, and every other request with it.
			var response string
			defaultPasswordInUse() // Known before the lock is taken, for defaultPasswordJSON
			withReadLock(func() { response = createDefaultConfig(false, true, false) })
			respondJSON(responseWriter, response)
			return true

		case "subdomains":
			_, paramExists := request.Form["s"]
			if paramExists {
				var exists bool
				response := ""
				withReadLock(func() {
					// Also a domain whose root is kept without its @: its subdomains are still served
					if _, exists = sitesMap[request.Form["s"][0]]; exists {
						response = createSubdomainsList(false, request.Form["s"][0])
					}
				})

				if !exists {
					badReq(responseWriter, "Site not found")
					return true
				}
				respondJSON(responseWriter, response)
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true

		case "subdomainData":
			_, sourceParamExists := request.Form["s"]
			_, destinationParamExists := request.Form["d"]
			if sourceParamExists && destinationParamExists {
				var exists bool
				response := ""
				withReadLock(func() {
					if exists = siteExists(request.Form["s"][0], request.Form["d"][0]); exists {
						response = subdomainDataForPanel(request.Form["s"][0], request.Form["d"][0])
					}
				})

				if !exists {
					badReq(responseWriter, "Subdomain not found")
					return true
				}
				respondJSON(responseWriter, response)
			} else {
				badReq(responseWriter, msgMissingData)
			}
			return true
		}
	}
	return false
}
