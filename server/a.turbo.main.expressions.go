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

// Expressions in the headers and the rewrites of a site (package expr), computed for each request: what they read of it
// (expressionRequest), those already compiled, and what the site does with what they give.

import (
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"turbo/customNetHttp"
	"turbo/internal/expr"
)

// expressionMark starts a header's value, or a rewrite's target, that is an expression. The panel adds it and takes it
// away. A header written as it is can't start with it. That of a proxy goes after its own mark (proxyMark).
const expressionMark = "="

func expressionSource(value string) (string, bool) { return strings.CutPrefix(value, expressionMark) }

// normalizedExpression is value with the "\r\n" that a text area sends as "\n", if it is an expression. A lone "\r"
// doesn't compile.
func normalizedExpression(value string) string {
	if _, isExpression := expressionSource(value); isExpression {
		return strings.ReplaceAll(value, "\r\n", "\n")
	}
	return value
}

// sentExpression reports whether a value that a panel action received is an expression once its character replacements
// are undone.
func sentExpression(value string) bool {
	withReadLock(func() { value = replaceURIChars(value) }) // charReplacements
	value, _ = cutProxy(value)
	_, isExpression := expressionSource(value)
	return isExpression
}

// expressionOptions are what the expressions of target (for a header, the one named header) are compiled with. The
// credentials of the client and of the panel's sessions can't be read: they could be copied into a header or a
// redirection.
func expressionOptions(target expr.Target, header string) expr.Options {
	canonical := customNetHttp.CanonicalHeaderKey(header)
	return expr.Options{
		Target:            target,
		UnreadableHeaders: []string{"Cookie", "Authorization", "Proxy-Authorization", "ok"},
		UnreadableCookies: []string{sessionCookieName, sessionCookieNameTLS},
		NoQuoted:          target == expr.HeaderValue && quotedUnsafeHeaders[canonical],
		NoLabels:          target == expr.HeaderValue && navigationHeaders[canonical],
	}
}

// navigationHeaders are the headers whose URL a browser follows. They don't take SUBDOMAIN nor FIRST_SUBDOMAIN
// (expr.NoLabels): under a wildcard subdomain the client would choose the host the browser goes to, which only the
// targets of the rewrites check.
var navigationHeaders = map[string]bool{"Refresh": true, "Location": true, "Content-Location": true}

// quotedUnsafeHeaders are the headers whose grammar doesn't keep a quoted text together: a ";" or a space inside the
// quotes still ends the value (an attribute of Set-Cookie, a directive of a policy). And Refresh, whose URL a browser
// takes without its quotes.
var quotedUnsafeHeaders = map[string]bool{"Set-Cookie": true, "Content-Security-Policy": true, "Content-Security-Policy-Report-Only": true, "Refresh": true}

// compiledExpressions are the expressions compiled, or their errors. Only what the configuration has, or had, is here:
// emptied whole when it reaches maxCompiledExpressions.
var compiledExpressions struct {
	mutex   sync.Mutex
	entries map[compiledExpressionKey]compiledExpression
}

type compiledExpressionKey struct {
	target   expr.Target
	noQuoted bool
	noLabels bool
	source   string
}

type compiledExpression struct {
	program *expr.Program
	err     error
}

const maxCompiledExpressions = 1024

func compileExpression(target expr.Target, header string, source string) (*expr.Program, error) {
	options := expressionOptions(target, header)
	key := compiledExpressionKey{target, options.NoQuoted, options.NoLabels, source}
	compiledExpressions.mutex.Lock()
	compiled, found := compiledExpressions.entries[key]
	compiledExpressions.mutex.Unlock()
	if found {
		return compiled.program, compiled.err
	}
	compiled.program, compiled.err = expr.Compile(source, options)
	expressionCompiles.Add(1)
	compiledExpressions.mutex.Lock()
	defer compiledExpressions.mutex.Unlock()
	if compiledExpressions.entries == nil || len(compiledExpressions.entries) >= maxCompiledExpressions {
		compiledExpressions.entries = make(map[compiledExpressionKey]compiledExpression)
	}
	if kept, found := compiledExpressions.entries[key]; found { // Compiled meanwhile: everyone gets the same program
		return kept.program, kept.err
	}
	compiledExpressions.entries[key] = compiled
	return compiled.program, compiled.err
}

var expressionCompiles atomic.Int64

// rewriteProgram returns the compiled expression of the target of a rewrite, or of a proxy, kept with the views of the
// state (siteViews), so that requests share no mutex for it. Callers hold the global lock.
func rewriteProgram(source string, proxied bool) (*expr.Program, error) {
	target := expr.RewriteTarget
	if proxied {
		target = expr.ProxyTarget
	}
	kept := viewsKept()
	if kept == nil { // A writer, who may be changing the state: nothing is kept
		return compileExpression(target, "", source)
	}
	programs := &kept.rewriteExpressions
	if proxied {
		programs = &kept.proxyExpressions
	}
	if compiled, found := programs.Load(source); found {
		return compiled.(compiledExpression).program, compiled.(compiledExpression).err
	}
	program, err := compileExpression(target, "", source)
	programs.Store(source, compiledExpression{program, err})
	return program, err
}

// expressionRequest is what an expression reads of a request. requestPath is the decoded, clean path asked for, which
// rewriteMatch matched; servedPath, for a header, the file served, which DIR, FILE, EXT and PATH name there.
type expressionRequest struct {
	request      *customNetHttp.Request
	site         siteMatch
	rewriteMatch string
	requestPath  string
	servedPath   string
	overTLS      bool
}

func (r *expressionRequest) Variable(v expr.Variable) string {
	path := r.requestPath
	switch v {
	case expr.IP:
		return ipAddr(r.request.RemoteAddr)
	case expr.Path:
		return r.servedPath
	case expr.Method:
		return r.request.Method
	case expr.Dir, expr.File, expr.Ext:
		if r.servedPath != "" {
			path = r.servedPath
		}
	}
	if replacer, found := shortcutWordReplacers[v.Name()]; found {
		return replacer(r.request, r.site, r.rewriteMatch, path)
	}
	return ""
}

// Header is the values of the header name of the request, joined. Go keeps Host (HTTP/2's :authority too) apart from
// the others.
func (r *expressionRequest) Header(name string) string {
	if strings.EqualFold(name, "Host") {
		return r.request.Host
	}
	return strings.Join(r.request.Header.Values(name), ", ")
}

// Query is the value of the parameter name of the query as the preprocessors read it (REQUEST.params of dx-lua, $_GET
// of PHP): "&" separates the parameters, and the name has to come among the first maxQueryParameters.
//
// Where the scripts could read something else, it is "", as for a parameter that isn't there: when the name repeats
// with another value (dx-lua keeps the first, PHP the last), or when PHP reads another spelling of it as the same
// variable (phpParameterName), with another value, as an array or alone. Those after the first maxQueryParameters count
// for this too. So a guard that lets through what it recognizes (QUERY('id').matches('^[0-9]+$')) stops all of these;
// one that stops what it recognizes (QUERY('role') != 'admin') doesn't.
func (r *expressionRequest) Query(name string) string {
	_, query, _ := strings.Cut(r.request.RequestURI, "?")
	same, _ := phpParameterName(name)
	value, found, exact, read := "", false, false, 0
	for parameter := range strings.SplitSeq(query, "&") {
		if parameter == "" {
			continue
		}
		if read++; read > maxQueryParameters && !exact { // Not every script reads it
			break
		}
		key, raw, _ := strings.Cut(parameter, "=")
		if key = scriptQueryUnescape(key); key != name {
			php, array := phpParameterName(key)
			if php == "" || php != same {
				continue
			}
			if array { // $_GET holds an array by this name if this one comes last
				return ""
			}
		}
		decoded := scriptQueryUnescape(raw)
		if found && decoded != value {
			return ""
		}
		value, found = decoded, true
		exact = exact || key == name
	}
	if !exact { // Only another spelling: dx-lua reads nothing by this name
		return ""
	}
	return value
}

var phpNameCharacters = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// phpParameterName is the name of the variable of $_GET that PHP makes of the decoded name of a parameter
// (php_register_variable_ex): without its leading spaces, up to a NUL byte or to a "[" that a "]" closes (an array
// then), and with the spaces, the dots and an unclosed "[" as "_". PHP ignores an empty name.
func phpParameterName(name string) (variable string, array bool) {
	name = strings.TrimLeft(name, " ")
	if end := strings.IndexByte(name, 0); end != -1 {
		name = name[:end]
	}
	if open := strings.IndexByte(name, '['); open != -1 && strings.IndexByte(name[open+1:], ']') != -1 {
		name, array = name[:open], true
	}
	return phpNameCharacters.Replace(name), array
}

// phpArrayKeys are the keys with which PHP keeps a parameter in its array, by its decoded name: "b" and "c" for
// "a[b][c]", "" where it is added at the end ("a[]"), none when it's no array. PHP ignores what follows a "]" and isn't
// another key.
func phpArrayKeys(name string) (keys []string) {
	name, _, _ = strings.Cut(name, "\x00")
	_, rest, more := strings.Cut(name, "[")
	for more {
		key, after, closed := strings.Cut(rest, "]")
		if !closed {
			break
		}
		if len(key) == 1 && strings.Contains(cSpace, key) {
			key = ""
		}
		keys = append(keys, key)
		rest, more = strings.CutPrefix(after, "[")
	}
	return keys
}

// phpSamePlace tells whether two parameters of one variable of PHP, with these phpArrayKeys, are in one place of $_GET,
// or one inside the other, where the last replaces the first: "a" and "a[b]" are, "a[b]" and "a[c]" aren't. What "a[]"
// adds may be at any number.
func phpSamePlace(keys, others []string) bool {
	for i := range min(len(keys), len(others)) {
		key, other := keys[i], others[i]
		if key == "" || other == "" {
			_, err := strconv.Atoi(key + other)
			return key == other || err == nil
		}
		if key != other {
			return false
		}
	}
	return true
}

// Cookie is the value of the cookie name as the preprocessors read it (dxLuaCookie, phpCookie), or "" where they read
// different values, as in Query: one with "%XX", between double quotes or with spaces around it, or a cookie that PHP
// takes for another ("a.b" and "a_b") or for an array. Go's reader skips cookies that the scripts read ("\" in the
// value).
func (r *expressionRequest) Cookie(name string) string {
	header := strings.Join(r.request.Header["Cookie"], "; ")
	value, found := dxLuaCookie(header, name)
	php, phpFound, array := phpCookie(header, name)
	if !found || !phpFound || array || php != value {
		return ""
	}
	return value
}

// asciiSpace are the bytes that trim_ascii of Rust drops (dx-core), and cSpace those that isspace of C takes (PHP).
const (
	asciiSpace = " \t\n\f\r"
	cSpace     = " \t\n\v\f\r"
)

// dxLuaCookie is REQUEST.cookies[name] of dx-lua (dx-core's parse_cookies): the first pair of that name. Pairs without
// "=" or with an empty name don't count among the maxQueryParameters read. Names and values are trimmed of ASCII
// spaces, a value loses the double quotes around it, and nothing is decoded.
func dxLuaCookie(header, name string) (value string, found bool) {
	read := 0
	for pair := range strings.SplitSeq(header, ";") {
		if panelSessionPair(pair) {
			continue
		}
		key, raw, hasValue := strings.Cut(strings.Trim(pair, asciiSpace), "=")
		if key = strings.Trim(key, asciiSpace); !hasValue || key == "" {
			continue
		}
		if read++; read > maxQueryParameters {
			break
		}
		if key == name {
			raw = strings.Trim(raw, asciiSpace)
			if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
				raw = raw[1 : len(raw)-1]
			}
			return raw, true
		}
	}
	return "", false
}

// phpCookie is $_COOKIE[phpParameterName(name)] of PHP (php_default_treat_data, php_register_variable_ex). A pair loses
// its leading whitespace; empty ones, or with an empty name, don't count among the maxQueryParameters read. Only the
// value is decoded. The first pair of a variable wins, but one that makes it an array does so wherever it comes, also
// after the first maxQueryParameters, which PHP reads with a larger max_input_vars.
func phpCookie(header, name string) (value string, found, array bool) {
	variable, _ := phpParameterName(name)
	read := 0
	for pair := range strings.SplitSeq(header, ";") {
		if panelSessionPair(pair) {
			continue
		}
		if pair = strings.TrimLeft(pair, cSpace); pair == "" || pair[0] == '=' {
			continue
		}
		if read++; read > maxQueryParameters && !found {
			break
		}
		key, raw, _ := strings.Cut(pair, "=")
		switch php, isArray := phpParameterName(key); {
		case php != variable:
		case isArray:
			array = true
		case !found:
			value, found = phpCookieUnescape(raw), true
		}
	}
	return value, found, array
}

func (r *expressionRequest) HTTPS() bool { return r.overTLS }

type headerExpression struct {
	name    string
	program *expr.Program
}

// siteHeaderExpressions returns, of the headers of a site, those written as they are, the expressions, the first that
// doesn't compile (with why) and the headers that they read (Vary).
func siteHeaderExpressions(headers map[string]string) (fixed map[string]string, expressions []headerExpression, broken string, brokenWhy string, vary []string) {
	for _, name := range sortedKeys(headers) {
		source, isExpression := expressionSource(headers[name])
		if !isExpression {
			if fixed == nil {
				fixed = make(map[string]string, len(headers))
			}
			fixed[name] = headers[name]
			continue
		}
		program, err := compileExpression(expr.HeaderValue, name, source)
		if err != nil {
			if broken == "" {
				broken, brokenWhy = name, err.Error()
			}
			continue
		}
		expressions = append(expressions, headerExpression{name, program})
		vary = expressionVary(vary, program)
	}
	return fixed, expressions, broken, brokenWhy, vary
}

// expressionVary adds to vary the headers that program reads, and Cookie if it reads a cookie, for the caches.
func expressionVary(vary []string, program *expr.Program) []string {
	names := program.ReadsHeaders()
	if program.ReadsCookies() {
		names = append(names, "Cookie")
	}
	for _, name := range names {
		name = customNetHttp.CanonicalHeaderKey(name)
		if !headerListHas(vary, name) {
			vary = append(vary, name)
		}
	}
	return vary
}

// addVary adds to the Vary of a response the names it doesn't list yet.
func addVary(header customNetHttp.Header, names []string) {
	for _, name := range names {
		if !headerListHas(header.Values("Vary"), name) {
			header.Add("Vary", name)
		}
	}
}

// setSiteHeader sets a header of the site in a response. A Content-Security-Policy is added to the one already set
// (panelCSP, on the panel's own host), never in its place, where a panel's session could allow scripts: browsers apply
// them all.
func setSiteHeader(header customNetHttp.Header, name string, value string) {
	if customNetHttp.CanonicalHeaderKey(name) == "Content-Security-Policy" && header.Get(name) != "" {
		header.Add(name, value)
		return
	}
	header.Set(name, value)
}

type computedHeader struct {
	name  string
	value string
}

// computeHeaders evaluates the expressions of the headers of the plan's site for the file served. One that fails, or
// doesn't compile, answers 500 and returns false: its header may be what keeps a page safe, and a client could make it
// fail. The file of an ACME challenge goes without them, so that a broken expression doesn't stop the certificate.
func (plan *servePlan) computeHeaders(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, servedPath string) ([]computedHeader, bool) {
	if plan.acmeChallenge || len(plan.headerExpressions) == 0 && plan.brokenHeader == "" {
		return nil, true
	}
	if plan.brokenHeader != "" {
		if logDueOnceAMinute(plan.root + "|header|" + plan.brokenHeader) {
			slog.Error("Header whose expression doesn't compile: the site answers 500 (reported once a minute)", "site", plan.root, "header", plan.brokenHeader, "reason", plan.brokenWhy)
		}
		reqMsg(responseWriter, 500)
		return nil, false
	}
	read := &expressionRequest{request: request, site: plan.site, rewriteMatch: plan.rewriteMatch, requestPath: plan.requestPath, servedPath: servedPath, overTLS: plan.overTLS}
	computed := make([]computedHeader, 0, len(plan.headerExpressions))
	for _, header := range plan.headerExpressions {
		value, err := header.program.Header(read)
		if err != nil {
			if logDueOnceAMinute(plan.root + "|header|" + header.name) {
				slog.Error("Header expression failed: 500 (reported once a minute)", "site", plan.root, "header", header.name, "reason", err.Error())
			}
			reqMsg(responseWriter, 500)
			return nil, false
		}
		if value != "" {
			computed = append(computed, computedHeader{header.name, value})
		}
	}
	return computed, true
}

// joinedVary is base with the names of more it doesn't have. base, a view's, isn't changed: requests share it.
func joinedVary(base []string, more []string) []string {
	var joined []string // Made when the first name is added
	for _, name := range more {
		if headerListHas(base, name) || headerListHas(joined, name) {
			continue
		}
		if joined == nil {
			joined = append(make([]string, 0, len(base)+len(more)), base...)
		}
		joined = append(joined, name)
	}
	if joined == nil {
		return base
	}
	return joined
}

// maxExpressionTarget is the length of the target that the expression of a rewrite may give, once placed.
const maxExpressionTarget = 2048

// expressionTarget evaluates the expression of a rewrite (source), or of a proxy (proxied), for a request, and gives its
// target as shortcutWordsChecked does ("N/…", "H…" or "S…"): the texts of the expression as they are, and the rest
// encoded for where it goes; "" when the rewrite doesn't apply. The names are for Vary. It returns true once it has
// answered 500: for an expression that fails or doesn't compile, a target too long, and one whose start or host the
// client would choose, which Compile refuses and is checked again here.
func expressionTarget(responseWriter customNetHttp.ResponseWriter, read *expressionRequest, source string, proxied bool) (string, []string, bool) {
	logKey := joinedSite(read.site.siteSubdomain, read.site.siteDomain) + "|rewrite|" + read.rewriteMatch
	fail := func(message string, reason string) (string, []string, bool) {
		if logDueOnceAMinute(logKey) {
			slog.Error(message+" (reported once a minute)", "site", joinedSite(read.site.siteSubdomain, read.site.siteDomain), "source", read.rewriteMatch, "reason", reason)
		}
		reqMsg(responseWriter, 500)
		return "", nil, true
	}
	program, err := rewriteProgram(source, proxied)
	if err != nil {
		return fail("Rewrite whose expression doesn't compile: 500", err.Error())
	}
	vary := expressionVary(nil, program)
	parts, err := program.Rewrite(read)
	if err != nil {
		return fail("Rewrite expression failed: 500", err.Error())
	}
	if len(parts) == 0 {
		return "", vary, false
	}
	first := parts[0]
	lower := strings.ToLower(first.Text)
	var writer *targetWriter
	switch {
	case first.Class != expr.Const:
		return fail("Rewrite expression that doesn't start with a text of its own: 500", "the first part isn't a text of the expression")
	case strings.HasPrefix(lower, "https://"):
		writer = newTargetWriter(read.request, true)
		writer.text("S" + first.Text[len("https://"):])
	case strings.HasPrefix(lower, "http://"):
		writer = newTargetWriter(read.request, true)
		writer.text("H" + first.Text[len("http://"):])
	case strings.HasPrefix(first.Text, "/"):
		writer = newTargetWriter(read.request, false)
		writer.text("N" + first.Text)
	default:
		return fail("Rewrite expression that doesn't start with /, http:// or https://: 500", "the target starts with something else")
	}
	labels := 0 // In the host: 1 right after labels that the client may choose (SUBDOMAIN), 2 after them and a "."
	for _, part := range parts[1:] {
		if writer.position == targetInHost {
			ok := true
			if proxied && part.Class != expr.Const {
				return fail("Rewrite expression that would place a value in the host of a proxy: 500", "a part that isn't a text of the expression in the host")
			}
			switch part.Class {
			case expr.Labels:
				labels = 1
			case expr.Const:
				labels, ok = hostAfterLabels(labels, part.Text)
			case expr.Config, expr.Host:
				labels, ok = 0, labels != 1 // Right after the labels, they would start another name
			default:
				return fail("Rewrite expression that would place what the client chose in the host of a redirection: 500", "a part the client chose in the host")
			}
			if !ok {
				return fail("Rewrite expression whose host would end with labels that the client chose: 500", "SUBDOMAIN or FIRST_SUBDOMAIN at the end of the host")
			}
		}
		if part.Class == expr.Const {
			writer.text(part.Text)
			continue
		}
		if part.Encoded && writer.position != targetInHost { // From urlencode: not encoded twice
			writer.encoded(part.Text)
			continue
		}
		writer.value(part.Name, part.Text)
	}
	target := writer.finish()
	if labels != 0 {
		return fail("Rewrite expression whose host would end with labels that the client chose: 500", "SUBDOMAIN or FIRST_SUBDOMAIN at the end of the host")
	}
	if mode := target[0]; (mode == 'H' || mode == 'S') && (len(target) == 1 || strings.IndexByte(redirectHostStarters, target[1]) != -1) {
		return fail("Rewrite expression that gives a redirection without a host: 500", "the host is empty, or starts with what a browser skips")
	}
	if len(target) > maxExpressionTarget {
		return fail("Rewrite expression with a target too long: 500", "longer than 2048 bytes once placed")
	}
	if proxied && (target[0] == 'H' || target[0] == 'S') { // As the address of a text: no user nor password, a real port
		if problem := proxyTargetProblem("http://" + target[1:]); problem != "" {
			return fail("Rewrite expression that gives a proxy a backend that can't be one: 500", problem)
		}
	}
	return target, vary, false
}

// hostAfterLabels is the state of the host of a redirection once text, of the expression, comes after labels that the
// client may choose (state 1, or 2 with a "." after them): 0 when the host goes on, 2 when a "." still waits for the
// rest; false when the labels would end the host, or start another name. Compile checks the same.
func hostAfterLabels(state int, text string) (int, bool) {
	if state == 0 || text == "" {
		return state, true
	}
	host := text
	if end := strings.IndexAny(host, "/?#"); end != -1 {
		host = host[:end]
	}
	if state == 1 {
		if host == "" || host[0] != '.' {
			return 0, false
		}
		if host = host[1:]; host == "" {
			return 2, len(text) == 1 // A "." alone waits for the rest; "./x" ends the host with it
		}
	}
	return 0, host != "" && host[0] > ' ' && strings.IndexByte(`/\?#.:@`, host[0]) == -1
}

// The failures that each request would meet again are logged at most once a minute per key.
var (
	onceAMinuteMutex  sync.Mutex
	onceAMinuteLogged = make(map[string]int64) // Key -> monotonic time of the last line
)

func logDueOnceAMinute(key string) bool {
	now := monotonicNow()
	onceAMinuteMutex.Lock()
	defer onceAMinuteMutex.Unlock()
	if last, found := onceAMinuteLogged[key]; found && now-last < int64(time.Minute) {
		return false
	}
	if len(onceAMinuteLogged) > 10000 { // Bounded: forgotten all at once, at worst one more line each
		clear(onceAMinuteLogged)
	}
	onceAMinuteLogged[key] = now
	return true
}
