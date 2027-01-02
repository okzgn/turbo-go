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
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	pathpkg "path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"turbo/customNetHttp"
)

// ipAddr returns the IP of an address in canonical form (parsedIP), so that a client has one key in the limiter, the
// denied IPs and the sessions. Anything else is returned without its port.
func ipAddr(address string) string {
	if ip, isIP := parsedIP(address); isIP {
		return ip.String()
	}
	if hostName, _, err := net.SplitHostPort(address); err == nil {
		return hostName
	}
	return address
}

// parsedIP reads the IP of "host:port", or an IP alone, without zone; one of IPv4 inside IPv6 gives the IPv4.
func parsedIP(address string) (netip.Addr, bool) {
	if addrPort, err := netip.ParseAddrPort(address); err == nil {
		return addrPort.Addr().Unmap().WithZone(""), true
	}
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// clientAddress is a client's IP (ipAddr) and its key in the per-IP limiter (limiterKey).
type clientAddress struct {
	ip  string
	key string
}

// clientOf is ipAddr and limiterKey of an address, parsed once per request.
func clientOf(address string) clientAddress {
	parsed, isIP := parsedIP(address)
	if !isIP {
		ip := ipAddr(address) // No real connection has one
		return clientAddress{ip, limiterKey(ip)}
	}
	ip := parsed.String()
	if parsed.Is4() {
		return clientAddress{ip, ip}
	}
	prefix, _ := parsed.Prefix(64)
	var text [48]byte // More than the longest /64 takes
	return clientAddress{ip, string(prefix.AppendTo(text[:0]))}
}

func cutAt(input string, delimiter byte) string {
	index := strings.IndexByte(input, delimiter)
	if index != -1 {
		return input[:index]
	}
	return input
}

// cleanOldValues deletes expired entries; it takes the global lock, so callers must not hold it.
func cleanOldValues(store *map[string]int64) {
	globalMutex.Lock()
	defer globalMutex.Unlock()
	now := time.Now().Unix()
	for key, expiry := range *store {
		if now > expiry {
			delete(*store, key)
		}
	}
}

// host resolves the Host of a request against the sites (hostExist). Only valid names, and IP addresses for the site
// "*", reach the sites and the placeholders of the rewrites.
func host(hostHeader string) (bool, string, string, string) {
	name := requestHostName(hostHeader)
	if mayBeIPAddress(name) {
		if address, err := netip.ParseAddr(name); err == nil {
			if existWildcards("*", "") {
				return true, "*", "", address.String()
			}
			return false, "", "", ""
		}
	}
	if !hostNameValid(name) {
		return false, "", "", ""
	}
	return hostExist(name)
}

// mayBeIPAddress spares most requests the parsing of an IP: an IPv6 has ":" and an IPv4 ends in a digit.
func mayBeIPAddress(name string) bool {
	return strings.IndexByte(name, ':') != -1 || name != "" && name[len(name)-1] >= '0' && name[len(name)-1] <= '9'
}

// requestHostName is the name of a Host without its port ("[::1]:80" too), in lower case and without a final dot.
func requestHostName(hostHeader string) string {
	name := hostHeader
	if strings.HasPrefix(name, "[") {
		if end := strings.IndexByte(name, ']'); end != -1 {
			name = name[1:end]
		}
	} else if colon := strings.IndexByte(name, ':'); colon != -1 && strings.Count(name, ":") == 1 {
		name = name[:colon]
	}
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// canonicalHost is a Host as it chooses the site: in lower case, without a final dot, an IPv6 address canonical and in
// brackets, and with its port unless it is empty. It reports false for what isn't a host. An IPv6 zone isn't allowed:
// it could carry any text into the HTTP_HOST and SERVER_NAME of a CGI. An empty Host (HTTP/1.0) is left as it is.
func canonicalHost(hostHeader string) (string, bool) {
	if hostHeader == "" {
		return "", true
	}
	name, port := hostHeader, ""
	if hostHeader[0] == '[' {
		end := strings.IndexByte(hostHeader, ']')
		if end == -1 {
			return "", false
		}
		address, err := netip.ParseAddr(hostHeader[1:end])
		if err != nil || !address.Is6() || address.Zone() != "" {
			return "", false
		}
		if rest := hostHeader[end+1:]; rest != "" {
			if rest[0] != ':' {
				return "", false
			}
			port = rest[1:]
		}
		name = "[" + address.String() + "]"
	} else {
		if strings.ContainsAny(hostHeader, "[]") {
			return "", false
		}
		if colon := strings.IndexByte(hostHeader, ':'); colon != -1 {
			name, port = hostHeader[:colon], hostHeader[colon+1:]
		}
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if name == "" || strings.HasSuffix(name, ".") {
			return "", false
		}
	}
	if port == "" {
		return name, true
	}
	if len(port) > 5 || !onlyDigits(port) { // Another ":" falls here too
		return "", false
	}
	if number, _ := strconv.Atoi(port); number > 65535 {
		return "", false
	}
	return name + ":" + port, true
}

// panelHostName is requestHostName as "PA" lists the hosts (parsePanelAccess): an IP address canonical and unmapped.
func panelHostName(request *customNetHttp.Request) string {
	name := requestHostName(request.Host)
	if mayBeIPAddress(name) {
		if address, err := netip.ParseAddr(name); err == nil {
			return address.Unmap().String()
		}
	}
	return name
}

// hostNameValid reports whether a lower case name is a host name: up to 220 bytes, in labels of 1 to 63 characters of
// [a-z0-9-] that don't start or end with "-".
func hostNameValid(name string) bool {
	if name == "" || len(name) > 220 {
		return false
	}
	labelStart := 0
	for i := 0; i <= len(name); i++ {
		if i < len(name) && name[i] != '.' {
			if c := name[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
			continue
		}
		label := name[labelStart:i]
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		labelStart = i + 1
	}
	return true
}

// hostExist resolves a host against the sites: whether one matches, the wildcard pattern that matched (or ""), the
// subdomain part and the domain part.
//
// The closest name of a site or subdomain wins: the whole host and then the wildcard with the most written after its
// "*". So the subdomain "foo" of example.com serves foo.example.com next to a site *.example.com. The rest of what is
// under a site's name is that site's, even if it answers 404. www.<site>, if redirected to the site, is its name too,
// unless another has it written.
func hostExist(hostHeader string) (found bool, pattern string, subdomain string, domain string) {
	// Twice the bytes of the host that the name of what was found has written, plus one if it serves the host
	closest := -1
	for start := 0; ; { // name is the host, then the host without its first label…
		labels, name, parent := hostHeader[:max(start-1, 0)], hostHeader[start:], ""
		if dot := strings.IndexByte(name, '.'); dot != -1 {
			parent = name[dot:]
		}
		if existWildcards(name, "") {
			served, key := detectWildcards(labels, name)
			if served && key == labels {
				return true, "", labels, name // The whole host: none is closer
			}
			closeness := 2 * len(name)
			if labels == "www" && settingsOf(name).wwwToRoot {
				closeness = 2 * len(hostHeader)
			} else if served {
				closeness += 2*(len(key)-len("*")) + 1
			}
			if closeness > closest {
				found, pattern, subdomain, domain, closest = true, "", labels, name, closeness
			}
		}
		if existWildcards("*"+parent, "") { // Its "*" takes the first label of name
			closeness := 2 * max(len(parent)-len("."), 0)
			if served, _ := detectWildcards(labels, "*"+parent); served {
				closeness++
			}
			if closeness > closest {
				found, pattern, subdomain, domain, closest = true, "*"+parent, labels, name, closeness
			}
		}
		if parent == "" {
			break
		}
		start = len(hostHeader) - len(parent) + len(".")
	}
	if !found {
		upperSubdomains, subdomain, domainName, tld := hostParts(hostHeader)
		if upperSubdomains != "" {
			upperSubdomains += "."
		}
		if domainName != "" {
			domainName += "."
		}
		return false, "", upperSubdomains + subdomain, domainName + tld
	}
	return found, pattern, subdomain, domain
}

// hostServedBySite reports whether a site serves hostHeader, so that an alias of it would hide the site. A domain kept
// without its root (@) doesn't serve its own name. Callers hold the global lock.
func hostServedBySite(hostHeader string) bool {
	served, pattern, labels, domain := hostExist(hostHeader)
	if !served || labels != "" {
		return served
	}
	if pattern != "" { // A wildcard site (*.com, *): its root serves the name
		domain = pattern
	}
	return existWildcards("", domain)
}

func hostParts(hostHeader string) (string, string, string, string) {
	if hostHeader == "" {
		return "", "", "", ""
	}
	var part1 string
	var part2 string
	var part3 string
	var subdomainsCombined string
	dotIdx := len(hostHeader) - 1
	if hostHeader[dotIdx] == '.' { // With a final dot the TLD would be empty
		for {
			hostHeader = hostHeader[:dotIdx]
			dotIdx -= 1
			if dotIdx < 0 || hostHeader[dotIdx] != '.' {
				break
			}
		}
	}
	for {
		dotIdx = strings.IndexByte(hostHeader, '.')
		if dotIdx == -1 {
			break
		}
		part3 = part2
		part2 = part1
		part1 = hostHeader[:dotIdx]
		hostHeader = hostHeader[dotIdx+1:]
		if part1 == "" {
			part1 = part2
			part2 = part3
			part3 = ""
			continue
		}
		if part3 != "" {
			if subdomainsCombined != "" {
				subdomainsCombined += "."
			}
			subdomainsCombined += part3
		}
	}
	return subdomainsCombined, part2, part1, hostHeader
}

func hostDisposition(hostHeader string) bool {
	length := len(hostHeader)
	lastWildcard := strings.LastIndexByte(hostHeader, '*')
	if length < 1 || length > 220 ||
		hostHeader[0] == '.' || hostHeader[length-1] == '.' ||
		hostHeader[0] == '-' || hostHeader[length-1] == '-' ||
		strings.Contains(hostHeader, "..") ||
		strings.Contains(hostHeader, ".-") ||
		strings.Contains(hostHeader, "-.") ||
		((lastWildcard != -1) && length > 1 && ((lastWildcard != 0) || (hostHeader[lastWildcard+1] != '.'))) {
		return true
	}
	return false
}

func hostOk(hostHeader string) (bool, string) {
	if hostDisposition(hostHeader) {
		return false, "Invalid address"
	}
	if !hostChars(hostHeader) {
		return false, "Invalid characters"
	}
	upperSubdomains, subdomain, domainName, tld := hostParts(hostHeader)
	if len(tld) > 63 {
		return false, "Invalid TLD"
	}
	if len(domainName) > 63 {
		return false, "Invalid domain"
	}
	if len(subdomain) > 63 {
		return false, "Too long"
	}
	// The limits of hostNameValid; the 220 bytes of the name are checked by hostDisposition
	for label := range strings.SplitSeq(upperSubdomains, ".") {
		if len(label) > 63 {
			return false, "Too long"
		}
	}
	return true, ""
}

func hostChars(hostHeader string) bool {
	for i := 0; i < len(hostHeader); i++ {
		if c := hostHeader[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '*') {
			return false
		}
	}
	return true
}

func extChars(extension string) bool {
	if extension != "" && extension[0] == '.' {
		extension = extension[1:]
	}
	if extension == "" { // "." alone isn't an extension
		return false
	}
	// What follows the last dot is the extension (ext): "tar.gz" would match no file
	if extension[0] == '-' || extension[len(extension)-1] == '-' || strings.IndexByte(extension, '.') != -1 || strings.Contains(extension, "--") {
		return false
	}
	for i := 0; i < len(extension); i++ {
		if !nameByte(extension[i]) {
			return false
		}
	}
	return true
}

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.'
}

func headerChars(headerName string) bool {
	for i := 0; i < len(headerName); i++ {
		if !nameByte(headerName[i]) {
			return false
		}
	}
	return true
}

// replaceURIChars undoes the character replacements of §2.1 of the API ("-.-" back to ";") in one pass, the longest
// tokens first, so the result doesn't depend on the order of the map. Callers hold the global lock.
func replaceURIChars(uri string) string {
	tokens := make([]string, 0, len(charReplacements))
	chars := make(map[string]string, len(charReplacements))
	for char, token := range charReplacements {
		tokens = append(tokens, token)
		chars[token] = char
	}
	sort.Slice(tokens, func(i, j int) bool {
		if len(tokens[i]) != len(tokens[j]) {
			return len(tokens[i]) > len(tokens[j])
		}
		return tokens[i] < tokens[j]
	})
	pairs := make([]string, 0, 2*len(tokens))
	for _, token := range tokens {
		pairs = append(pairs, token, chars[token])
	}
	return strings.NewReplacer(pairs...).Replace(uri)
}
func changeWildcards(input ...string) string {
	replacement := "#"
	if len(input) == 2 {
		replacement = input[1]
	}
	return strings.ReplaceAll(input[0], "*", replacement)
}
func putWildcards(name string) string {
	return strings.ReplaceAll(name, "#", "*")
}

// detectWildcards returns the key of the subdomain of a site that serves labels: the one written so or the wildcard
// with the most labels written. "api" doesn't serve x.api, which needs a wildcard. No labels is the domain itself,
// which only its root ("") serves, never a wildcard.
func detectWildcards(labels string, site string) (bool, string) {
	if existWildcards(labels, site) {
		return true, labels
	}
	for labels != "" {
		dot := strings.IndexByte(labels, '.')
		if dot == -1 {
			return existWildcards("*", site), "*"
		}
		labels = labels[dot+1:]
		if existWildcards("*."+labels, site) {
			return true, "*." + labels
		}
	}
	return false, ""
}

func existWildcards(pattern string, domain string) bool {
	if domain != "" {
		if _, exists := sitesMap[domain][pattern]; exists {
			return true
		}
		return false
	}
	if _, exists := sitesMap[pattern]; exists {
		return true
	}
	return false
}

// cleanRequestPath decodes a request path and cleans it into an absolute one that can't leave the site's directory. It
// rejects (false: 404) invalid escapes, an encoded "/" or "\", "..", "\", control characters, invalid UTF-8 and what
// pathSegmentAllowed rejects.
func cleanRequestPath(raw string) (string, bool) {
	if strings.Contains(strings.ToLower(raw), "%2f") {
		return "", false
	}
	return decodedRequestPath(raw, true)
}

// decodedRequestPath is cleanRequestPath for a path that no file may have, without fileNames: an encoded "/" is one, and
// any name passes.
func decodedRequestPath(raw string, fileNames bool) (string, bool) {
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	if strings.Contains(strings.ToLower(raw), "%5c") {
		return "", false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.IndexByte(decoded, '\\') != -1 || !textAllowed(decoded, false) {
		return "", false
	}
	for _, segment := range strings.Split(decoded[1:], "/") {
		if segment == ".." || fileNames && !pathSegmentAllowed(segment, windowsNamesApply()) {
			return "", false
		}
	}
	clean := pathpkg.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && clean != "/" {
		clean += "/"
	}
	return clean, true
}

// pathSegmentAllowed reports whether a segment of a path can name a file of a site. Windows drops a final "." or " ":
// "x.php." would open x.php without its preprocessor. windowsNames, always on Windows, also rejects ":" (alternate data
// streams), device names, 8.3 names ("INDEX~1.PHT" opens index.phtml with another extension) and the characters that
// Windows forbids.
func pathSegmentAllowed(segment string, windowsNames bool) bool {
	if segment == "" || segment == "." { // Removed by cleaning
		return true
	}
	if last := segment[len(segment)-1]; last == '.' || last == ' ' {
		return false
	}
	return !windowsNames || (strings.IndexByte(segment, ':') == -1 && !windowsReservedName(segment) && !shortNameMarker(segment) && !windowsForbiddenChar(segment))
}

func windowsForbiddenChar(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || strings.IndexByte(`<>"|?*`, c) != -1 {
			return true
		}
	}
	return false
}

// shortNameMarker reports whether a name has "~" and a digit, as the 8.3 short names of Windows.
func shortNameMarker(name string) bool {
	for i := 0; i+1 < len(name); i++ {
		if name[i] == '~' && name[i+1] >= '0' && name[i+1] <= '9' {
			return true
		}
	}
	return false
}

// windowsReservedName reports whether Windows treats a file name as a device, whatever its case, its extension and the
// dots or spaces after it.
func windowsReservedName(name string) bool {
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if !strings.HasPrefix(base, "COM") && !strings.HasPrefix(base, "LPT") {
		return false
	}
	switch base[3:] {
	case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
		return true
	}
	return false
}

// textProblem says why a text can't be saved in turbo.config, or "": control characters (tab, CR and LF pass with
// whitespace) or invalid UTF-8.
func textProblem(value string, whitespace bool) string {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 || c == 0x7f) && !(whitespace && (c == '\t' || c == '\n' || c == '\r')) {
			return "Control characters not allowed"
		}
	}
	if !utf8.ValidString(value) {
		return "Invalid UTF-8 text"
	}
	return ""
}

func textAllowed(value string, whitespace bool) bool { return textProblem(value, whitespace) == "" }

func putSlash(path string) string {
	length := len(path)
	if length > 0 && path[length-1] != '/' {
		path += "/"
	}
	return path
}

func currentDir() string {
	workingDir, err := os.Getwd()
	if err != nil {
		return ""
	}
	return putSlash(workingDir)
}

func reqMsg(responseWriter customNetHttp.ResponseWriter, statusCode int) {
	customNetHttp.Error(responseWriter, "", statusCode)
}

// siteErrorMsg is reqMsg once the site's headers are set (withoutBodyHeaders).
func siteErrorMsg(responseWriter customNetHttp.ResponseWriter, statusCode int) {
	withoutBodyHeaders(responseWriter.Header())
	customNetHttp.Error(responseWriter, "", statusCode)
}

// errorPageDroppedHeaders are the site's headers that say how to keep or decode another body: a max-age would keep a
// 503 of Turbo in caches, and a Content-Encoding make it unreadable. Some caches read Surrogate-Control and
// X-Accel-Expires before Cache-Control. The rest, security headers among them, stay.
var errorPageDroppedHeaders = []string{"Cache-Control", "Expires", "Surrogate-Control", "X-Accel-Expires", "Etag", "Last-Modified", "Content-Encoding", "Content-Disposition"}

// withoutBodyHeaders removes errorPageDroppedHeaders before an error page of Turbo, or the 412 or 416 of a file, and
// the headers for the caches of CDNs, whose names end in "-Cache-Control" (RFC 9213, 2.4).
func withoutBodyHeaders(header customNetHttp.Header) {
	for _, name := range errorPageDroppedHeaders {
		header.Del(name)
	}
	for name := range header {
		if strings.HasSuffix(name, "-Cache-Control") {
			delete(header, name)
		}
	}
}

// noWriteLimit stands for no limit. With the zero time, HTTP/2 starts another timer for the next limit, which nothing
// stops if the client has already reset its stream.
const noWriteLimit = 10 * 365 * 24 * time.Hour

// writeWithin gives a response limit, from now, to be written (0: no limit). WT counts from the request's headers, and
// over HTTP/2 its end cuts the request itself, also while its body arrives, and can't be moved any more: what reads a
// body, or works for long, moves it first.
func writeWithin(responseWriter customNetHttp.ResponseWriter, limit time.Duration) {
	if limit <= 0 {
		if serverTimeLimits.Load().WT == 0 {
			return // It has no limit to move, and no timer that ends with its stream (noWriteLimit)
		}
		limit = noWriteLimit
	}
	_ = customNetHttp.NewResponseController(responseWriter).SetWriteDeadline(time.Now().Add(limit)) // Not supported only by test writers
}

// writeAfterBody is writeWithin before reading a body: RT limits the reading, and the answer has WT after it.
func writeAfterBody(responseWriter customNetHttp.ResponseWriter, limits *customNetHttp.Timeouts) {
	if limits.RT == 0 || limits.WT == 0 {
		writeWithin(responseWriter, 0)
		return
	}
	writeWithin(responseWriter, limits.RT+limits.WT)
}

// unwrapped is the server's own response under its wrappers. MaxBytesReader needs it to close the connection after a
// body that is too large, instead of waiting for the rest.
func unwrapped(responseWriter customNetHttp.ResponseWriter) customNetHttp.ResponseWriter {
	for {
		wrapper, wraps := responseWriter.(interface {
			Unwrap() customNetHttp.ResponseWriter
		})
		if !wraps {
			return responseWriter
		}
		responseWriter = wrapper.Unwrap()
	}
}

// respond writes text as the body, as plain text unless the response has a type. An error means that the client has
// gone.
func respond(responseWriter customNetHttp.ResponseWriter, text string) {
	if responseWriter.Header().Get(contentTypeHeader) == "" {
		responseWriter.Header().Set(contentTypeHeader, "text/plain; charset=utf-8")
	}
	_, _ = responseWriter.Write([]byte(text))
}

const jsonContentType = "application/json; charset=utf-8"

func respondJSON(responseWriter customNetHttp.ResponseWriter, document string) {
	responseWriter.Header().Set(contentTypeHeader, jsonContentType)
	respond(responseWriter, document)
}

func badReq(responseWriter customNetHttp.ResponseWriter, message string) {
	respondStatus(responseWriter, 400, message)
}

// respondStatus is respond with a status. The type goes first: once the status fixes the headers, the server guesses
// it.
func respondStatus(responseWriter customNetHttp.ResponseWriter, code int, text string) {
	if responseWriter.Header().Get(contentTypeHeader) == "" {
		responseWriter.Header().Set(contentTypeHeader, "text/plain; charset=utf-8")
	}
	responseWriter.WriteHeader(code)
	_, _ = responseWriter.Write([]byte(text))
}

// ext returns the extension of a path in lower case, as preprocessors are saved: a ".PHP" is run, never served.
func ext(path string) string {
	path = strings.ToLower(pathpkg.Ext(path))
	if path == "." {
		path = ""
	}
	if path != "" {
		path = path[1:]
	}
	return path
}

func serverFuncBase(path string) string {
	path = pathpkg.Base(path)
	if path == "." || path == "/" {
		path = ""
	}
	return path
}

func dir(path string) string {
	path = pathpkg.Dir(path)
	if path == "." {
		path = "/"
	}
	return path
}

func siteExists(domain string, subdomain string) bool {
	var exists bool
	if _, exists = sitesMap[domain]; !exists {
		return false
	}
	if _, exists = sitesMap[domain][subdomain]; !exists {
		return false
	}
	return true
}

// The certificate of each site with HTTPS on, and the names they cover. Handshakes choose by SNI, and are rejected
// without one that a certificate covers: tlsConfig.Certificates stays empty, as there is no default certificate.
var (
	siteCertificates   = make(map[string]*tls.Certificate)         // By site key; guarded by globalMutex
	certificatesByName atomic.Pointer[map[string]*tls.Certificate] // By covered name ("*.example.com" for wildcards); read without locks
	httpsListening     atomic.Bool                                 // httpsAddr (:443) is open
)

func init() {
	tlsConfig.GetCertificate = certificateForHello
}

func certificateForHello(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if cert := certificateFor(hello.ServerName); cert != nil {
		return cert, nil
	}
	return nil, errors.New("no certificate for \"" + hello.ServerName + "\"")
}

// certificateFor returns the certificate that covers a host name, with a wildcard or without, or nil.
func certificateFor(name string) *tls.Certificate {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	byName := certificatesByName.Load()
	if name == "" || byName == nil {
		return nil
	}
	if cert := (*byName)[name]; cert != nil {
		return cert
	}
	if _, parent, found := strings.Cut(name, "."); found {
		return (*byName)["*."+parent]
	}
	return nil
}

// setSiteCertificate puts in use (nil: removes) the certificate of a site and publishes the names covered. One that
// doesn't cover the site's name is used only for those it covers. Callers hold the global lock.
func setSiteCertificate(siteKey string, cert *tls.Certificate) {
	delete(siteCertificateStamps, siteKey) // Its files are looked at again (refreshSiteCertificates)
	if cert == nil {
		delete(siteCertificates, siteKey)
	} else {
		if previous := siteCertificates[siteKey]; !sameCertificate(previous, cert) && !certificateCovers(cert, siteKey) {
			slog.Warn("The certificate of a site doesn't cover its name: it is used only for the names it covers", "site", siteKey, "names", strings.Join(certificateNames(cert), ","))
		}
		siteCertificates[siteKey] = cert
	}
	if !certificatePublishPaused { // While a turbo.config is applied, they are published once at the end
		publishCertificates()
	}
}

// publishCertificates chooses the certificate of each covered name, in this order: the panel's, if valid; each site's
// own valid one for the site's name; the other names of the valid ones; and the invalid ones, for names that no valid
// one covers. It is repeated when one expires or becomes valid. Callers hold the global lock.
func publishCertificates() {
	now := time.Now()
	siteKeys := make([]string, 0, len(siteCertificates))
	for key := range siteCertificates {
		siteKeys = append(siteKeys, key)
	}
	sort.Strings(siteKeys) // A name covered twice always gets the same certificate
	byName := make(map[string]*tls.Certificate)
	take := func(name string, cert *tls.Certificate) {
		if _, taken := byName[name]; !taken {
			byName[name] = cert
		}
	}
	panelValid := certificateValid(panelCertificate, now)
	if panelCertificate != nil && panelValid {
		for _, name := range certificateNames(panelCertificate) {
			take(name, panelCertificate)
		}
	}
	for _, key := range siteKeys {
		if cert := siteCertificates[key]; certificateValid(cert, now) && certificateCovers(cert, key) {
			take(key, cert)
		}
	}
	for _, valid := range []bool{true, false} { // The other names of the valid ones, then of the others
		if !valid && panelCertificate != nil && !panelValid {
			for _, name := range certificateNames(panelCertificate) {
				if _, parent, _ := strings.Cut(name, "."); parent != "" && certificateValid(byName["*."+parent], now) {
					continue
				}
				take(name, panelCertificate)
			}
		}
		for _, key := range siteKeys {
			if cert := siteCertificates[key]; certificateValid(cert, now) == valid {
				for _, name := range certificateNames(cert) {
					// Handshakes look for the exact name first: a valid wildcard would lose the name to this invalid
					// certificate
					if _, parent, _ := strings.Cut(name, "."); !valid && parent != "" && certificateValid(byName["*."+parent], now) {
						continue
					}
					take(name, cert)
				}
			}
		}
	}
	takeAutoCertificates(byName, now)
	certificatesByName.Store(&byName)
	scheduleCertificatesPublish(now)
}

// certificatesPublishTimer runs publishCertificates when a certificate in use expires or becomes valid. Guarded by
// globalMutex.
var certificatesPublishTimer *time.Timer

// scheduleCertificatesPublish sets certificatesPublishTimer for the next NotBefore or NotAfter of the certificates in
// use. Callers hold the global lock.
func scheduleCertificatesPublish(now time.Time) {
	if certificatesPublishTimer != nil {
		certificatesPublishTimer.Stop()
		certificatesPublishTimer = nil
	}
	var next time.Time
	certificates := make([]*tls.Certificate, 0, len(siteCertificates)+len(autoCertificates)+1)
	for _, certificate := range autoCertificates {
		certificates = append(certificates, certificate.TLS)
	}
	for _, cert := range siteCertificates {
		certificates = append(certificates, cert)
	}
	if panelCertificate != nil {
		certificates = append(certificates, panelCertificate)
	}
	for _, cert := range certificates {
		if leaf := certificateLeaf(cert); leaf != nil {
			for _, moment := range []time.Time{leaf.NotBefore, leaf.NotAfter} {
				if moment.After(now) && (next.IsZero() || moment.Before(next)) {
					next = moment
				}
			}
		}
	}
	if !next.IsZero() {
		certificatesPublishTimer = time.AfterFunc(certificatesPublishDelay(next, now), func() { withGlobalLock(publishCertificates) })
	}
}

// certificatesPublishDelay is how long until the certificates are published again: a second after next, and a day at
// most, as a NotAfter of 9999 (RFC 5280) would overflow into a negative delay and a timer in a loop.
func certificatesPublishDelay(next time.Time, now time.Time) time.Duration {
	return min(next.Sub(now), 24*time.Hour) + time.Second
}

// certificateLeaf is the first certificate of a chain, parsed (nil if it can't be).
func certificateLeaf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil {
		return nil
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		return leaf
	}
	return cert.Leaf
}

func certificateValid(cert *tls.Certificate, now time.Time) bool {
	leaf := certificateLeaf(cert)
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// certificateCovers reports whether a certificate covers a site's name, exactly or with a wildcard of its parent.
func certificateCovers(cert *tls.Certificate, siteKey string) bool {
	_, parent, _ := strings.Cut(siteKey, ".")
	for _, name := range certificateNames(cert) {
		if name == siteKey || !strings.HasPrefix(siteKey, "*.") && parent != "" && name == "*."+parent {
			return true
		}
	}
	return false
}

// sameCertificate compares whole chains: the leaf alone would hide that a missing intermediate was added on disk.
func sameCertificate(a *tls.Certificate, b *tls.Certificate) bool {
	return a != nil && b != nil && len(a.Certificate) > 0 && slices.EqualFunc(a.Certificate, b.Certificate, bytes.Equal)
}

// panelCertificate is the certificate of the panel's own host (nil without one), read from <sites>/turbo.panel/, and
// panelCertificateStamp the dates and sizes of its files then. Guarded by globalMutex.
var (
	panelCertificate      *tls.Certificate
	panelCertificateStamp string
)

// panelCertificateLook is what the files of <sites>/turbo.panel/ say: their dates and sizes and, if those changed, the
// certificate. The zero value: they aren't there.
type panelCertificateLook struct {
	stamp  string
	loaded bool
	cert   *tls.Certificate
	err    error
}

// unreadableStamp is the stamp of files that can't be looked at; that of files that aren't there is "".
const unreadableStamp = "unreadable"

// lookAtPanelCertificate looks at the panel's certificate files, and loads them unless their stamp is knownStamp.
// Without files the certificate goes out of use, so the listings of the folders have to confirm that they aren't there:
// Windows also gives "not found" for a network share that doesn't answer. It doesn't need the global lock.
func lookAtPanelCertificate(baseDir string, knownStamp string) panelCertificateLook {
	look := lookAtPanelCertificateWith(baseDir, knownStamp, siteDirStat, func(dir string) (*tls.Certificate, error) {
		cert, err := certificatePairLoad(dir+certFileName, dir+keyFileName)
		return &cert, err
	})
	if look.stamp == unreadableStamp && os.IsNotExist(look.err) {
		switch listed, err := panelCertificateListed(baseDir); {
		case err != nil:
			look.err = err
		case !listed:
			return panelCertificateLook{}
		}
	}
	return look
}

// panelCertificateListed reports whether the panel's certificate folder lists any of its files.
func panelCertificateListed(baseDir string) (bool, error) {
	listings := folderListings{}
	if listed, err := listings.has(baseDir, panelCertDirName); err != nil || !listed {
		return false, err
	}
	for _, name := range []string{certFileName, keyFileName} {
		if listed, err := listings.has(baseDir+panelCertDirName+"/", name); err != nil || listed {
			return listed, err
		}
	}
	return false, nil
}

// lookAtPanelCertificateWith is lookAtPanelCertificate without that confirmation, and with stat and load: under the
// global lock, diskStat and diskCertificate, which take what was read before it.
func lookAtPanelCertificateWith(baseDir string, knownStamp string, stat func(string) (os.FileInfo, error), load func(string) (*tls.Certificate, error)) panelCertificateLook {
	dir := baseDir + panelCertDirName + "/"
	var look panelCertificateLook
	var statErr error
	for _, name := range []string{certFileName, keyFileName} {
		if info, err := stat(dir + name); err == nil {
			look.stamp += strconv.FormatInt(info.ModTime().UnixNano(), 10) + "/" + strconv.FormatInt(info.Size(), 10) + ";"
		} else {
			statErr = err
		}
	}
	switch look.stamp {
	case "":
		look.stamp, look.loaded, look.err = unreadableStamp, true, statErr
	case knownStamp:
	default:
		look.cert, look.err = load(dir)
		look.loaded = true
	}
	return look
}

// applyPanelCertificate puts in use what look found, if the files changed. Callers hold the global lock.
func applyPanelCertificate(baseDir string, look panelCertificateLook) {
	dir := baseDir + panelCertDirName + "/"
	if look.stamp != "" && look.stamp != panelCertificateStamp && !look.loaded { // The stamp in use changed after the look: read them now
		look = lookAtPanelCertificate(baseDir, panelCertificateStamp)
	}
	if look.stamp == panelCertificateStamp {
		return
	}
	if look.err != nil {
		// A pair that can't be loaded (a renewal half copied) or looked at leaves the certificate in use, and is read
		// again at every look (unloadableStampMark)
		if unloadable := unloadableStampMark + look.stamp; panelCertificateStamp != unloadable {
			panelCertificateStamp = unloadable
			switch unreadable := look.stamp == unreadableStamp; {
			case unreadable && panelCertificate != nil:
				slog.Warn("The panel's certificate files can't be looked at: the certificate in use stays", "folder", dir, "error", look.err)
			case unreadable:
				slog.Warn("The panel's certificate files can't be looked at: not used", "folder", dir, "error", look.err)
			case panelCertificate != nil:
				slog.Warn("The panel's certificate files changed and can't be loaded: the certificate in use stays", "folder", dir, "error", look.err)
			default:
				slog.Warn("Panel certificate invalid or incomplete: not used", "folder", dir, "error", look.err)
			}
		}
		return
	}
	if look.stamp != "" {
		slog.Info("Panel certificate in use", "names", strings.Join(certificateNames(look.cert), ","))
	} else if panelCertificate != nil {
		slog.Info("Panel certificate removed", "folder", dir)
	}
	panelCertificate, panelCertificateStamp = look.cert, look.stamp
	publishCertificates()
	if panelCertificate != nil && servers[0] != nil && !httpsListening.Load() {
		safeServerStart(servers[0], tlsConfig) // Opens httpsAddr (:443), also with no site on HTTPS
	}
}

// certificateNames returns the DNS names of a certificate, or its common name without them.
func certificateNames(cert *tls.Certificate) []string {
	leaf := certificateLeaf(cert)
	if leaf == nil {
		return nil
	}
	names := leaf.DNSNames
	if len(names) == 0 && leaf.Subject.CommonName != "" {
		names = []string{leaf.Subject.CommonName}
	}
	lowerNames := make([]string, len(names))
	for i, name := range names {
		lowerNames[i] = strings.ToLower(name)
	}
	return lowerNames
}

// loadSiteCertificate puts in use the certificate files of a site folder. Callers hold the global lock.
func loadSiteCertificate(siteKey string, siteDir string) error {
	cert, err := diskCertificate(siteDir)
	if err != nil {
		return err
	}
	setSiteCertificate(siteKey, cert)
	recordCertificate(siteKey, cert, nil)
	return nil
}

// recordCertificate notes in the state of a site ("C") what reading its certificate files gave, unless an error of
// Certbot waits there to be answered. Callers hold the global lock.
func recordCertificate(siteKey string, cert *tls.Certificate, err error) {
	if settings := siteSSLConfig[siteKey]; settings != nil && !settings.certificate.failed {
		settings.certificate = certificateStateIn(cert, err)
	}
}

// activeSiteFolders are the folders of the active sites and subdomains, by site key, so that each look-up doesn't go
// through every site. Callers hold the global lock, or its read lock.
func activeSiteFolders() map[string]string {
	folders := make(map[string]string)
	baseDir := sitesDir.Get()
	for domain, subdomains := range sitesMap {
		for subdomain := range subdomains {
			siteKey := joinedSite(subdomain, domain)
			folders[siteKey] = baseDir + siteFolder(domain, subdomain)
		}
	}
	return folders
}

// loadPendingCertificates loads the certificates of the sites with HTTPS on whose files couldn't be loaded before (a
// key not readable yet). It reads them without the global lock, and uses each if its site still wants it.
func loadPendingCertificates() {
	pending := make(map[string]string) // Site key -> its folder
	withReadLock(func() {
		folders := activeSiteFolders()
		for siteKey := range siteSSLConfig {
			if _, loaded := siteCertificates[siteKey]; loaded || !httpsEnabled(siteKey) {
				continue
			}
			if folder, active := folders[siteKey]; active {
				pending[siteKey] = folder
			}
		}
	})
	for siteKey, siteDir := range pending {
		cert, err := certificatePairLoad(siteDir+certFileName, siteDir+keyFileName)
		if err != nil {
			continue
		}
		withGlobalLock(func() {
			if _, loaded := siteCertificates[siteKey]; loaded || !httpsEnabled(siteKey) {
				return
			}
			setSiteCertificate(siteKey, &cert)
			recordCertificate(siteKey, &cert, nil)
			if servers[0] != nil && !httpsListening.Load() {
				safeServerStart(servers[0], tlsConfig)
			}
			slog.Info("Certificate loaded: the site has HTTPS again", "site", siteKey)
		})
	}
}

// siteCertificateStamps are the dates and sizes of the certificate files of each site at the last look of
// refreshSiteCertificates (none after a load). Guarded by globalMutex.
var siteCertificateStamps = make(map[string]string)

// unloadableStampMark starts the stamp of files that couldn't be loaded, so that the next look reads them again.
const unloadableStampMark = "unloadable:"

// missingStampMark is the stamp of files that are gone while their certificate stays in use, so that they are read if
// they come back, even the same.
const missingStampMark = "missing"

func certificateFilesStamp(dir string) string {
	stamp := ""
	for _, name := range []string{certFileName, keyFileName} {
		if info, err := siteDirStat(dir + name); err == nil {
			stamp += strconv.FormatInt(info.ModTime().UnixNano(), 10) + "/" + strconv.FormatInt(info.Size(), 10) + ";"
		}
	}
	return stamp
}

// refreshSiteCertificates puts in use the certificates whose files changed on disk (a renewal outside Turbo). A pair
// that can't be loaded, or is gone, leaves the certificate in use. The files are read without the global lock, and
// nothing is applied if the site's certificate changed meanwhile.
func refreshSiteCertificates() {
	type inUse struct {
		folder, stamp string
		cert          *tls.Certificate
	}
	sites := make(map[string]inUse)
	withReadLock(func() {
		folders := activeSiteFolders()
		for siteKey, cert := range siteCertificates {
			if folder, active := folders[siteKey]; active && httpsEnabled(siteKey) {
				sites[siteKey] = inUse{folder, siteCertificateStamps[siteKey], cert}
			}
		}
	})
	for siteKey, site := range sites {
		stamp := certificateFilesStamp(site.folder)
		if stamp == "" {
			stamp = missingStampMark
		}
		if stamp == site.stamp {
			continue
		}
		var cert tls.Certificate
		err := os.ErrNotExist
		if stamp != missingStampMark {
			cert, err = certificatePairLoad(site.folder+certFileName, site.folder+keyFileName)
		}
		withGlobalLock(func() {
			if siteCertificates[siteKey] != site.cert || siteCertificateStamps[siteKey] != site.stamp || !httpsEnabled(siteKey) {
				return // It changed meanwhile: the next look sees it
			}
			recordCertificate(siteKey, &cert, err) // What "Create SSL" would find, also when the one in use stays
			switch {
			case stamp == missingStampMark: // The one in use stays
			case err != nil:
				// Read again at every look: what makes a key readable, its owner or permissions, changes neither its
				// date nor its size. Warned once for each state of the files; after a reload that kept the certificate
				// (the mark alone), it was warned already (keepCertificatesInUseLocked).
				unloadable := unloadableStampMark + stamp
				if site.stamp != "" && site.stamp != unloadableStampMark && site.stamp != unloadable {
					slog.Warn("The certificate files of a site changed and can't be loaded: the certificate in use stays", "site", siteKey, "error", err)
				}
				siteCertificateStamps[siteKey] = unloadable
				return
			case !sameCertificate(&cert, site.cert): // site.stamp "" is the first look after a load: the files may be newer
				setSiteCertificate(siteKey, &cert)
				slog.Info("The certificate of a site changed on disk: the new one is in use", "site", siteKey, "names", strings.Join(certificateNames(&cert), ","))
			}
			siteCertificateStamps[siteKey] = stamp
		})
	}
}

// diskLook is what the disk said, before taking the global lock, about the paths that the validators look at, so that a
// slow disk doesn't stop every request. Anything else is looked at under the lock.
type diskLook struct {
	stats        map[string]lookedStat
	certificates map[string]lookedCertificate // By site folder
	made         map[string]error             // Folders made before taking the lock (makeDir)
	away         string                       // Why Certbot can't be started (sitesDirProblem), or ""
	expiries     map[string]lookedExpiry      // By certificate file
	// Files to delete once the lock is released (removeDeferred). If they can't be, undo puts back, with the lock, what
	// its holder changed, and failure is the answer.
	removals []string
	undo     func()
	failure  string
}

type lookedExpiry struct {
	expiry time.Time
	err    error
}

type lookedStat struct {
	info os.FileInfo
	err  error
}

type lookedCertificate struct {
	cert *tls.Certificate
	err  error
}

// lookedDisk is the look of whoever holds the global lock (withDiskLook), or nil. Guarded by the global lock.
var lookedDisk *diskLook

func newDiskLook() *diskLook {
	return &diskLook{stats: map[string]lookedStat{}, certificates: map[string]lookedCertificate{}, made: map[string]error{}, expiries: map[string]lookedExpiry{}}
}

func (look *diskLook) missing(path string) bool {
	looked, done := look.stats[path]
	return !done || looked.err != nil || !looked.info.IsDir()
}

// makeDir makes a folder, and its parents. Callers don't hold the global lock.
func (look *diskLook) makeDir(path string, mode os.FileMode) {
	if _, done := look.made[path]; !done {
		look.made[path] = siteDirMake(path, mode)
	}
}

// expiry reads the expiry date of a certificate file. Callers don't hold the global lock.
func (look *diskLook) expiry(path string) {
	if _, done := look.expiries[path]; !done {
		expiry, err := certificateExpiry(path)
		look.expiries[path] = lookedExpiry{expiry, err}
	}
}

// removeDeferred deletes, once the lock is released, what its holder decided to, and returns the answer if it can't.
// lockedCheckLooking and withDiskLook call it. Callers don't hold the global lock.
func (look *diskLook) removeDeferred() string {
	if look == nil {
		return ""
	}
	removals := look.removals
	look.removals = nil
	if deleteTogether(removals...) == nil {
		return ""
	}
	if look.undo != nil {
		withGlobalLock(look.undo)
	}
	return look.failure
}

// deleteTogether deletes a certificate and its key, or neither, and then it returns why. They are moved aside first,
// and go back if one can't be moved or deleted (open in another program on Windows, a mount on Linux). One already gone
// counts as deleted. What a stop of Turbo leaves aside goes at the next start (cleanInterruptedWork).
func deleteTogether(paths ...string) error {
	aside := "." + strconv.FormatInt(time.Now().UnixNano(), 36) + ".tmp"
	var moved []string
	giveUp := func(err error) error {
		outcome := "A certificate can't be deleted: nothing changes"
		for _, path := range moved {
			if backErr := renameFile(path+aside, path); backErr != nil {
				outcome = "A certificate can't be deleted"
				slog.Error("A certificate file moved aside can't go back: rename it by hand before Turbo starts again, which would delete it", "file", path+aside, "to", path, "error", backErr)
			}
		}
		slog.Error(outcome, "error", err)
		return err
	}
	for _, path := range paths {
		if err := renameFile(path, path+aside); err == nil {
			moved = append(moved, path)
		} else if !os.IsNotExist(err) {
			return giveUp(err)
		}
	}
	for i := len(moved) - 1; i >= 0; i-- { // The key first: once it is gone, the certificate is too
		if err := siteFileRemove(moved[i] + aside); err != nil && !os.IsNotExist(err) {
			if i == len(moved)-1 { // None is deleted yet
				return giveUp(err)
			}
			slog.Warn("A certificate was deleted, but one of its files is left aside: Turbo tries again when it starts", "file", moved[i]+aside, "error", err)
		}
	}
	return nil
}

// stat looks at a path. Callers don't hold the global lock.
func (look *diskLook) stat(path string) {
	if _, done := look.stats[path]; !done {
		info, err := siteDirStat(path)
		look.stats[path] = lookedStat{info, err}
	}
}

// certificate loads a site folder's certificate files, if both are there. Callers don't hold the global lock.
func (look *diskLook) certificate(siteDir string) {
	if _, done := look.certificates[siteDir]; done {
		return
	}
	for _, path := range []string{siteDir + certFileName, siteDir + keyFileName} {
		look.stat(path)
		if err := look.stats[path].err; err != nil { // Most sites have none
			look.certificates[siteDir] = lookedCertificate{err: err}
			return
		}
	}
	cert, err := certificatePairLoad(siteDir+certFileName, siteDir+keyFileName)
	look.certificates[siteDir] = lookedCertificate{&cert, err}
}

func (look *diskLook) siteFiles(siteDir string, withCertificate bool) {
	look.stat(siteDir + certFileName)
	look.stat(siteDir + keyFileName)
	if withCertificate {
		look.certificate(siteDir)
	}
}

// siteFolders looks at a site's folder and at its public one (@), named as in siteExistenceCheck.
func (look *diskLook) siteFolders(baseDir string, domain string, subdomain string) {
	folder := baseDir + siteFolder(domain, subdomain)
	look.stat(strings.TrimSuffix(folder, "/"))
	look.stat(folder + publicDirName)
}

// siteSection looks at what a site's section of turbo.config needs: its certificate, for "C" and HTTPS, and the
// executables of its preprocessors.
func (look *diskLook) siteSection(baseDir string, domain string, subdomain string, settings map[string]interface{}) {
	if ssl, isMap := settings["!"].(map[string]interface{}); isMap {
		_, withState := ssl["C"]
		look.siteFiles(baseDir+siteFolder(domain, subdomain), withState || httpsSetting(ssl["S"]))
	}
	preprocessorEntries, _ := settings["?"].(map[string]interface{})
	for _, entry := range preprocessorEntries {
		if value, isString := entry.(string); isString {
			if executable, problem := preprocessorCommand(value); problem == "" {
				look.stat(executable)
			}
		}
	}
}

// diskStat is os.Stat, or what the look of the lock's holder says. Callers hold the global lock.
func diskStat(path string) (os.FileInfo, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.stats[path]; done {
			return looked.info, looked.err
		}
	}
	return siteDirStat(path)
}

// diskCertificate loads a site folder's certificate, as diskStat. Callers hold the global lock.
func diskCertificate(siteDir string) (*tls.Certificate, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.certificates[siteDir]; done {
			return looked.cert, looked.err
		}
	}
	cert, err := certificatePairLoad(siteDir+certFileName, siteDir+keyFileName)
	return &cert, err
}

// diskAway is why Certbot can't be started now, or "", by the look of the lock's holder. Callers hold the global lock.
func diskAway() string {
	if lookedDisk == nil {
		return ""
	}
	return lookedDisk.away
}

// diskMakeDir makes a folder and its parents, unless the look of the lock's holder did. Callers hold the global lock.
func diskMakeDir(path string, mode os.FileMode) error {
	if lookedDisk != nil {
		if err, done := lookedDisk.made[path]; done {
			return err
		}
		// Making it again would use the disk with the lock held
		if looked, done := lookedDisk.stats[path]; done && looked.err == nil && looked.info.IsDir() {
			return nil
		}
	}
	return siteDirMake(path, mode)
}

// diskCertificateExpiry is certificateExpiry, as diskStat. Callers hold the global lock.
func diskCertificateExpiry(path string) (time.Time, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.expiries[path]; done {
			return looked.expiry, looked.err
		}
	}
	return certificateExpiry(path)
}

// removeFiles deletes files, all or none (deleteTogether): with a look, once the lock is released (removeDeferred),
// with undo and failure for when they can't be; without one, at once, and the error comes before anything changes.
// Callers hold the global lock.
func removeFiles(failure string, undo func(), paths ...string) error {
	if lookedDisk != nil {
		lookedDisk.removals = append(lookedDisk.removals, paths...)
		lookedDisk.failure, lookedDisk.undo = failure, undo
		return nil
	}
	return deleteTogether(paths...)
}

// withDiskLook runs f with the global lock and look, and then deletes what was decided there.
func withDiskLook(look *diskLook, f func()) {
	withGlobalLock(func() {
		lookedDisk = look
		defer func() { lookedDisk = nil }()
		f()
	})
	look.removeDeferred()
}

// siteFolder is the folder of a site or subdomain in the sites directory, with a final "/".
func siteFolder(domain string, subdomain string) string {
	if subdomain != "" {
		return changeWildcards(domain) + "/" + changeWildcards(subdomain) + "/"
	}
	return changeWildcards(domain) + "/"
}

// certificateRenewBefore and certificateWarnBefore are, at most, how long before a certificate expires it is renewed
// (certificateDueAt) and the log warns that it isn't being renewed (certificateExpiresSoon). certbotFilesMaxAge is how
// old a file in Certbot's archive may be to be taken as just issued.
const (
	certificateRenewBefore = 30 * 24 * time.Hour
	certificateWarnBefore  = 14 * 24 * time.Hour
	certbotFilesMaxAge     = 60 * time.Hour
)

// certificateDueAt is when a certificate is due for renewal: with certificateRenewBefore left or, if less, a third of
// its life (half, if it lasts less than ten days), as Let's Encrypt recommends.
func certificateDueAt(leaf *x509.Certificate) time.Time {
	life := max(0, leaf.NotAfter.Sub(leaf.NotBefore)) // Below 0 in one that never was valid
	left := life / 3
	if life < 10*24*time.Hour {
		left = life / 2
	}
	return leaf.NotAfter.Add(-min(certificateRenewBefore, left))
}

// certificatesOfRoot is, in the web process of Windows, the folder where the administrator process has Certbot work,
// which this one can only read, and certbotOfRoot has that process run it: without names, it only says whether it can
// be run. Elsewhere there are none, and Turbo runs Certbot itself.
var (
	certificatesOfRoot string
	certbotOfRoot      func(ctx context.Context, job certbotJob) (chain []byte, key []byte, reason string)
)

// certificatesFolder is Certbot's work directory, with a folder for each site.
func certificatesFolder() string {
	if certificatesOfRoot != "" {
		return certificatesOfRoot + "/"
	}
	return sitesDir.Get() + certificatesDirName + "/"
}

// sitesWebroot and panelWebroot are where Certbot leaves the files of its challenges, for a site and for the panel.
func sitesWebroot() string {
	if certificatesOfRoot != "" {
		return certificatesOfRoot + "/.webroot"
	}
	return sitesDir.Get() + sitesWebrootDir
}

func panelWebroot() string {
	if certificatesOfRoot != "" {
		return sitesWebroot()
	}
	return sitesDir.Get() + panelCertDirName + "/" + acmeWebrootDirName
}

// issuedByTurbo says whether a folder of Certbot's is there: in certificatesFolder or, on Windows, also where it was
// until Turbo was two processes.
func issuedByTurbo(certDir string) bool {
	if dirExists(certDir) {
		return true
	}
	inside, isInside := strings.CutPrefix(certDir, certificatesOfRoot+"/")
	return certificatesOfRoot != "" && isInside && dirExists(sitesDir.Get()+certificatesDirName+"/"+inside)
}

// renewCertificates renews, one at a time, the certificates that Turbo issued (the site has an e-mail and a folder in
// turbo.certificates) and that are due. It logs those that can't be read, which are never due, and those that expire
// without being renewed. It runs at the start and daily.
func renewCertificates() {
	type renewal struct {
		siteKey, certDir, siteDir, lineageDir string
		fromAuto                              bool // It is served with an automatic certificate (servedByDueAuto)
	}
	var candidates, due []renewal
	renewing := make(map[string]bool) // The keys of the attempts of this pass (startCertbot)
	var certificatesDir, panelDir string
	var epoch uint64
	panelCandidate, panelFromAuto := false, false
	var auto map[string]autoHost
	// The epoch goes with these folders: no attempt starts with them if setM changes the sites directory meanwhile
	withReadLock(func() {
		base, now := sitesDir.Get(), time.Now()
		epoch = certSitesEpoch
		auto = autoHosts()
		certificatesDir, panelDir = certificatesFolder(), base+panelCertDirName+"/"
		for domain := range sitesMap {
			for subdomain := range sitesMap[domain] {
				siteKey, lineageDir := joinedSite(subdomain, domain), ""
				if subdomain != "" {
					lineageDir = certificatesDir + changeWildcards(domain) + "/archive/" + siteKey
				}
				if settingsOf(siteKey).email != "" {
					candidates = append(candidates, renewal{siteKey, certificatesDir + changeWildcards(siteKey), base + siteFolder(domain, subdomain), lineageDir, httpsEnabled(siteKey) && servedByDueAuto(siteKey, auto, now)}) // certDir as in the "C" validator
				}
			}
		}
		panelCandidate = panelCertEmail != "" && len(panelOwnHosts()) > 0
		panelFromAuto = panelCandidate && slices.ContainsFunc(panelOwnHosts(), func(name string) bool { return servedByDueAuto(name, auto, now) })
	})
	// leftToAuto reports whether the automatic mode takes care of every name of a certificate that is due
	leftToAuto := func(leaf *x509.Certificate, names ...string) (left bool) {
		withReadLock(func() {
			left = !slices.ContainsFunc(names, func(name string) bool { return !autoTakesCare(name, leaf, auto, time.Now()) })
		})
		return left
	}
	for _, site := range candidates {
		if site.fromAuto {
			due = append(due, site)
			renewing[site.siteKey] = true
			continue
		}
		// Issued by Turbo: it has its folder or, a subdomain issued by v2.3, its lineage in the domain's
		// (keepSubdomainLineages)
		if !issuedByTurbo(site.certDir) && (site.lineageDir == "" || !issuedByTurbo(site.lineageDir)) {
			continue
		}
		switch leaf, err := certificateInFile(site.siteDir + certFileName); {
		case err == nil && !time.Now().Before(certificateDueAt(leaf)):
			if leftToAuto(leaf, site.siteKey) {
				continue
			}
			due = append(due, site)
			renewing[site.siteKey] = true
		case err != nil && !os.IsNotExist(err): // Not there, it was deleted: there is nothing to renew
			slog.Warn("The certificate of a site can't be read, so it isn't renewed: put it right, or create it again", "site", site.siteKey, "error", err)
		}
	}
	if panelFromAuto {
		renewing[panelCertDirName] = true
	} else if panelCandidate && issuedByTurbo(certificatesDir+panelCertDirName) {
		switch leaf, err := certificateInFile(panelDir + certFileName); {
		case err == nil && !time.Now().Before(certificateDueAt(leaf)):
			if !leftToAuto(leaf, panelOwnHosts()...) {
				renewing[panelCertDirName] = true
			}
		case err != nil && !os.IsNotExist(err):
			slog.Warn("The panel's certificate can't be read, so it isn't renewed: put it right, or create it again", "error", err)
		}
	}
	warnCertificatesEnding(renewing)
	warnAutoCertificatesEnding()
	for _, site := range due {
		withGlobalLock(func() {
			if epoch == certSitesEpoch { // Else the sites directory changed (setM): these folders are of the one left
				slog.Info("Renewing the certificate", "site", site.siteKey)
				obtainCertificate(site.siteKey, site.certDir, site.siteDir)
			}
		})
	}
	if renewing[panelCertDirName] {
		withGlobalLock(func() {
			if epoch == certSitesEpoch {
				slog.Info("Renewing the panel certificate")
				obtainPanelCertificate(certificatesDir+panelCertDirName, panelDir)
			}
		})
	}
}

// warnCertificatesEnding logs the certificates in use that have expired, and those that expire soon and aren't in
// renewing, the attempts of this pass, which log their own failure. One whose names are all served with another
// certificate isn't in use.
func warnCertificatesEnding(renewing map[string]bool) {
	now := time.Now()
	ending := make(map[string]time.Time) // Site key, or panelCertDirName -> when its certificate expires
	withReadLock(func() {
		served := make(map[*tls.Certificate]bool)
		if byName := certificatesByName.Load(); byName != nil {
			for _, cert := range *byName {
				served[cert] = true
			}
		}
		look := func(key string, cert *tls.Certificate) {
			if leaf := certificateLeaf(cert); leaf != nil && served[cert] && (now.After(leaf.NotAfter) || !renewing[key] && certificateExpiresSoon(leaf, now)) {
				ending[key] = leaf.NotAfter
			}
		}
		for siteKey, cert := range siteCertificates {
			look(siteKey, cert)
		}
		look(panelCertDirName, panelCertificate)
	})
	for _, key := range sortedKeys(ending) {
		what, attributes := "The certificate of a site", []any{"site", key}
		if key == panelCertDirName {
			what, attributes = "The panel's certificate", nil
		}
		attributes = append(attributes, expiryAttributes(ending[key])...)
		if now.After(ending[key]) {
			slog.Error(what+" has expired, and is still in use: browsers refuse it", attributes...)
		} else {
			slog.Warn(what+" expires soon, and Turbo isn't renewing it", attributes...)
		}
	}
}

// certificateExpiresSoon reports whether a certificate should have been renewed by now: it has less than
// certificateWarnBefore left or, if less, a quarter of its life.
func certificateExpiresSoon(leaf *x509.Certificate, now time.Time) bool {
	return leaf.NotAfter.Sub(now) < min(certificateWarnBefore, leaf.NotAfter.Sub(leaf.NotBefore)/4)
}

// expiryAttributes are the log attributes of an expiry date, with the whole days left (below 0 once expired).
func expiryAttributes(expiry time.Time) []any {
	return []any{"expires", expiry.UTC().Format(time.RFC3339), "daysLeft", int(math.Floor(time.Until(expiry).Hours() / 24))}
}

// closedToTurbo says whether the user that Turbo runs as can't look at something, by the error of trying it.
func closedToTurbo(err error) bool { return errors.Is(err, os.ErrPermission) }

// noProgram says why the program of a preprocessor can't be run: err is that of looking at it, or nil if it is a folder.
func noProgram(executable string, err error) string {
	if closedToTurbo(err) {
		return "the user that Turbo runs as can't look at the executable: " + executable + orderToReach(executable)
	}
	return "the executable does not exist or is a folder: " + executable
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// certificateInFile returns the first certificate of a PEM file.
func certificateInFile(path string) (*x509.Certificate, error) {
	data, err := certificateFileRead(path) // #nosec G304 -- certificate file of a site, path under the sites directory chosen by the administrator (TURBO_DIR or M)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func certificateExpiry(path string) (time.Time, error) {
	leaf, err := certificateInFile(path)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter, nil
}

// servingSite returns the key of the site that serves hostname (aliases and wildcards included), as resolveRequest
// finds it, or "". Callers hold the global lock.
func servingSite(hostname string) string {
	valid, wildcardDomain, subdomain, domain := host(hostname)
	fullHost := joinedSite(subdomain, domain)
	if target, isAlias := domainAliases[fullHost]; isAlias { // A site key ("*.example.com"), not a Host: as resolveRequest takes it
		valid, wildcardDomain, subdomain, domain = hostExist(target)
	}
	if !valid {
		return ""
	}
	if wildcardDomain != "" {
		domain = wildcardDomain
	}
	matched, subdomainKey := detectWildcards(subdomain, domain)
	if !matched {
		return ""
	}
	if subdomain == "" {
		return domain
	}
	return subdomainKey + "." + domain
}

func hostWithoutPort(request *customNetHttp.Request) string {
	if hostname, _, err := net.SplitHostPort(request.Host); err == nil {
		return hostname
	}
	return request.Host
}

// httpsRedirect sends an HTTP request to HTTPS if the site has it on and a certificate covers the host it asked for: an
// alias without one is still served by HTTP. Callers hold the global read lock.
func httpsRedirect(siteKey string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	if !httpsEnabled(siteKey) || !httpsListening.Load() { // Never to an HTTPS that isn't open
		return false
	}
	hostname := hostWithoutPort(request)
	if certificateFor(hostname) == nil {
		return false
	}
	customNetHttp.Redirect(responseWriter, request, "https://"+hostname+httpsPortSuffix()+request.RequestURI, 301)
	return true
}

// The panel's own certificate: the e-mail ("PCE") and DNS adapter ("PCA") for Certbot, and the result of the last
// attempt (true, false or why it failed). Guarded by globalMutex.
var (
	panelCertEmail   string
	panelCertAdapter string
	panelCertStatus  interface{} = false
)

// loadPanelCertSettings takes PCE and PCA from "." of turbo.config, without those that can't be used.
func loadPanelCertSettings(settings map[string]interface{}) {
	panelCertEmail, panelCertAdapter = "", ""
	if value, present := settings["PCE"]; present {
		if email, isString := value.(string); !isString || certbotEmailProblem(email) != "" {
			slog.Warn("turbo.config setting discarded: invalid panel certificate e-mail", "key", "PCE")
		} else {
			panelCertEmail = email
		}
	}
	if value, present := settings["PCA"]; present {
		if adapter, isString := value.(string); !isString || !validCertbotAdapter.MatchString(adapter) {
			slog.Warn("turbo.config setting discarded: invalid panel certificate adapter", "key", "PCA")
		} else {
			panelCertAdapter = adapter
		}
	}
}

// panelCertSettingsJSON is PCE and PCA for "." of turbo.config and, for the panel (withStatus), "PCC": "WAIT" while
// Certbot issues the certificate, true if it is in use, loadable and not due for renewal, or else false. Callers hold
// the global lock.
func panelCertSettingsJSON(withStatus bool) string {
	settings := ""
	if panelCertEmail != "" {
		settings += ",\"PCE\":" + jsonString(panelCertEmail)
	}
	if panelCertAdapter != "" {
		settings += ",\"PCA\":" + jsonString(panelCertAdapter)
	}
	if withStatus {
		status := "false"
		if certbotBusyWith(panelCertDirName) {
			status = "\"WAIT\""
		} else if certificateStateIn(panelCertificate, nil).current() && !strings.HasPrefix(panelCertificateStamp, unloadableStampMark) {
			status = "true"
		}
		settings += ",\"PCC\":" + status
	}
	return settings
}

// panelOwnHosts returns, sorted, the host names in PA: a certificate can't cover its IP addresses.
func panelOwnHosts() []string {
	var hosts []string
	for host := range panelAccess.Load().hosts {
		if net.ParseIP(host) == nil {
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	return hosts
}

// panelCertificateAction is cfgPC: a="1" issues a certificate for the hosts of PA and a="0" deletes it; z sets the
// e-mail first and y (setAdapter) the DNS adapter, empty for webroot. It answers WAIT (202) while Certbot runs, and the
// error of the last attempt once. Callers hold the global lock.
func panelCertificateAction(action string, email string, adapter string, setAdapter bool) (bool, string) {
	if action != "0" && action != "1" {
		return false, "Invalid value"
	}
	// Checked before either is kept
	if email != "" {
		if problem := certbotEmailProblem(email); problem != "" {
			return false, problem
		}
	}
	if setAdapter && adapter != "" && !validCertbotAdapter.MatchString(adapter) {
		return false, "Invalid adapter: dns-<provider> is accepted"
	}
	if email != "" {
		panelCertEmail = email
	}
	if setAdapter {
		wasManual := panelMode() == modeManual
		panelCertAdapter = adapter
		if autoActive() && wasManual && panelMode() == modeAuto { // As a site ("A")
			autoPanelMode = modeManual
		}
	}
	panelDir := sitesDir.Get() + panelCertDirName + "/"
	if action == "0" && (certbotBusyWith(panelCertDirName) || certPending[panelCertDirName]) {
		return false, certificateBeingIssued
	}
	if action == "0" {
		// Files that can't be looked at count as there: their deletion says why
		_, certErr := diskStat(panelDir + certFileName)
		_, keyErr := diskStat(panelDir + keyFileName)
		if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
			panelCertStatus = false
			panelCertificate, panelCertificateStamp = nil, ""
			publishCertificates()
			return false, "No panel certificate"
		}
		// If the files can't be deleted once the lock is released (removeFiles), the certificate goes back in use
		previous, previousStamp, previousStatus := panelCertificate, panelCertificateStamp, panelCertStatus
		undo := func() {
			if panelCertificate == nil {
				panelCertificate, panelCertificateStamp, panelCertStatus = previous, previousStamp, previousStatus
				publishCertificates()
			}
		}
		if removeFiles("Error deleting the panel certificate files", undo, panelDir+certFileName, panelDir+keyFileName) != nil {
			return false, "Error deleting the panel certificate files"
		}
		panelCertStatus = false
		panelCertificate, panelCertificateStamp = nil, ""
		publishCertificates()
		return true, "Panel certificate deleted"
	}
	if certbotBusyWith(panelCertDirName) {
		return false, certificateWait("Please wait, certificate being processed")
	}
	hosts := panelOwnHosts()
	if panelCertificate != nil && panelCertificateCovers(hosts) && certificateStateIn(diskCertificate(panelDir)).current() {
		panelCertStatus = true
		return true, "Panel certificate active"
	}
	if message, failed := panelCertStatus.(string); failed {
		panelCertStatus = false
		return false, message
	}
	if len(hosts) == 0 {
		return false, "PA has no host of its own for the panel: add one first"
	}
	if panelCertEmail == "" {
		return false, "E-mail required to create the certificate"
	}
	if away := diskAway(); away != "" {
		return false, away
	}
	certificatesDir := certificatesFolder()
	if diskMakeDir(certificatesDir, 0700) != nil || diskMakeDir(panelDir+acmeWebrootDirName, 0700) != nil {
		return false, "Error creating the certificates directory"
	}
	panelCertStatus = false
	obtainPanelCertificate(certificatesDir+panelCertDirName, panelDir)
	if !certbotBusyWith(panelCertDirName) {
		return false, certificateWait("Please wait, certificate busy on " + currentCertDomain)
	}
	return false, certificateWait("Please wait, certificate in process")
}

// panelCertificateCovers reports whether the panel's certificate covers all of hosts. Callers hold the global lock.
func panelCertificateCovers(hosts []string) bool {
	names := make(map[string]bool)
	for _, name := range certificateNames(panelCertificate) {
		names[name] = true
	}
	for _, host := range hosts {
		if _, parent, _ := strings.Cut(host, "."); !names[host] && !names["*."+parent] {
			return false
		}
	}
	return true
}

// panelACMEChallenge serves, on a host of PA, the ACME challenges that Certbot leaves in turbo.panel/webroot/, and
// nothing else of turbo.panel/: only regular files, opened through os.Root. One that can't be read gets 503, and the
// log says why. It reports whether it answered.
func panelACMEChallenge(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	const challengePrefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(request.RequestURI, challengePrefix) || !panelAccess.Load().hosts[panelHostName(request)] {
		return false
	}
	token := cutAt(request.RequestURI[len(challengePrefix):], '?')
	if !acmeToken.MatchString(token) {
		reqMsg(responseWriter, 404)
		return true
	}
	folder := panelWebroot() + challengePrefix
	notOpened := func(err error) bool {
		if contentMissing(err) { // No certificate is being issued, or the token is another one's
			reqMsg(responseWriter, 404)
		} else {
			contentUnreadable(responseWriter, folder, "/"+token, err)
		}
		return true
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return notOpened(err)
	}
	defer root.Close()
	file, info, err := openSiteFile(root, token) // Never a FIFO
	if err != nil {
		return notOpened(err)
	}
	defer file.Close()
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		reqMsg(responseWriter, 404)
		return true
	}
	content, err := io.ReadAll(io.LimitReader(file, 4096))
	if err != nil { // It is there, whatever the error says
		contentUnreadable(responseWriter, folder, "/"+token, err)
		return true
	}
	responseWriter.Header().Set(contentTypeHeader, "text/plain")
	_, _ = responseWriter.Write(content)
	return true
}

// certificateBeingIssued is the answer to deleting a certificate that Certbot is issuing, or waits to: its files would
// be installed afterwards.
const certificateBeingIssued = "The certificate is being issued or renewed: delete it once Certbot is done"

// acmeToken is an ACME http-01 token: base64url (RFC 8555).
var acmeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// certbotJob is what a Certbot attempt needs. certDir is Certbot's own folder, emptied first except for its ACME
// accounts, and destDir that of fullchain.pem and privkey.pem. The webroot is used without an adapter. site is true for
// a site's attempt, whose certDir may hold lineages of its subdomains (keepSubdomainLineages).
type certbotJob struct {
	names   []string
	email   string
	adapter string
	webroot string
	certDir string
	destDir string
	site    bool
}

// obtainCertificate starts a Certbot attempt for the site domain. Callers hold the global lock.
func obtainCertificate(domain string, certDir string, siteDir string) {
	startCertbot(domain, func() (certbotJob, bool) {
		settings, siteFound := siteSSLConfig[domain]
		if !siteFound {
			slog.Warn("Certificate issuance interrupted: the site was deleted", "site", domain)
			return certbotJob{}, false
		}
		if settings.email == "" { // The e-mail was removed (cfgE) while it waited for its turn
			slog.Warn("Certificate issuance interrupted: the site's e-mail was removed", "site", domain)
			return certbotJob{}, false
		}
		return certbotJob{names: []string{domain}, email: settings.email, adapter: settings.adapter, webroot: sitesWebroot(), certDir: certDir, destDir: siteDir, site: true}, true
	}, func(status interface{}) {
		if settings, siteFound := siteSSLConfig[domain]; siteFound {
			settings.certificate = certificateStateAfter(status, siteDir)
		}
		if status != true {
			certificateNotIssued("Certificate not issued", status, siteDir, "site", domain)
			return
		}
		if httpsEnabled(domain) {
			if err := loadSiteCertificate(domain, siteDir); err != nil {
				slog.Error("Can't load the certificate", "site", domain, "error", err)
			}
		}
		slog.Info("Certificate issued", "site", domain)
	})
}

// obtainPanelCertificate starts a Certbot attempt for the hosts of PA. Callers hold the global lock.
func obtainPanelCertificate(certDir string, panelDir string) {
	startCertbot(panelCertDirName, func() (certbotJob, bool) {
		hosts := panelOwnHosts()
		if len(hosts) == 0 {
			panelCertStatus = "PA no longer has hosts of its own for the panel"
			slog.Warn("Panel certificate issuance interrupted: PA no longer has hosts of its own for the panel")
			return certbotJob{}, false
		}
		if panelCertEmail == "" { // PCE was removed while it waited for its turn
			slog.Warn("Panel certificate issuance interrupted: its e-mail was removed")
			return certbotJob{}, false
		}
		return certbotJob{names: hosts, email: panelCertEmail, adapter: panelCertAdapter, webroot: panelWebroot(), certDir: certDir, destDir: panelDir}, true
	}, func(status interface{}) {
		panelCertStatus = certificateStateAfter(status, panelDir).asSetting()
		if status != true {
			certificateNotIssued("Panel certificate not issued", status, panelDir, "hosts", strings.Join(panelOwnHosts(), ","))
			return
		}
		panelCertificateStamp = "" // The new files: read before taking the lock (startCertbot)
		applyPanelCertificate(sitesDir.Get(), lookAtPanelCertificateWith(sitesDir.Get(), "", diskStat, diskCertificate))
		slog.Info("Panel certificate issued", "hosts", strings.Join(panelOwnHosts(), ","))
	})
}

// certificateStateAfter is the state that an attempt of Certbot (status, as finish of startCertbot gets it) leaves for
// the certificate of dir. A new one that is already due, by a clock months ahead, counts as an error: the panel asks
// every 5 s until it has an answer, and would issue another each time, up to the limit of Let's Encrypt. Callers hold
// the global lock, with a look at the certificate.
func certificateStateAfter(status interface{}, dir string) certificateState {
	if status != true {
		return certificateStateOf(status)
	}
	cert, err := diskCertificate(dir)
	state := certificateStateIn(cert, err)
	if state.current() {
		return state
	}
	reason := "The certificate was issued, but by the clock of this system it is already due for its renewal: check the clock"
	if err != nil {
		reason = "The certificate was issued, but it can't be loaded: " + err.Error()
	}
	slog.Warn("The certificate just issued isn't active", "folder", dir, "reason", reason)
	return certificateStateOf(reason)
}

// certificateNotIssued logs why an attempt of Certbot failed (status, as finish of startCertbot gets it) and when the
// certificate in dir expires, unless Turbo cancelled it to stop. Callers hold the global lock, with a look at the
// certificate.
func certificateNotIssued(message string, status interface{}, dir string, attributes ...any) {
	if certbotStopping.Load() {
		return
	}
	if expiry, err := diskCertificateExpiry(dir + certFileName); err == nil {
		attributes = append(attributes, expiryAttributes(expiry)...)
	}
	reason, _ := status.(string)
	slog.Warn(message, append(attributes, "reason", logLine(reason))...)
}

// startCertbot starts a Certbot attempt for key (a site, or the panel), or a single retry every certRetryDelay while
// another key's runs. prepare reads what it needs (false: no longer wanted) and finish records the result (true, or why
// it failed), both with the global lock. After setM (certSitesEpoch) neither the attempt nor its retry applies
// anything. Nothing starts while Turbo stops (certbotStopping). Callers hold the global lock.
func startCertbot(key string, prepare func() (certbotJob, bool), finish func(status interface{})) {
	if certbotStopping.Load() {
		return
	}
	epoch := certSitesEpoch
	if currentCertDomain == "" {
		currentCertDomain, currentCertEpoch = key, epoch
		certbotAttempts.Add(1) // Before it starts: once stopCertbot has set certbotStopping, waitCertbot sees it
		go func() {
			defer certbotAttempts.Add(-1)
			var job certbotJob
			var wanted bool
			withGlobalLock(func() {
				if epoch == certSitesEpoch && !certbotStopping.Load() {
					job, wanted = prepare()
				}
				if !wanted {
					currentCertDomain = ""
				}
			})
			if !wanted {
				return
			}
			certbotContextMutex.Lock()
			stopped := certbotContext // Cancelled already if Turbo began to stop after prepare
			certbotContextMutex.Unlock()
			timeoutCtx, cancelFn := context.WithTimeout(stopped, certbotTimeLimitFor(job))
			defer cancelFn()
			// A stop cancels it, but not installCertificate, which doesn't look at the context: a certificate is put in
			// place whole
			status := runCertbot(timeoutCtx, job)
			// Read before taking the lock: the new files or, after a failure, the expiry of the ones that stay, for the
			// log
			look := newDiskLook()
			if status == true {
				look.siteFiles(job.destDir, true)
			} else {
				look.expiry(job.destDir + certFileName)
			}
			withDiskLook(look, func() {
				currentCertDomain = ""
				if epoch != certSitesEpoch { // Issued in the folders of the sites directory left (setM): nothing here changes
					if status == true {
						slog.Warn("Certificate issued for the sites directory used before it changed: it stays in that directory, and isn't put in use", "key", key)
					}
					return
				}
				finish(status)
			})
		}()
		return
	}
	if (currentCertDomain == key && currentCertEpoch == epoch) || certPending[key] {
		return
	}
	certPending[key] = true
	var retry func()
	retry = func() {
		// The write lock would empty the views of every site (siteViews)
		busy := false
		withReadLock(func() { busy = currentCertDomain != "" && epoch == certSitesEpoch && !certbotStopping.Load() })
		if busy {
			time.AfterFunc(certRetryDelay, retry)
			return
		}
		withGlobalLock(func() {
			if epoch != certSitesEpoch || certbotStopping.Load() { // setM emptied certPending, or Turbo stops
				return
			}
			delete(certPending, key)
			startCertbot(key, prepare, finish)
		})
	}
	time.AfterFunc(certRetryDelay, retry)
}

// certbotBusyWith reports whether Certbot is running for key in the sites directory in use: an attempt of a directory
// left (setM) applies nothing here. Callers hold the global lock.
func certbotBusyWith(key string) bool {
	return currentCertDomain == key && currentCertEpoch == certSitesEpoch
}

// stopCertbot cancels the attempt of Certbot in progress and lets no other start, when Turbo stops. It doesn't take the
// global lock, which shutdown doesn't wait for.
func stopCertbot() {
	certbotStopping.Store(true)
	certbotContextMutex.Lock()
	certbotStop()
	certbotContextMutex.Unlock()
}

// waitCertbot waits for the attempt of Certbot in progress to end: a stop between the two renames of installCertificate
// would leave the new key with the old chain. certbotAttempts counts it from before it starts until its result is
// recorded. It doesn't take the global lock.
func waitCertbot(wait time.Duration) {
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if certbotAttempts.Load() == 0 {
			return
		}
	}
	slog.Warn("Certbot didn't end in time while Turbo stops: it isn't waited for any more")
}

// certbotStopWait is how long shutdown waits for the cancelled attempt: Certbot is killed, with whatever it started,
// and its output is waited for certbotWaitDelay at most.
func certbotStopWait() time.Duration { return certbotWaitDelay + 5*time.Second }

// How long a Certbot attempt may take, and one with a DNS adapter, which waits for its records to propagate. Variables
// for the tests.
var (
	certbotTimeLimit    = 3 * time.Minute
	certbotDNSTimeLimit = 10 * time.Minute
)

func certbotTimeLimitFor(job certbotJob) time.Duration {
	if job.adapter != "" {
		return certbotDNSTimeLimit
	}
	return certbotTimeLimit
}

// certbotWaitDelay is how long the output of Certbot is waited for once it has ended: something it started may keep it
// open, and would hold every later attempt. A variable for the tests.
var certbotWaitDelay = 10 * time.Second

// certbotProgram is Certbot, looked for in the PATH.
var certbotProgram = "certbot"

// certbotCommand is Certbot with args. It has to be run by customNetHttp.TurboCombinedOutput, which also ends whatever
// Certbot started (a hook).
func certbotCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, certbotProgram, args...) // #nosec G204 -- fixed program; arguments checked by who asks for it (hostOk, parsePanelAccess, certbotEmailProblem, validCertbotAdapter)
	// Others may change the folder where the administrator process started, and what Certbot loads from there
	cmd.Dir = certificatesOfRoot
	cmd.WaitDelay = certbotWaitDelay
	cmd.Env = certbotEnvironment()
	return cmd
}

// certbotEnvironment is Turbo's environment without TURBO_* (in any case, as Windows ignores it): TURBO_PASSWORD is the
// panel's password, and Certbot runs hooks and plugins.
func certbotEnvironment() []string {
	environment := os.Environ()
	kept := environment[:0:0]
	for _, variable := range environment {
		if name, _, _ := strings.Cut(variable, "="); len(name) >= 6 && strings.EqualFold(name[:6], "TURBO_") {
			continue
		}
		kept = append(kept, variable)
	}
	return kept
}

// keepSubdomainLineages gives a folder of its own, next to certDir (Certbot's folder of site), to each subdomain that
// v2.3 issued in certDir, before an attempt of site empties it: renewCertificates knows by them what Turbo issued. It
// runs without the global lock.
func keepSubdomainLineages(certDir string, site string) {
	entries, err := os.ReadDir(certDir + "/archive")
	if err != nil {
		return
	}
	certificatesDir := certDir[:strings.LastIndexByte(certDir, '/')+1]
	for _, entry := range entries {
		subdomain := entry.Name()
		own := certificatesDir + changeWildcards(subdomain)
		if !entry.IsDir() || !strings.HasSuffix(subdomain, "."+site) || dirExists(own) {
			continue
		}
		if err := os.MkdirAll(own, 0700); err != nil {
			slog.Warn("A subdomain issued in the folder of its domain can't get a folder of its own: it won't be renewed", "site", subdomain, "error", err)
		}
	}
}

// certbotFailure is why a run of Certbot failed, for the panel and the log: what it wrote, or that it wrote nothing,
// and whether its time (limit) ran out. Never empty.
func certbotFailure(timeoutCtx context.Context, limit time.Duration, output []byte, err error) string {
	written := strings.TrimSpace(string(output))
	if errors.Is(timeoutCtx.Err(), context.DeadlineExceeded) {
		reason := "Certbot didn't end within its time limit (" + limit.String() + ") and was stopped"
		if written != "" {
			reason += ". It had written: " + written
		}
		return reason
	}
	if written == "" {
		return "Certbot failed and wrote nothing: " + err.Error()
	}
	return string(output)
}

// certificateFolderProblem is why new certificate files can't be put in dir, or nil: it writes a file larger than a
// long chain there, and removes it.
func certificateFolderProblem(dir string) error {
	file, err := createTempFile(dir, certFileName+".*.tmp") // Created anew (O_EXCL, 0600): an existing file or link is never used
	if err != nil {
		return err
	}
	_, err = file.Write(make([]byte, 16<<10))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if removeErr := os.Remove(file.Name()); err == nil {
		err = removeErr
	}
	return err
}

// runCertbot runs Certbot for job and moves the new certificate to job.destDir. It returns true, or why it failed.
func runCertbot(timeoutCtx context.Context, job certbotJob) interface{} {
	ofRoot, reason := certbotOfRoot, ""
	if ofRoot != nil {
		_, _, reason = ofRoot(timeoutCtx, certbotJob{adapter: job.adapter, certDir: job.certDir})
	} else {
		reason = certbotProblem(timeoutCtx, job)
	}
	if reason != "" {
		return reason
	}
	// Before asking for a certificate: if its files couldn't be written, each daily renewal would issue another, up to
	// Let's Encrypt's limit for the same names
	if err := certificateFolderProblem(job.destDir); err != nil {
		return "The certificate wasn't asked for, as its files can't be written in their folder: " + err.Error()
	}
	if ofRoot != nil {
		chain, key, reason := ofRoot(timeoutCtx, job)
		if reason != "" {
			return reason
		}
		return installCertificateContent(chain, key, job.destDir)
	}
	chainPath, keyPath, reason := issueCertificate(timeoutCtx, job)
	if reason != "" {
		return reason
	}
	return installCertificate(chainPath, keyPath, job.destDir)
}

const certbotMissing = "Certbot is not installed"

// certbotProblem is why Certbot can't be run for job, or "".
func certbotProblem(timeoutCtx context.Context, job certbotJob) string {
	limit := certbotTimeLimitFor(job)
	if output, err := customNetHttp.TurboCombinedOutput(certbotCommand(timeoutCtx, "--version")); err != nil {
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return certbotMissing
		case len(output) == 0 && timeoutCtx.Err() == nil:
			return "Certbot can't be run: " + err.Error()
		}
		return "Certbot can't be run: " + certbotFailure(timeoutCtx, limit, output, err) // As the one of snap, under the reference unit of systemd
	}
	return ""
}

// issueCertificate runs Certbot for job, and returns the paths of the new chain and its key in job.certDir, or why it
// failed.
func issueCertificate(timeoutCtx context.Context, job certbotJob) (chainPath string, keyPath string, reason string) {
	limit := certbotTimeLimitFor(job)
	if job.site {
		keepSubdomainLineages(job.certDir, job.names[0])
	}
	// Not the ACME account (accounts/): Let's Encrypt allows 10 new ones per IP every 3 hours. The new certificate is
	// found below by its date.
	for _, previous := range []string{"archive", "live", "renewal"} {
		if err := os.RemoveAll(job.certDir + "/" + previous); err != nil {
			return "", "", "Error emptying the previous certificate directory: " + err.Error()
		}
	}
	// For that limit too, the sites with the same e-mail share an account
	shared := acmeAccountsDir(job.email)
	copyACMEAccounts(shared, job.certDir+"/accounts/")
	// Checked by hostOk or parsePanelAccess (names), certbotEmailProblem and validCertbotAdapter
	args := []string{"certonly"}
	for _, name := range job.names {
		args = append(args, "-d", name)
	}
	if job.adapter != "" {
		args = append(args, "--"+job.adapter)
	} else {
		if err := os.MkdirAll(job.webroot, 0700); err != nil {
			return "", "", "The folder for Certbot's challenge can't be made: " + err.Error()
		}
		args = append(args, "--webroot", "--webroot-path", job.webroot)
	}
	args = append(args,
		"-n",
		"--agree-tos",
		"-m", job.email,
		"--no-eff-email",
		"--config-dir", job.certDir,
		"--work-dir", job.certDir+"/work",
		"--logs-dir", job.certDir+"/logs")
	cmd := certbotCommand(timeoutCtx, args...)
	cmdOutput, err := customNetHttp.TurboCombinedOutput(cmd)
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// Something it started (a hook) kept its output open, but the certificate is there: issuing it again would run
		// into Let's Encrypt's limit of duplicates
		slog.Warn("Certbot ended well, but something it started kept its output open: its certificate is used", "names", strings.Join(job.names, ","))
		err = nil
	}
	if err != nil {
		if acmeAccountRefused(string(cmdOutput)) {
			// Also the shared one, which would be copied into every new site's folder and make its issuance fail
			slog.Warn("The ACME server refused Certbot's account: it is removed, and the next attempt makes a new one", "names", strings.Join(job.names, ","))
			os.RemoveAll(job.certDir + "/accounts")       // #nosec G104 -- best effort: Certbot's own error is the answer
			os.RemoveAll(strings.TrimSuffix(shared, "/")) // #nosec G104 -- as above
		}
		return "", "", certbotFailure(timeoutCtx, limit, cmdOutput, err)
	}
	copyACMEAccounts(job.certDir+"/accounts/", shared) // The account it made, for the next sites

	archiveDir := job.certDir + "/archive/"
	archiveEntries, err := os.ReadDir(archiveDir)
	if err != nil {
		return "", "", "Certificate directory unreadable when obtaining it: " + err.Error()
	}
	for _, archiveEntry := range archiveEntries {
		entryDir := archiveDir + archiveEntry.Name() + "/"
		certSubEntries, err := os.ReadDir(entryDir)
		if err != nil {
			continue
		}
		for _, certEntry := range certSubEntries {
			fileName := certEntry.Name()
			fileInfo, err := os.Stat(entryDir + fileName)
			if err != nil {
				continue
			}
			if len(fileName) > 10 && time.Since(fileInfo.ModTime()) < certbotFilesMaxAge {
				switch fileName[:4] {
				case "full":
					chainPath = entryDir + fileName
				case "priv":
					keyPath = entryDir + fileName
				}
			}
		}
		break // There is only one: the archive was emptied above
	}
	if chainPath == "" || keyPath == "" {
		return "", "", "Certificate files missing when obtaining it"
	}
	return chainPath, keyPath, ""
}

// How long a script may hold up what Turbo does with something of its site (unlessHeldUp): to move it, as the global lock
// may be held, and for the rest. Variables for the tests.
var heldUpMoving, heldUpLimit = 300 * time.Millisecond, 2 * time.Second

// unlessScriptsHoldUp is unlessHeldUp for what the web process does with the files of the sites. Without users for them,
// their scripts can do all that Turbo does, and those files may be in a network folder, which takes its time.
func unlessScriptsHoldUp(limit time.Duration, work func() error) error {
	if !sitesHaveUsers() {
		return work()
	}
	return unlessHeldUp(limit, work)
}

// notHeldUp returns what open, which opens or lists something of a site, does; an error, if a script holds it up.
func notHeldUp[Opened any](open func() (Opened, error)) (opened Opened, err error) {
	err = unlessScriptsHoldUp(heldUpLimit, func() (err error) {
		opened, err = open()
		return err
	})
	return opened, err
}

// Variable for the tests
var renameFile = func(from string, to string) error {
	return unlessScriptsHoldUp(heldUpMoving, func() error { return os.Rename(from, to) })
}

// moveFile moves a file, or copies it whole (0600) and removes the original where a rename can't: the site's folder may
// be in another volume than Certbot's. The error is the copy's, as that of the rename may be only this.
func moveFile(from string, to string) error {
	if renameFile(from, to) == nil {
		return nil
	}
	data, err := os.ReadFile(from) // #nosec G304 -- a file that Certbot just wrote in Turbo's certificates directory
	if err != nil {
		return err
	}
	if err = writeFileAtomic(to, data); err != nil {
		return err
	}
	os.Remove(from) // #nosec G104 -- its copy is in place; Certbot's folder is emptied before the next attempt
	return nil
}

// installCertificate puts a new chain and key from Certbot's archive in dir: next to fullchain.pem and privkey.pem
// first (".new"), loaded as a pair, and then over them, the key first. If the chain can't follow, the previous key
// comes back: no handshake can use a pair that doesn't match. If Turbo stops between those two renames, the next start
// finishes it (finishInstallation). It returns true, or why it failed.
func installCertificate(chainPath string, keyPath string, dir string) interface{} {
	return placeCertificate(dir, func(newChain string) error { return moveFile(chainPath, newChain) }, func(newKey string) error { return moveFile(keyPath, newKey) })
}

// installCertificateContent is installCertificate for a chain and a key that the administrator process read.
func installCertificateContent(chain []byte, key []byte, dir string) interface{} {
	return placeCertificate(dir, func(newChain string) error { return writeFileAtomic(newChain, chain) }, func(newKey string) error { return writeFileAtomic(newKey, key) })
}

// placeCertificate is installCertificate with what puts each of the new files next to its place.
func placeCertificate(dir string, putChain func(path string) error, putKey func(path string) error) interface{} {
	chain, key := dir+certFileName, dir+keyFileName
	newChain, newKey := chain+".new", key+".new"
	discard := func() {
		os.Remove(newChain) // #nosec G104 -- best effort: what failed is what the caller reports
		os.Remove(newKey)   // #nosec G104 -- as above
	}
	if err := putChain(newChain); err != nil {
		return "'Fullchain' can't be moved when obtaining it: " + err.Error()
	}
	if err := putKey(newKey); err != nil {
		discard()
		return "'Privkey' can't be moved when obtaining it: " + err.Error()
	}
	if _, err := tls.LoadX509KeyPair(newChain, newKey); err != nil {
		discard()
		return "The new certificate can't be loaded: " + err.Error()
	}
	// A power cut could leave empty, in the place of a good one, what is only in memory
	for _, path := range []string{newChain, newKey} {
		if err := syncFile(path); err != nil {
			slog.Warn("A new certificate is put in place without being sure that it was written to the disk: a power cut now could leave it empty", "file", path, "error", err)
		}
	}
	previousKey, previousErr := os.ReadFile(key) // #nosec G304 -- the key of a site's or the panel's folder, to put back
	if err := renameFile(newKey, key); err != nil {
		discard()
		return "'Privkey' can't be put in place when obtaining it: " + err.Error()
	}
	if err := renameFile(newChain, chain); err != nil {
		backErr := previousErr
		switch {
		case previousErr == nil:
			backErr = writeFileAtomic(key, previousKey)
		case errors.Is(previousErr, os.ErrNotExist): // There was no certificate: none, as before the attempt
			backErr = siteFileRemove(key)
		}
		if backErr == nil {
			discard()
		} else { // The new key stays there, and its chain next to it: no other matches
			slog.Error("A new certificate can't be put in place, nor its key taken back: the certificate files of the folder don't match until Turbo starts again, which finishes it, or it is issued again", "folder", dir, "error", backErr)
		}
		return "'Fullchain' can't be put in place when obtaining it: " + err.Error()
	}
	return true
}

// finishInstallation puts in place the new chain of dir (fullchain.pem.new) where a stop of Turbo cut
// installCertificate between its two renames, with the new key already there. It reports whether it did, or why it
// couldn't. A pair that can be loaded, or a chain of another key, is left as it is. Only for the start, with no
// installation in progress.
func finishInstallation(dir string) (bool, error) {
	chain, key := dir+certFileName, dir+keyFileName
	if _, err := certificatePairLoad(chain+".new", key); err != nil {
		return false, nil // Cut before its key took its place, or not of that key
	}
	if _, err := certificatePairLoad(chain, key); err == nil {
		return false, nil // Another certificate of the same key, which can be used
	}
	if err := renameFile(chain+".new", chain); err != nil {
		return false, err
	}
	return true, nil
}

// acmeAccountRefused reports whether Certbot's output says that the ACME server doesn't take its account.
func acmeAccountRefused(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "accountdoesnotexist") || strings.Contains(lower, "account is not valid") || strings.Contains(lower, "account has been deactivated")
}

// acmeAccountsDirName is the folder of the certificates directory with the ACME accounts that sites share, one folder
// per e-mail. Site names have no "_".
const acmeAccountsDirName = "_acme-accounts"

// acmeAccountsDir is the folder of the ACME accounts of an e-mail, which Certbot registers with them.
func acmeAccountsDir(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(email)))
	return certificatesFolder() + acmeAccountsDirName + "/" + hex.EncodeToString(sum[:8]) + "/"
}

// copyACMEAccounts copies the accounts of from for each ACME server that to has none for, each put in place whole:
// Certbot uses them instead of making new ones. from and to are a Certbot "accounts" folder and the shared one of an
// e-mail.
func copyACMEAccounts(from string, to string) {
	servers, err := os.ReadDir(from)
	if err != nil {
		return // No account yet
	}
	for _, server := range servers {
		if !server.IsDir() {
			continue
		}
		target := to + server.Name()
		if _, err := os.Lstat(target); err == nil { // It has its own
			continue
		}
		temporary := target + ".copy"
		err := os.RemoveAll(temporary)
		if err == nil {
			err = copyPrivateTree(from+server.Name(), temporary)
		}
		if err == nil {
			err = os.Rename(temporary, target)
		}
		if err != nil {
			os.RemoveAll(temporary) // #nosec G104 -- best effort: the error is logged
			slog.Warn("Can't share Certbot's ACME account: Certbot may make a new one", "from", from+server.Name(), "to", target, "error", err)
		}
	}
}

// copyPrivateTree copies the folders and regular files of from (no symbolic links) to a new folder to, readable only by
// Turbo.
func copyPrivateTree(from string, to string) error {
	if err := os.MkdirAll(to, 0700); err != nil {
		return err
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		source, target := from+"/"+entry.Name(), to+"/"+entry.Name()
		switch {
		case entry.IsDir():
			err = copyPrivateTree(source, target)
		case entry.Type().IsRegular():
			var data []byte
			data, err = os.ReadFile(source) // #nosec G304 -- a file of Certbot's folder
			if err == nil {
				err = os.WriteFile(target, data, 0600) // #nosec G703 -- into a new folder of Turbo's certificates directory
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
