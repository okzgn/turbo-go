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

// ipAddr returns the IP of a "host:port" address, or of an IP alone, in its canonical form: an IPv4 also when
// it comes inside IPv6 (::ffff:1.2.3.4), and an IPv6 compressed, in lower case and without zone. A client has
// the same key in the limiter, the denied IPs and the sessions however its address is written. Anything
// else is returned without the port.
func ipAddr(address string) string {
	if ip, isIP := parsedIP(address); isIP {
		return ip.String()
	}
	if hostName, _, err := net.SplitHostPort(address); err == nil {
		return hostName
	}
	return address
}

// parsedIP reads the IP of a "host:port" address, or of an IP alone: an IPv4 also when it comes inside IPv6, and
// without zone.
func parsedIP(address string) (netip.Addr, bool) {
	if addrPort, err := netip.ParseAddrPort(address); err == nil {
		return addrPort.Addr().Unmap().WithZone(""), true
	}
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")); err == nil {
		return addr.Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// clientAddress is the client of a request as its limits know it: its IP, as ipAddr gives it, and its key in the
// per-IP limiter (limiterKey).
type clientAddress struct {
	ip  string
	key string
}

// clientOf returns the client of a "host:port" address, or of an IP alone: ipAddr of it and limiterKey of that, with
// the address read once. Each request asks for both.
func clientOf(address string) clientAddress {
	parsed, isIP := parsedIP(address)
	if !isIP {
		ip := ipAddr(address) // A host, or anything else: no real connection has one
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

// host resolves the Host of a request against the sites: whether a site matches, the wildcard pattern that
// matched, and the subdomain and domain parts. The name is taken without its port (also "[::1]:80"), in lower
// case and without a final dot; anything but labels of 1 to 63 characters of [a-z0-9-] (not starting or ending
// with "-") is no site, so nothing else reaches the sites or the placeholders of the rewrites. An IP address is a
// single name: only the site "*" serves it, if there is one.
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

// mayBeIPAddress says whether a name could be an IP address, which is worth parsing: an IPv6 has ":" and an IPv4
// ends in a digit. Most hosts end in a letter, and parsing them on every request costs.
func mayBeIPAddress(name string) bool {
	return strings.IndexByte(name, ':') != -1 || name != "" && name[len(name)-1] >= '0' && name[len(name)-1] <= '9'
}

// requestHostName is the name of a Host header: without its port (also "[::1]:80" or "[::1]"), in lower case and
// without a final dot.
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

// canonicalHost is a Host as it chooses the site: the name in lower case and without a final dot, an IPv6 address in
// brackets and in its canonical form, and ":" with the port when there is one (an empty port, which RFC 3986 allows,
// is dropped). It reports false for what isn't a host: brackets that don't hold an IPv6 address at the start, or
// text after "]" other than ":port"; an IPv6 address with a zone; more than one ":" outside brackets; a port that
// isn't 1 to 5 digits, or is above 65535; no name; a name that, without its final dot, still ends in ".". It served
// some of those as
// another host (the name before a "]"), and a zone carried any text into the HTTP_HOST and SERVER_NAME of a CGI of
// the site "*". An empty Host (HTTP/1.0) is left as it is.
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
	if number, _ := strconv.Atoi(port); number > 65535 { // No port has it: "localhost:99999" was served
		return "", false
	}
	return name + ":" + port, true
}

// panelHostName is the name of the request's Host as "PA" lists the hosts (parsePanelAccess): requestHostName, and an
// IP address in its canonical form and unmapped ("[::ffff:127.0.0.1]" is 127.0.0.1).
func panelHostName(request *customNetHttp.Request) string {
	name := requestHostName(request.Host)
	if mayBeIPAddress(name) {
		if address, err := netip.ParseAddr(name); err == nil {
			return address.Unmap().String()
		}
	}
	return name
}

// hostNameValid reports whether a lower case name is a host name: up to 220 bytes, of labels of 1 to 63
// characters of [a-z0-9-] that don't start or end with "-" ("--" inside one, as in "xn--", is allowed).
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

// hostExist resolves a host against the configured sites. It returns whether a site matches, the wildcard
// pattern that matched (empty without wildcard), the subdomain part and the domain part.
//
// The closest name has the host, be it a site's or a subdomain's: the one that is the whole host and then, of the
// wildcards, the one with the most written after its "*". So the subdomains "foo" and "*.dev" of example.com serve
// foo.example.com and x.dev.example.com next to the sites *.example.com and dev.example.com, which took them: the site
// was chosen without looking at the subdomains of the others, and served them as its own, or answered 404. The rest of
// what is under the name of a site is that site's: 404 when none of its subdomains serves it. www.<site>, redirected to
// the site, is its name too, unless another has it written.
func hostExist(hostHeader string) (found bool, pattern string, subdomain string, domain string) {
	// How close is what was found: twice the bytes of the host that its name has written, and one more if it serves it
	closest := -1
	for start := 0; ; { // The site named as the host, as the host without its first label…
		labels, name, parent := hostHeader[:max(start-1, 0)], hostHeader[start:], ""
		if dot := strings.IndexByte(name, '.'); dot != -1 {
			parent = name[dot:] // With its dot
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

// hostServedBySite reports whether a site serves hostHeader, for an alias of that name, which would hide it: the site
// whose name ends it (hostExist), and, for that name itself, only the site's root, as a request finds it
// (detectWildcards). A domain whose root is kept without its @, its subdomains served, answers 404 for its own name:
// an alias of it was dropped, and lost from turbo.config at the next save. Callers hold the global lock.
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
	if hostHeader[dotIdx] == '.' { // Dot chars on the right side causes an empty string on domain name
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

func hostOk(hostHeader string, checkExists bool) (bool, string) {
	if hostDisposition(hostHeader) {
		return false, "Invalid address"
	}
	if !hostChars(hostHeader) {
		return false, "Invalid characters"
	}
	if checkExists {
		exists, _, _, _ := hostExist(hostHeader)
		if exists {
			return false, "Site already exists"
		}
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
	// Each label up to 63 bytes, as DNS limits them, and the name up to 220 (hostDisposition), as hostNameValid takes
	// them from a request: the labels above the third level were limited to 63 bytes together (four of 20 were refused),
	// and a name of one label, such as a host of a local network, to 31
	for label := range strings.SplitSeq(upperSubdomains, ".") {
		if len(label) > 63 {
			return false, "Too long"
		}
	}
	return true, ""
}

// hostChars reports whether a host name, as the panel and turbo.config write it, has only lower case letters,
// digits, "-", "." and "*".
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
	// A dot inside ("blade.php", "tar.gz") matches no file: the extension of a name is what follows its last dot (ext)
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

// nameByte reports whether a byte can be in an extension or a header name: a letter, a digit, "-" or ".".
func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.'
}

// headerChars reports whether a header name has only letters, digits, "-" and ".".
func headerChars(headerName string) bool {
	for i := 0; i < len(headerName); i++ {
		if !nameByte(headerName[i]) {
			return false
		}
	}
	return true
}

// replaceURIChars undoes the character replacements of §2.1 of the API ("-.-" back to ";" and the rest) in one
// pass, the longest tokens first (then in alphabetical order), so the result never depends on the order of a map.
// Callers hold the global lock (charReplacements).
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
func putWildcards(input ...string) string {
	replacement := "#"
	if len(input) == 2 {
		replacement = input[1]
	}
	return strings.ReplaceAll(input[0], replacement, "*")
}

// detectWildcards finds the subdomain of a site that serves the labels before its name, and returns its key: the one
// written so or, of the wildcards that cover them, the one with the most labels written. A subdomain serves only its own
// name, and deeper levels only through a wildcard ("*.api", "*"): "api" doesn't serve x.api. No labels is the domain
// itself, which only its root ("") serves, never a wildcard: while the root was kept without its @ (its subdomains
// still served), "*" served the domain, with its rewrites.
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

// cleanRequestPath decodes a request path and cleans it into an absolute path without "." or ".."
// segments, which can't leave the site's directory. It rejects (false): an invalid escape, an encoded "/" or
// "\\" (which doesn't separate folders), a "..", a "\\", control characters (NUL among them) or invalid
// UTF-8, and the segments that pathSegmentAllowed rejects. Rejected paths are answered with 404.
func cleanRequestPath(raw string) (string, bool) {
	if raw == "" || raw[0] != '/' {
		return "", false
	}
	if lower := strings.ToLower(raw); strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return "", false
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.IndexByte(decoded, '\\') != -1 || !textAllowed(decoded, false) {
		return "", false
	}
	for _, segment := range strings.Split(decoded[1:], "/") {
		if segment == ".." || !pathSegmentAllowed(segment, windowsNamesApply()) {
			return "", false
		}
	}
	clean := pathpkg.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && clean != "/" {
		clean += "/"
	}
	return clean, true
}

// pathSegmentAllowed reports whether a segment of a path can name a file of a site: not ending in "." or " "
// (Windows drops them, so "x.php." would open "x.php" without its preprocessor) and, with windowsNames (always
// on Windows), without ":" (alternate data streams), a reserved device name (CON, NUL, COM1...), "~" and a
// digit (an 8.3 short name: "INDEX~1.PHT" opens "index.phtml" with another extension) nor a character Windows
// doesn't allow in a name (<, >, ", |, ?, * and control characters).
func pathSegmentAllowed(segment string, windowsNames bool) bool {
	if segment == "" || segment == "." { // Removed by cleaning
		return true
	}
	if last := segment[len(segment)-1]; last == '.' || last == ' ' {
		return false
	}
	return !windowsNames || (strings.IndexByte(segment, ':') == -1 && !windowsReservedName(segment) && !shortNameMarker(segment) && !windowsForbiddenChar(segment))
}

// windowsForbiddenChar reports whether a name has a character Windows doesn't allow in file names.
func windowsForbiddenChar(name string) bool {
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || strings.IndexByte(`<>"|?*`, c) != -1 {
			return true
		}
	}
	return false
}

// shortNameMarker reports whether a name has "~" followed by a digit, as the 8.3 short names of Windows do.
func shortNameMarker(name string) bool {
	for i := 0; i+1 < len(name); i++ {
		if name[i] == '~' && name[i+1] >= '0' && name[i+1] <= '9' {
			return true
		}
	}
	return false
}

// windowsReservedName reports whether Windows treats a file name as a device: CON, PRN, AUX, NUL, CONIN$,
// CONOUT$, COM0-9 and LPT0-9 (also with the superscripts ¹, ² and ³), in any case, with any extension and with
// dots or spaces after the name.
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

// textProblem says why a text value can't be saved, or "" if it can: control characters (below 0x20 and
// 0x7f; tab, CR and LF only if whitespace is true) or invalid UTF-8, which turbo.config couldn't keep as is.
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

// siteErrorMsg is reqMsg for an error page of Turbo once the site's headers are set (for a script, which then doesn't
// run or doesn't answer): without those that withoutBodyHeaders takes out.
func siteErrorMsg(responseWriter customNetHttp.ResponseWriter, statusCode int) {
	withoutBodyHeaders(responseWriter.Header())
	customNetHttp.Error(responseWriter, "", statusCode)
}

// errorPageDroppedHeaders are the headers that a site's response may carry and that don't belong to an error page of
// Turbo: they describe how to keep or decode another body. A site's "Cache-Control: max-age=3600" made a 503 of Turbo
// stay an hour in the caches in front of it, and a "Content-Encoding: gzip" made its text unreadable. The site's other
// headers (its security headers among them) stay; the panel's, which Turbo sets for its own pages, aren't touched. So
// go those that tell the cache of a CDN how long to keep it, which it reads before Cache-Control: here, the ones that
// came before RFC 9213, and with them those of it (withoutBodyHeaders).
var errorPageDroppedHeaders = []string{"Cache-Control", "Expires", "Surrogate-Control", "X-Accel-Expires", "Etag", "Last-Modified", "Content-Encoding", "Content-Disposition"}

// withoutBodyHeaders takes errorPageDroppedHeaders out of header before an error of Turbo goes out: its page for a script,
// or the 412 or the 416 of a file (fileResponse). And with them the headers for the caches of the CDNs, or of one of
// them, whose names end so by convention (RFC 9213, 2.4): "CDN-Cache-Control", "Cloudflare-CDN-Cache-Control".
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

// noWriteLimit is the time of a response that nothing limits: one that doesn't come. With no deadline at all (the zero
// time), HTTP/2 starts another timer for the next limit, which nothing stops if the client has reset its stream already.
const noWriteLimit = 10 * 365 * 24 * time.Hour

// writeWithin gives a response limit, from now, to be written (0: as long as it takes). The server gives it WT from when
// the headers of its request came, whatever has to happen before it is written, and over HTTP/2 that time cuts the
// request itself, also while its body is arriving, and can't be moved once it is over. What reads a body, or works for
// long before it answers, moves it: a body has RT, and WT is for what is done with it, or for the answer.
func writeWithin(responseWriter customNetHttp.ResponseWriter, limit time.Duration) {
	if limit <= 0 {
		if serverTimeLimits.Load().WT == 0 {
			return // It has no limit to move, and no timer that ends with its stream (noWriteLimit)
		}
		limit = noWriteLimit
	}
	_ = customNetHttp.NewResponseController(responseWriter).SetWriteDeadline(time.Now().Add(limit)) // Not supported only by test writers
}

// writeAfterBody is writeWithin for a request whose body is about to be read: RT is what limits that (nothing, at 0),
// and what is written once it is over still has WT.
func writeAfterBody(responseWriter customNetHttp.ResponseWriter, limits *customNetHttp.Timeouts) {
	if limits.RT == 0 || limits.WT == 0 {
		writeWithin(responseWriter, 0)
		return
	}
	writeWithin(responseWriter, limits.RT+limits.WT)
}

// unwrapped is the server's own response under what wraps it (panelAnswer), which MaxBytesReader has to be given: it
// tells it of a body that is too large, and the connection is closed instead of waiting for the rest.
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

// respond writes text as the body of a response, as plain text unless the response already has a type. An error
// means the client has gone away and there is no one left to tell, so it is not handled.
func respond(responseWriter customNetHttp.ResponseWriter, text string) {
	if responseWriter.Header().Get(contentTypeHeader) == "" {
		responseWriter.Header().Set(contentTypeHeader, "text/plain; charset=utf-8")
	}
	_, _ = responseWriter.Write([]byte(text))
}

// jsonContentType is the type of the panel's JSON answers.
const jsonContentType = "application/json; charset=utf-8"

// respondJSON writes a JSON document as the body of a response.
func respondJSON(responseWriter customNetHttp.ResponseWriter, document string) {
	responseWriter.Header().Set(contentTypeHeader, jsonContentType)
	respond(responseWriter, document)
}

func badReq(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request, message string) {
	respondStatus(responseWriter, 400, message)
}

// respondStatus writes text as the body of a response with status code, as plain text unless the response already has
// a type: set before the status, which fixes the headers (after it, the server guessed the type from the text).
func respondStatus(responseWriter customNetHttp.ResponseWriter, code int, text string) {
	if responseWriter.Header().Get(contentTypeHeader) == "" {
		responseWriter.Header().Set(contentTypeHeader, "text/plain; charset=utf-8")
	}
	responseWriter.WriteHeader(code)
	_, _ = responseWriter.Write([]byte(text))
}

// ext returns the extension of a path in lower case (preprocessors and MIME types are saved in lower case: a
// ".PHP" is also run, never served).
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

// The certificate of each site with HTTPS on, and the names those certificates cover. Handshakes choose the
// certificate by SNI: a name no certificate covers, or no SNI (access by IP), is rejected, so there is
// no default certificate and tlsConfig.Certificates stays empty.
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

// certificateFor returns the certificate that covers a host name, exactly or with a wildcard, or nil.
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

// setSiteCertificate loads (or, with nil, removes) the certificate of a site and publishes the names covered.
// Removing one doesn't affect the others. A certificate that doesn't cover the site's own name is used for the names
// it covers, and the log says so. Callers hold the global lock.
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

// publishCertificates publishes the names covered by the panel's certificate and by those of the sites, in this
// order: the panel's; each site's own, while it is valid, for the site's name; the other names of the valid ones;
// and the names still free of those that aren't (expired, or not valid yet). It went by the alphabetical order of
// the sites alone: an expired certificate of example.com that also covered shop.example.com was served there
// instead of shop's own, valid one. They are published again when one of them expires or becomes valid. Callers
// hold the global lock.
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
	// The panel's goes first while it is valid. Expired (one put by hand isn't renewed), it goes with the expired ones,
	// first among them: it won over the valid certificate of a site for every name that both covered.
	panelValid := certificateValid(panelCertificate, now)
	if panelCertificate != nil && panelValid {
		for _, name := range certificateNames(panelCertificate) {
			take(name, panelCertificate)
		}
	}
	for _, key := range siteKeys { // Each site's own certificate, valid, for the site's name
		if cert := siteCertificates[key]; certificateValid(cert, now) && certificateCovers(cert, key) {
			take(key, cert)
		}
	}
	for _, valid := range []bool{true, false} { // The other names of the valid ones, then of the others
		if !valid && panelCertificate != nil && !panelValid {
			for _, name := range certificateNames(panelCertificate) {
				if _, parent, _ := strings.Cut(name, "."); parent != "" && certificateValid(byName["*."+parent], now) {
					continue // As below: a valid wildcard keeps the name
				}
				take(name, panelCertificate)
			}
		}
		for _, key := range siteKeys {
			if cert := siteCertificates[key]; certificateValid(cert, now) == valid {
				for _, name := range certificateNames(cert) {
					// A name that a valid wildcard covers stays with it: handshakes look for the exact name first,
					// and an expired certificate of shop.example.com won over a valid one of *.example.com.
					if _, parent, _ := strings.Cut(name, "."); !valid && parent != "" && certificateValid(byName["*."+parent], now) {
						continue
					}
					take(name, cert)
				}
			}
		}
	}
	certificatesByName.Store(&byName)
	scheduleCertificatesPublish(now)
}

// certificatesPublishTimer publishes the certificates again (publishCertificates) when the first of the sites' ones
// expires or becomes valid, which changes the names it gets. Guarded by globalMutex.
var certificatesPublishTimer *time.Timer

// scheduleCertificatesPublish sets certificatesPublishTimer for the next NotBefore or NotAfter after now of the
// sites' certificates. Callers hold the global lock.
func scheduleCertificatesPublish(now time.Time) {
	if certificatesPublishTimer != nil {
		certificatesPublishTimer.Stop()
		certificatesPublishTimer = nil
	}
	var next time.Time
	certificates := make([]*tls.Certificate, 0, len(siteCertificates)+1)
	for _, cert := range siteCertificates {
		certificates = append(certificates, cert)
	}
	if panelCertificate != nil { // Its place among the others changes when it expires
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

// certificatesPublishDelay is how long until the certificates are published again for a change at next: a second
// after it, and a day at most. A certificate valid for centuries (a NotAfter of 9999, as RFC 5280 allows) made the
// delay overflow into a negative one, and the timer published and rearmed itself in a loop, holding the global lock.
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

// certificateValid reports whether a certificate is valid at now: not expired, nor before its start.
func certificateValid(cert *tls.Certificate, now time.Time) bool {
	leaf := certificateLeaf(cert)
	return leaf != nil && !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
}

// certificateCovers reports whether a certificate covers a site's name: one of its names is that one, or a wildcard
// whose parent is the name's ("*.example.com" covers shop.example.com).
func certificateCovers(cert *tls.Certificate, siteKey string) bool {
	_, parent, _ := strings.Cut(siteKey, ".")
	for _, name := range certificateNames(cert) {
		if name == siteKey || !strings.HasPrefix(siteKey, "*.") && parent != "" && name == "*."+parent {
			return true
		}
	}
	return false
}

// sameCertificate reports whether two certificates are the same one (their first certificates are).
func sameCertificate(a *tls.Certificate, b *tls.Certificate) bool {
	// The whole chain: with the leaf alone, a chain put right on disk (an intermediate that was missing) was taken
	// for the one in use, and the incomplete one went on being served until a restart
	return a != nil && b != nil && len(a.Certificate) > 0 && slices.EqualFunc(a.Certificate, b.Certificate, bytes.Equal)
}

// panelCertificate is the certificate of the panel's own host, read from <sites>/turbo.panel/ (nil without one),
// and panelCertificateStamp the dates and sizes of its files when it was read. Guarded by globalMutex.
var (
	panelCertificate      *tls.Certificate
	panelCertificateStamp string
)

// panelCertificateLook is what the files of <sites>/turbo.panel/ say: the dates and sizes of fullchain.pem and
// privkey.pem and, if they changed from what was known when they were looked at, the certificate they hold. The zero
// value is that they aren't there.
type panelCertificateLook struct {
	stamp  string
	loaded bool
	cert   *tls.Certificate
	err    error
}

// unreadableStamp is the stamp of the panel's certificate files when neither can be looked at, which isn't that of files
// that aren't there ("").
const unreadableStamp = "unreadable"

// lookAtPanelCertificate looks at the panel's certificate files, and loads them unless their stamp is knownStamp. It
// doesn't need the global lock. Files that aren't there take the certificate out of use, so it has to be certain, as for
// the folder of a site (siteFolderGone): their folder can be listed and has neither, or the sites directory doesn't have
// it. Any other answer (permissions, I/O, a link that leads nowhere, a network share that doesn't answer, whose errors
// Windows also gives as "not found") says nothing about them: it was taken as their absence, and left the panel without
// HTTPS.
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

// panelCertificateListed reports whether the folder of the panel's certificate has any of its files, by its listing and
// that of the sites directory.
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

// lookAtPanelCertificateWith is lookAtPanelCertificate with stat and load, and without telling files that aren't there
// from those that can't be looked at: diskStat and diskCertificate, with the global lock, take what the look of its
// holder read before taking it.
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

// loadPanelCertificate puts in use the certificate in <sites>/turbo.panel/ (fullchain.pem and privkey.pem), read
// again only when its files change. Callers hold the global lock.
func loadPanelCertificate(baseDir string) {
	applyPanelCertificate(baseDir, lookAtPanelCertificate(baseDir, panelCertificateStamp))
}

// applyPanelCertificate puts in use what look found in <sites>/turbo.panel/, if its files changed. Callers hold
// the global lock.
func applyPanelCertificate(baseDir string, look panelCertificateLook) {
	dir := baseDir + panelCertDirName + "/"
	if look.stamp != "" && look.stamp != panelCertificateStamp && !look.loaded { // The stamp in use changed after the look: read them now
		look = lookAtPanelCertificate(baseDir, panelCertificateStamp)
	}
	if look.stamp == panelCertificateStamp {
		return
	}
	if look.err != nil {
		// A pair that can't be loaded (a renewal half copied, a key that can't be read yet), or not even looked at
		// (unreadableStamp), changes nothing: the certificate in use, if any, stays, as a site's does (it was dropped,
		// and the panel left without HTTPS), and the files are read again at every look until they can be loaded
		// (unloadableStampMark). Warned once.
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

// certificateNames returns the host names a certificate covers: its DNS names, or its common name without them.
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

// loadSiteCertificate loads the certificate files of a site folder and puts them in use for the site.
// Callers hold the global lock.
func loadSiteCertificate(siteKey string, siteDir string) error {
	cert, err := diskCertificate(siteDir)
	if err != nil {
		return err
	}
	setSiteCertificate(siteKey, cert)
	recordCertificate(siteKey, cert, nil)
	return nil
}

// recordCertificate notes in the state of a site ("C") what its certificate files gave now that they were read (cert and
// err), unless an error of Certbot waits there to be answered. The state was that of the files there were when
// turbo.config was applied, and the panel went by it. Callers hold the global lock.
func recordCertificate(siteKey string, cert *tls.Certificate, err error) {
	if settings := siteSSLConfig[siteKey]; settings != nil && !settings.certificate.failed {
		settings.certificate = certificateStateIn(cert, err)
	}
}

// activeSiteFolders are the folders of the active sites and subdomains, by site key ("sub.example.com" for a
// subdomain): an index made once, where looking for each key among the sites cost as many sites as there are.
// Callers hold the global lock, or its read lock.
func activeSiteFolders() map[string]string {
	folders := make(map[string]string)
	baseDir := sitesDir.Get()
	for domain, subdomains := range sitesMap {
		for subdomain := range subdomains {
			siteKey := domain
			if subdomain != "" {
				siteKey = subdomain + "." + domain
			}
			folders[siteKey] = baseDir + siteFolder(domain, subdomain)
		}
	}
	return folders
}

// loadPendingCertificates loads the certificates of the sites with HTTPS on whose files couldn't be loaded when
// turbo.config was read (the "S" of a site whose folder came back before its .pem, or a key not readable yet). The
// files are read without the global lock; each certificate is put in use if its site still wants it.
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
				safeServerStart(servers[0], tlsConfig) // Opens httpsAddr (:443), as enabling HTTPS does
			}
			slog.Info("Certificate loaded: the site has HTTPS again", "site", siteKey)
		})
	}
}

// siteCertificateStamps are the dates and sizes of the certificate files of each site whose certificate is in use,
// when refreshSiteCertificates last looked at them (none until it does, after each load). Guarded by globalMutex.
var siteCertificateStamps = make(map[string]string)

// unloadableStampMark starts the stamp kept for certificate files that couldn't be loaded: it is never the stamp of
// the files themselves, so the next look reads them again.
const unloadableStampMark = "unloadable:"

// missingStampMark is the stamp kept for the certificate files of a site that are no longer there, while its
// certificate stays in use: nor is it the stamp of any files, so those that come back are read, also if they are the same.
const missingStampMark = "missing"

// certificateFilesStamp is the dates and sizes of the certificate files (fullchain.pem and privkey.pem) of a folder,
// "" without them.
func certificateFilesStamp(dir string) string {
	stamp := ""
	for _, name := range []string{certFileName, keyFileName} {
		if info, err := siteDirStat(dir + name); err == nil {
			stamp += strconv.FormatInt(info.ModTime().UnixNano(), 10) + "/" + strconv.FormatInt(info.Size(), 10) + ";"
		}
	}
	return stamp
}

// refreshSiteCertificates reads again the certificate of each site with HTTPS on whose files changed since they
// were looked at (a renewal outside Turbo, or files copied by hand), as the panel's: it was read only when
// turbo.config was applied, and a renewal wasn't seen until Turbo restarted. The files are looked at, and read,
// without the global lock. A pair that can't be loaded (a new chain whose key hasn't come yet), or that is no longer
// there, leaves the certificate in use, and one is put in use only if nothing changed the site's certificate meanwhile.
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
				// Not kept as the stamp of files that were read: they are read again at every look until they can be
				// loaded, as what makes them readable (the owner or the permissions of a key copied by a renewal
				// hook) changes neither their date nor their size. Warned once for each state of the files: the
				// stamp unloadableStampMark alone is of a certificate kept by a reload, which warned already
				// (keepCertificatesInUseLocked).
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

// diskLook is what the disk said, looked at before taking the global lock, about the paths the validators look
// at (the sites directory of M, the certificates of C and S, the executables of the preprocessors): under the
// lock they take it from here, so a slow or network disk doesn't stop every request while a reload or a panel
// action holds the lock. What wasn't looked at beforehand is looked at then.
type diskLook struct {
	stats        map[string]lookedStat
	certificates map[string]lookedCertificate // By site folder
	made         map[string]error             // Folders made before taking the lock (makeDir)
	away         string                       // Why Certbot isn't started, if the disk of the sites isn't there (sitesDirProblem)
	expiries     map[string]lookedExpiry      // Expiry dates of certificate files, read before taking the lock
	// Files that the lock's holder decided to delete: they are removed once the lock is released (removeDeferred). If
	// one can't be, undo puts back, with the lock, what the holder changed, and failure is the answer.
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

// missing reports whether a path looked at isn't a folder (it doesn't exist, or can't be looked at).
func (look *diskLook) missing(path string) bool {
	looked, done := look.stats[path]
	return !done || looked.err != nil || !looked.info.IsDir()
}

// makeDir makes a folder, and its parents, before taking the lock. Callers don't hold the global lock.
func (look *diskLook) makeDir(path string, mode os.FileMode) {
	if _, done := look.made[path]; !done {
		look.made[path] = siteDirMake(path, mode)
	}
}

// expiry reads the expiry date of a certificate file before taking the lock. Callers don't hold the global lock.
func (look *diskLook) expiry(path string) {
	if _, done := look.expiries[path]; !done {
		expiry, err := certificateExpiry(path)
		look.expiries[path] = lookedExpiry{expiry, err}
	}
}

// removeDeferred removes the files that the lock's holder decided to delete, once the lock is released, and reports
// the answer if they can't be (deleteTogether: none is then, and undo has already run).
// lockedCheckLooking and withDiskLook call it when they release the lock: no caller of theirs has to remember.
// Callers don't hold the global lock.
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

// deleteTogether deletes files that are of no use apart, a certificate and its key: every one, or none, and then it
// returns why. They are moved aside first, next to their place, and deleted once all have been; if one can't be moved or
// deleted (another program has it open, on Windows; it is a mount of its own, on Linux), they go back. Deleted one after
// the other, the certificate was gone when its key couldn't be deleted: the log said that nothing changed, and at the next
// start there was no HTTPS. One already gone counts as deleted. What is left aside if Turbo is stopped meanwhile is
// deleted at the next start, as any ".tmp" of a certificate (cleanInterruptedWork).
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

// certificate looks at a site folder's certificate files and, if both are there, loads them. Callers don't hold the
// global lock.
func (look *diskLook) certificate(siteDir string) {
	if _, done := look.certificates[siteDir]; done {
		return
	}
	for _, path := range []string{siteDir + certFileName, siteDir + keyFileName} {
		look.stat(path)
		if err := look.stats[path].err; err != nil { // Not there, as in the sites without one: there is nothing to read
			look.certificates[siteDir] = lookedCertificate{err: err}
			return
		}
	}
	cert, err := certificatePairLoad(siteDir+certFileName, siteDir+keyFileName)
	look.certificates[siteDir] = lookedCertificate{&cert, err}
}

// siteFiles looks at the certificate files of a site folder, and loads them if withCertificate.
func (look *diskLook) siteFiles(siteDir string, withCertificate bool) {
	look.stat(siteDir + certFileName)
	look.stat(siteDir + keyFileName)
	if withCertificate {
		look.certificate(siteDir)
	}
}

// siteFolders looks at the folder of a site and at its public folder (@), with the names that the check of its
// existence (siteExistenceCheckers) gives them.
func (look *diskLook) siteFolders(baseDir string, domain string, subdomain string) {
	folder := baseDir + siteFolder(domain, subdomain)
	look.stat(strings.TrimSuffix(folder, "/"))
	look.stat(folder + publicDirName)
}

// siteSection looks at what a site's section of turbo.config has the validators look at: its certificate, for "C" and
// for HTTPS, and the executables of its preprocessors.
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

// diskStat is os.Stat for the validators: what the look of the lock's holder says, if it looked at the path.
// Callers hold the global lock.
func diskStat(path string) (os.FileInfo, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.stats[path]; done {
			return looked.info, looked.err
		}
	}
	return siteDirStat(path)
}

// diskCertificate loads a site folder's certificate files, or takes them from the look of the lock's holder.
// Callers hold the global lock.
func diskCertificate(siteDir string) (*tls.Certificate, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.certificates[siteDir]; done {
			return looked.cert, looked.err
		}
	}
	cert, err := certificatePairLoad(siteDir+certFileName, siteDir+keyFileName)
	return &cert, err
}

// diskAway is why Certbot isn't to be started now, or "", as the look of the lock's holder found it. Callers hold the
// global lock.
func diskAway() string {
	if lookedDisk == nil {
		return ""
	}
	return lookedDisk.away
}

// diskMakeDir makes a folder, and its parents, or takes what the look of the lock's holder did. Callers hold the
// global lock.
func diskMakeDir(path string, mode os.FileMode) error {
	if lookedDisk != nil {
		if err, done := lookedDisk.made[path]; done {
			return err
		}
		// There already, as the look saw: making it again would look at the disk with the lock held
		if looked, done := lookedDisk.stats[path]; done && looked.err == nil && looked.info.IsDir() {
			return nil
		}
	}
	return siteDirMake(path, mode)
}

// diskCertificateExpiry reads the expiry date of a certificate file, or takes it from the look of the lock's holder.
// Callers hold the global lock.
func diskCertificateExpiry(path string) (time.Time, error) {
	if lookedDisk != nil {
		if looked, done := lookedDisk.expiries[path]; done {
			return looked.expiry, looked.err
		}
	}
	return certificateExpiry(path)
}

// removeFiles deletes files for the holder of the global lock, all or none (deleteTogether): with a look, once the lock
// is released (by lockedCheckLooking or withDiskLook, with removeDeferred), and if they can't be, undo puts back what the
// holder changed, and failure is the answer;
// without one, at once, and the error is returned before anything changes. Files already gone count as removed.
// Callers hold the global lock.
func removeFiles(failure string, undo func(), paths ...string) error {
	if lookedDisk != nil {
		lookedDisk.removals = append(lookedDisk.removals, paths...)
		lookedDisk.failure, lookedDisk.undo = failure, undo
		return nil
	}
	return deleteTogether(paths...)
}

// withDiskLook runs f holding the global lock, with look for the validators it calls. What they decided to delete,
// if anything (none of its callers deletes today), is removed once the lock is released.
func withDiskLook(look *diskLook, f func()) {
	withGlobalLock(func() {
		lookedDisk = look
		defer func() { lookedDisk = nil }()
		f()
	})
	look.removeDeferred()
}

// siteFolder is the folder of a site or subdomain in the sites directory, as the validators of C and S name it.
func siteFolder(domain string, subdomain string) string {
	if subdomain != "" {
		return changeWildcards(domain) + "/" + changeWildcards(subdomain) + "/"
	}
	return changeWildcards(domain) + "/"
}

// certificateRenewBefore is how long before a certificate expires, at most, that Turbo renews it (certificateDueAt),
// certificateWarnBefore how long before, at most, that the log says that one in use expires and isn't being renewed
// (certificateExpiresSoon), and certbotFilesMaxAge how old the files in Certbot's archive may be to be taken as the
// certificate it just issued.
const (
	certificateRenewBefore = 30 * 24 * time.Hour
	certificateWarnBefore  = 14 * 24 * time.Hour
	certbotFilesMaxAge     = 60 * time.Hour
)

// certificateDueAt is when a certificate is due for its renewal: when it has certificateRenewBefore left or, if that is
// less, a third of its life (half, in one of less than ten days), as Let's Encrypt recommends and Certbot does. With 30
// days for all, one of 45 was renewed two weeks after it was issued, and one of less than 30, in every daily pass.
func certificateDueAt(leaf *x509.Certificate) time.Time {
	life := max(0, leaf.NotAfter.Sub(leaf.NotBefore)) // Below 0 in one that never was valid
	left := life / 3
	if life < 10*24*time.Hour {
		left = life / 2
	}
	return leaf.NotAfter.Add(-min(certificateRenewBefore, left))
}

// renewCertificates asks Certbot, one site at a time, to renew the certificates issued by Turbo (the site has
// an e-mail and a folder in turbo.certificates) that are due (certificateDueAt), and writes in the log the ones that
// can't be read, which are never due, and those in use that expire without being renewed (warnCertificatesEnding). It
// runs at the start and daily.
func renewCertificates() {
	type renewal struct{ siteKey, certDir, siteDir, lineageDir string }
	var candidates, due []renewal
	renewing := make(map[string]bool) // The keys of the attempts of this pass (startCertbot)
	var certificatesDir, panelDir string
	var epoch uint64
	panelCandidate := false
	// The sites with an e-mail, with the folders of the sites directory that the lock shows with them (certSitesEpoch):
	// with the directory read before, a setM in between gave an attempt of the new directory the folders of the one
	// left. The disk is looked at after, without the lock.
	withReadLock(func() {
		base := sitesDir.Get()
		epoch = certSitesEpoch
		certificatesDir, panelDir = base+putSlash(certificatesDirName), base+panelCertDirName+"/"
		for domain := range sitesMap {
			for subdomain := range sitesMap[domain] {
				siteKey, siteDir := domain, base+changeWildcards(domain)+"/"
				lineageDir := ""
				if subdomain != "" {
					siteKey = subdomain + "." + domain
					siteDir += changeWildcards(subdomain) + "/"
					lineageDir = certificatesDir + changeWildcards(domain) + "/archive/" + siteKey
				}
				if settingsOf(siteKey).email != "" {
					candidates = append(candidates, renewal{siteKey, certificatesDir + changeWildcards(siteKey), siteDir, lineageDir}) // certDir as in the "C" validator
				}
			}
		}
		panelCandidate = panelCertEmail != "" && len(panelOwnHosts()) > 0
	})
	for _, site := range candidates {
		// Issued by Turbo: its own folder, or (subdomains issued before each site had one) its lineage in the
		// folder of the domain, which gets a folder of its own before an attempt of the domain empties that one
		// (keepSubdomainLineages)
		if !dirExists(site.certDir) && (site.lineageDir == "" || !dirExists(site.lineageDir)) {
			continue
		}
		switch leaf, err := certificateInFile(site.siteDir + certFileName); {
		case err == nil && !time.Now().Before(certificateDueAt(leaf)):
			due = append(due, site)
			renewing[site.siteKey] = true
		case err != nil && !os.IsNotExist(err): // Not there, it was deleted: there is nothing to renew
			slog.Warn("The certificate of a site can't be read, so it isn't renewed: put it right, or create it again", "site", site.siteKey, "error", err)
		}
	}
	if panelCandidate && dirExists(certificatesDir+panelCertDirName) {
		switch leaf, err := certificateInFile(panelDir + certFileName); {
		case err == nil && !time.Now().Before(certificateDueAt(leaf)):
			renewing[panelCertDirName] = true
		case err != nil && !os.IsNotExist(err):
			slog.Warn("The panel's certificate can't be read, so it isn't renewed: put it right, or create it again", "error", err)
		}
	}
	warnCertificatesEnding(renewing)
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

// warnCertificatesEnding writes in the log the certificates in use that have expired, and those that expire soon
// (certificateExpiresSoon) and aren't in renewing, the keys of the attempts of this pass, whose failure is written as it
// comes (certificateNotIssued): one put by hand, or of a site whose e-mail was removed, expired without a word. One
// whose names are all served with another certificate (publishCertificates) isn't in use.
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

// certificateExpiresSoon reports whether a certificate is so near its end that whoever renews it should have done it:
// it has less than certificateWarnBefore left, or than a quarter of its life if that is less, as one of a few days is
// renewed later.
func certificateExpiresSoon(leaf *x509.Certificate, now time.Time) bool {
	return leaf.NotAfter.Sub(now) < min(certificateWarnBefore, leaf.NotAfter.Sub(leaf.NotBefore)/4)
}

// expiryAttributes say in the log when a certificate expires, and the whole days left until then (below 0 once it has).
func expiryAttributes(expiry time.Time) []any {
	return []any{"expires", expiry.UTC().Format(time.RFC3339), "daysLeft", int(math.Floor(time.Until(expiry).Hours() / 24))}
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

// certificateExpiry returns when the first certificate of a PEM file expires.
func certificateExpiry(path string) (time.Time, error) {
	leaf, err := certificateInFile(path)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter, nil
}

// servingSite returns the key of the site that serves hostname, as resolveRequest and serve find it (aliases and
// wildcards included), or "" if no site does. Callers hold the global lock.
func servingSite(hostname string) string {
	valid, wildcardDomain, subdomain, domain := host(hostname)
	fullHost := domain
	if subdomain != "" {
		fullHost = subdomain + "." + domain
	}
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

// hostWithoutPort returns the host of a request without its port.
func hostWithoutPort(request *customNetHttp.Request) string {
	if hostname, _, err := net.SplitHostPort(request.Host); err == nil {
		return hostname
	}
	return request.Host
}

// httpsRedirect sends an HTTP request to HTTPS, on the host it asked for, when the site has HTTPS on and a
// certificate covers that host. An alias without a certificate keeps being served by HTTP under its own name.
// Callers hold the global read lock.
func httpsRedirect(siteKey string, responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	if !httpsEnabled(siteKey) || !httpsListening.Load() { // Never to an HTTPS that isn't open
		return false // Before reading the Host: most sites served by HTTP have no HTTPS to go to
	}
	hostname := hostWithoutPort(request)
	if certificateFor(hostname) == nil {
		return false
	}
	customNetHttp.Redirect(responseWriter, request, "https://"+hostname+httpsPortSuffix()+request.RequestURI, 301)
	return true
}

// The panel's own certificate: the e-mail (saved as "PCE") and the DNS adapter ("PCA") that Certbot uses for it,
// and the result of the last attempt (true, false or why it failed). Guarded by globalMutex.
var (
	panelCertEmail   string
	panelCertAdapter string
	panelCertStatus  interface{} = false
)

// loadPanelCertSettings takes PCE and PCA from "." of turbo.config; one that can't be used is dropped with a
// warning.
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

// panelCertSettingsJSON is PCE and PCA for "." of turbo.config and, for the panel (withStatus), "PCC": true with a
// certificate in use that isn't due for its renewal and that its files still give, "WAIT" while Certbot issues it, or
// else false. With one that had expired it was true too, and the panel offered to delete it, never to create it again.
// Callers hold the global lock.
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

// panelOwnHosts returns, sorted, the host names in PA (not the IP addresses): those a certificate can cover.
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

// panelCertificateAction is cfgPC: a="1" issues with Certbot a certificate for the hosts of PA, which goes to
// turbo.panel/, and a="0" deletes it; z sets the e-mail first and y, if sent (setAdapter), the DNS adapter, where
// an empty one goes back to webroot. While Certbot runs, and when another certificate is being issued, it
// answers WAIT (202). The error of the last attempt is answered once. Callers hold the global lock.
func panelCertificateAction(action string, email string, adapter string, setAdapter bool) (bool, string) {
	if action != "0" && action != "1" {
		return false, "Invalid value"
	}
	// Both checked before either is kept: an e-mail was saved by a request that was then refused for its adapter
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
		panelCertAdapter = adapter
	}
	panelDir := sitesDir.Get() + panelCertDirName + "/"
	if action == "0" && (certbotBusyWith(panelCertDirName) || certPending[panelCertDirName]) {
		return false, certificateBeingIssued
	}
	if action == "0" {
		// Files that can't be looked at (permissions, an I/O error) are there to be deleted, and the deletion says why it
		// can't be done: the answer was that there were none, and the certificate was taken out of use
		_, certErr := diskStat(panelDir + certFileName)
		_, keyErr := diskStat(panelDir + keyFileName)
		if os.IsNotExist(certErr) && os.IsNotExist(keyErr) {
			panelCertStatus = false
			panelCertificate, panelCertificateStamp = nil, ""
			publishCertificates()
			return false, "No panel certificate"
		}
		// Removed once the lock is released (removeFiles). One that couldn't be was counted as removed if the other
		// was, and the certificate was taken out of use anyway: now it stays, and the answer says so.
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
	certificatesDir := sitesDir.Get() + putSlash(certificatesDirName)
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

// panelCertificateCovers reports whether the panel's certificate covers every one of hosts. Callers hold the
// global lock.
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

// panelACMEChallenge serves, on a host of PA, the ACME challenges that Certbot leaves in turbo.panel/webroot/
// while it issues the panel's certificate: only /.well-known/acme-challenge/<token>, only regular files, opened
// through os.Root. Nothing else of turbo.panel/ is served. One that is there and can't be read gets 503, and the log says
// why (contentUnreadable): Certbot's own error was the 404 of the challenge. It reports whether it answered.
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
	folder := sitesDir.Get() + panelCertDirName + "/" + acmeWebrootDirName + challengePrefix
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

// certificateBeingIssued is the answer to deleting a certificate while Certbot issues or renews it, or waits to: its
// files would be installed afterwards, or the certificate put in use without them.
const certificateBeingIssued = "The certificate is being issued or renewed: delete it once Certbot is done"

// acmeToken is an ACME http-01 token: base64url (RFC 8555).
var acmeToken = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// certbotJob is what a Certbot attempt needs: the names to cover, the e-mail, the DNS adapter or else the webroot
// folder, Certbot's own folder (emptied first) and the folder where fullchain.pem and privkey.pem end up. site is
// true for a site's attempt, whose folder may hold the lineages of its subdomains (keepSubdomainLineages).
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
		if settings.email == "" { // Removed while it waited for its turn, which stops the renewal (cfgE): Certbot ran with an empty one
			slog.Warn("Certificate issuance interrupted: the site's e-mail was removed", "site", domain)
			return certbotJob{}, false
		}
		return certbotJob{names: []string{domain}, email: settings.email, adapter: settings.adapter, webroot: siteDir + publicDirName, certDir: certDir, destDir: siteDir, site: true}, true
	}, func(status interface{}) {
		if settings, siteFound := siteSSLConfig[domain]; siteFound {
			settings.certificate = certificateStateAfter(status, siteDir)
		}
		if status != true {
			certificateNotIssued("Certificate not issued", status, siteDir, "site", domain)
			return
		}
		if httpsEnabled(domain) { // A renewed certificate replaces the one in use, without restarting
			if err := loadSiteCertificate(domain, siteDir); err != nil {
				slog.Error("Can't load the certificate", "site", domain, "error", err)
			}
		}
		slog.Info("Certificate issued", "site", domain)
	})
}

// obtainPanelCertificate starts a Certbot attempt for the hosts of PA, whose certificate goes to turbo.panel/.
// Callers hold the global lock.
func obtainPanelCertificate(certDir string, panelDir string) {
	startCertbot(panelCertDirName, func() (certbotJob, bool) {
		hosts := panelOwnHosts()
		if len(hosts) == 0 {
			panelCertStatus = "PA no longer has hosts of its own for the panel"
			slog.Warn("Panel certificate issuance interrupted: PA no longer has hosts of its own for the panel")
			return certbotJob{}, false
		}
		if panelCertEmail == "" { // PCE was removed from turbo.config while it waited for its turn: as in obtainCertificate
			slog.Warn("Panel certificate issuance interrupted: its e-mail was removed")
			return certbotJob{}, false
		}
		return certbotJob{names: hosts, email: panelCertEmail, adapter: panelCertAdapter, webroot: panelDir + acmeWebrootDirName, certDir: certDir, destDir: panelDir}, true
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

// certificateStateAfter is the state that an attempt of Certbot leaves (status, as finish of startCertbot gets it) for
// the certificate of dir: why it failed or, with the new one in place, until when it counts. One that doesn't count even
// then, as where the clock is months ahead, is answered as an error: the panel asks for a certificate every 5 s until it
// has an answer, and each time another one would have been issued, up to the limit of Let's Encrypt. Callers hold the
// global lock, with a look at the certificate.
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

// certificateNotIssued writes in the log (message) that an attempt of Certbot for the certificate of dir failed, why
// (status, as finish of startCertbot gets it), and when the one there expires, if there is one. It was written nowhere: a
// renewal could fail every day for the month that it has, and it was known once the certificate had expired. An attempt
// that Turbo cancels because it stops hasn't failed. Callers hold the global lock, with a look at the certificate.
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

// startCertbot starts a Certbot attempt for key (a site, or the panel) if none is running. prepare reads, with
// the lock, what the attempt needs (false: it is no longer wanted), and finish records the result, also with the
// lock: true, or why it failed. While another key's attempt runs, there is a single retry after certRetryDelay,
// whose delay doesn't grow. The attempt and its retry belong to the sites directory in use (certSitesEpoch): the
// folders they were given are its own, and after setM neither applies anything. Nothing starts while Turbo stops
// (certbotStopping), and the attempt in progress is cancelled then. Callers hold the global lock.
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
			// Cancelled when Turbo stops; a certificate it puts in place is put whole, as installCertificate doesn't look at
			// the context
			status := runCertbot(timeoutCtx, job)
			// Read before taking the lock: the files just installed, to put them in use or, after a failure, when the
			// certificate that stays there expires, for the log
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
		// While another attempt runs, looked at with the read lock: the write lock emptied the views of every site
		// (siteViews), for each key waiting, every certRetryDelay of a batch of renewals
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

// certbotBusyWith reports whether the attempt of Certbot in progress is that of key in the sites directory in use: one
// of the directory left (setM) applies nothing here, and took "Create SSL" for being processed (nothing was queued)
// and refused "Delete SSL". Callers hold the global lock.
func certbotBusyWith(key string) bool {
	return currentCertDomain == key && currentCertEpoch == certSitesEpoch
}

// stopCertbot keeps any attempt of Certbot from starting, and cancels the one in progress, when Turbo stops: a retry
// waiting could start Certbot during the wait of the requests, and nothing ended the one in progress. Without the
// global lock: shutdown doesn't wait for it.
func stopCertbot() {
	certbotStopping.Store(true)
	certbotContextMutex.Lock()
	certbotStop()
	certbotContextMutex.Unlock()
}

// waitCertbot waits, up to wait, for the attempt of Certbot in progress to end, with the certificate it may be
// putting in place (two renames: Turbo stopped between them left the new key with the old chain). An attempt is
// counted (certbotAttempts) from before it starts until after it has recorded its result; without the global lock.
func waitCertbot(wait time.Duration) {
	for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if certbotAttempts.Load() == 0 {
			return
		}
	}
	slog.Warn("Certbot didn't end in time while Turbo stops: it isn't waited for any more")
}

// certbotStopWait is how long shutdown waits for the attempt of Certbot that stopCertbot cancelled: it is killed, with
// whatever it started, and its output is waited for certbotWaitDelay at most.
func certbotStopWait() time.Duration { return certbotWaitDelay + 5*time.Second }

// certbotTimeLimit is how long a Certbot attempt may take, and certbotDNSTimeLimit how long with a DNS adapter,
// which waits for its records to propagate: with the 3 minutes of the others, an issuance for several hosts could
// run out of time before Let's Encrypt saw them. Variables so that tests can shorten them.
var (
	certbotTimeLimit    = 3 * time.Minute
	certbotDNSTimeLimit = 10 * time.Minute
)

// certbotTimeLimitFor is how long the Certbot attempt of job may take.
func certbotTimeLimitFor(job certbotJob) time.Duration {
	if job.adapter != "" {
		return certbotDNSTimeLimit
	}
	return certbotTimeLimit
}

// certbotWaitDelay is how long the output of Certbot is waited for once it has ended, or been killed: something it
// started that keeps it open (left running when Certbot ended by itself, or outside its process group) held the
// attempt, and with it every later one, until Turbo was restarted. A variable so that tests can shorten it.
var certbotWaitDelay = 10 * time.Second

// certbotCommand is Certbot with args, ended with ctx and with certbotWaitDelay, and with Turbo's environment
// without its own variables (certbotEnvironment). It is run by customNetHttp.TurboCombinedOutput, which ends whatever it
// started with it: a hook, or Certbot itself where certbot is a script that starts it, went on when it was killed.
func certbotCommand(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "certbot", args...) // #nosec G204 -- fixed program; arguments checked by runCertbot (hostOk, parsePanelAccess, certbotEmailProblem, validCertbotAdapter)
	cmd.WaitDelay = certbotWaitDelay
	cmd.Env = certbotEnvironment()
	return cmd
}

// certbotEnvironment is Turbo's environment without the variables of Turbo (TURBO_*, in any case, as Windows
// doesn't tell them apart): TURBO_PASSWORD is the panel's password, and Certbot and its hooks, which may run
// programs of a DNS provider's plugin, don't need any of them.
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

// keepSubdomainLineages gives a folder of its own, next to certDir, to each subdomain of site whose certificate Turbo
// issued in certDir, the Certbot folder of site (v2.3, before each site had its own), before an attempt of site empties
// it: renewCertificates renews a subdomain that Turbo issued, known by its folder or by its lineage there, and once that
// attempt took the lineage, the subdomain was renewed no more. renewCertificates gave it its folder at its pass, and an
// issuance of site by hand before the pass (after the start, or after setM) still took the lineage. Without the lock.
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

// certbotFailure is why a run of Certbot that ended with err failed: what Certbot wrote, or that it wrote nothing, and
// whether its time (limit) ran out. It is the answer of the panel and what the log says: one whose time ran out before
// it wrote anything gave an empty one.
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

// certificateFolderProblem is what keeps new certificate files from being put in dir, the folder of a site or the
// panel's, or nil: a file of more bytes than a long chain has is written there, next to their place, and removed.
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

// runCertbot runs Certbot for job and moves the new certificate to job.destDir. It returns true, or why it
// failed (Certbot's output when Certbot fails), never an empty text.
func runCertbot(timeoutCtx context.Context, job certbotJob) interface{} {
	limit := certbotTimeLimitFor(job)
	if output, err := customNetHttp.TurboCombinedOutput(certbotCommand(timeoutCtx, "--version")); err != nil {
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return "Certbot is not installed"
		case len(output) == 0 && timeoutCtx.Err() == nil: // It didn't even start: the Python of its folder is gone…
			return "Certbot can't be run: " + err.Error()
		}
		return "Certbot can't be run: " + certbotFailure(timeoutCtx, limit, output, err) // As the one of snap, under the reference unit of systemd
	}
	// Before asking for a certificate: that its files can't be written was found out once it was issued, it was thrown
	// away, and each daily renewal issued another one, up to Let's Encrypt's limit of certificates for the same names.
	if err := certificateFolderProblem(job.destDir); err != nil {
		return "The certificate wasn't asked for, as its files can't be written in their folder: " + err.Error()
	}
	if job.site {
		keepSubdomainLineages(job.certDir, job.names[0])
	}
	// The certificate of an earlier attempt goes (the new one is found below by its date), but not the ACME account
	// (accounts/): with a new account on each attempt, Let's Encrypt, which allows 10 new accounts per IP every 3
	// hours, refused the next sites issued in a row.
	for _, previous := range []string{"archive", "live", "renewal"} {
		if err := os.RemoveAll(job.certDir + "/" + previous); err != nil {
			return "Error emptying the previous certificate directory: " + err.Error()
		}
	}
	// Nor one for each site: Certbot's folder of each site gets the account of its e-mail that another site's Certbot
	// made (R2-03), and Let's Encrypt still refused the tenth new site issued within 3 hours.
	shared := acmeAccountsDir(job.email)
	copyACMEAccounts(shared, job.certDir+"/accounts/")
	// Names checked by hostOk (sites) or parsePanelAccess (PA), the e-mail by certbotEmailProblem and the
	// adapter by validCertbotAdapter.
	args := []string{"certonly"}
	for _, name := range job.names {
		args = append(args, "-d", name)
	}
	if job.adapter != "" { // For wildcards, or --dns-route53
		args = append(args, "--"+job.adapter)
	} else {
		args = append(args, "--webroot", "--webroot-path", job.webroot)
	}
	args = append(args,
		"-n", // Not interactive
		"--agree-tos",
		"-m", job.email, // Email for expiring notifications
		"--no-eff-email",
		"--config-dir", job.certDir,
		"--work-dir", job.certDir+"/work",
		"--logs-dir", job.certDir+"/logs")
	cmd := certbotCommand(timeoutCtx, args...)
	cmdOutput, err := customNetHttp.TurboCombinedOutput(cmd)
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil && cmd.ProcessState.Success() {
		// Certbot ended well, and something it started (a hook) kept its output open: the certificate is there.
		// Discarding it, an issuance retried every day ran into Let's Encrypt's limit of duplicate certificates.
		slog.Warn("Certbot ended well, but something it started kept its output open: its certificate is used", "names", strings.Join(job.names, ","))
		err = nil
	}
	if err != nil {
		if acmeAccountRefused(string(cmdOutput)) {
			// Shared, an account the server no longer takes would be copied into every new site's folder, and their
			// issuances would fail until someone removed it by hand: it goes, with the site's, and the next attempt
			// makes a new one.
			slog.Warn("The ACME server refused Certbot's account: it is removed, and the next attempt makes a new one", "names", strings.Join(job.names, ","))
			os.RemoveAll(job.certDir + "/accounts")       // #nosec G104 -- best effort: Certbot's own error is the answer
			os.RemoveAll(strings.TrimSuffix(shared, "/")) // #nosec G104 -- as above
		}
		return certbotFailure(timeoutCtx, limit, cmdOutput, err)
	}
	copyACMEAccounts(job.certDir+"/accounts/", shared) // The account it made, for the next sites

	archiveDir := job.certDir + "/archive/"
	archiveEntries, err := os.ReadDir(archiveDir)
	if err != nil {
		return "Certificate directory unreadable when obtaining it: " + err.Error()
	}
	var fullchainPath string
	var privkeyPath string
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
					fullchainPath = entryDir + fileName
				case "priv":
					privkeyPath = entryDir + fileName
				}
			}
		}
		break // Because is only one dir
	}
	if fullchainPath == "" || privkeyPath == "" {
		return "Certificate files missing when obtaining it"
	}
	return installCertificate(fullchainPath, privkeyPath, job.destDir)
}

// renameFile is os.Rename, a variable so that tests can make one fail.
var renameFile = os.Rename

// moveFile moves a file with renameFile and, where a rename can't (the folder of the site is in another volume than
// Certbot's: a mount point, or a link to another disk), copies it there (written whole next to its place, 0600, and
// then renamed: writeFileAtomic) and removes the original. Every new certificate was lost there, each attempt issuing
// another one. The error is the copy's: that of the rename may be only that the volume is another one.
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

// installCertificate puts a new certificate, its chain and its key from Certbot's archive, in place of the
// fullchain.pem and privkey.pem of dir: next to them first (".new"), loaded as a pair, and then over them, the key
// first and the chain after it; if the chain can't follow, the previous key comes back. It was two renames, and when
// the second failed (an antivirus holding privkey.pem, on Windows), the folder kept the new chain with the old key,
// which no handshake can use. A stop of Turbo between those two (a power cut, a kill) leaves the new key with the old
// chain: the next start puts the new one, which is still next to them, in its place (finishInstallation). It returns
// true, or why it failed.
func installCertificate(chainPath string, keyPath string, dir string) interface{} {
	chain, key := dir+certFileName, dir+keyFileName
	newChain, newKey := chain+".new", key+".new"
	discard := func() {
		os.Remove(newChain) // #nosec G104 -- best effort: what failed is what the caller reports
		os.Remove(newKey)   // #nosec G104 -- as above
	}
	if err := moveFile(chainPath, newChain); err != nil {
		return "'Fullchain' can't be moved when obtaining it: " + err.Error()
	}
	if err := moveFile(keyPath, newKey); err != nil {
		discard()
		return "'Privkey' can't be moved when obtaining it: " + err.Error()
	}
	if _, err := tls.LoadX509KeyPair(newChain, newKey); err != nil {
		discard()
		return "The new certificate can't be loaded: " + err.Error()
	}
	// What Certbot has just written may be only in memory, and a power cut would leave it empty in the place of a good one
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
		} else { // The new key stays there, and so does its chain, next to it: it was deleted, and no other one matches
			slog.Error("A new certificate can't be put in place, nor its key taken back: the certificate files of the folder don't match until Turbo starts again, which finishes it, or it is issued again", "folder", dir, "error", backErr)
		}
		return "'Fullchain' can't be put in place when obtaining it: " + err.Error()
	}
	return true
}

// finishInstallation puts in place the new chain of dir where a stop of Turbo cut installCertificate between its two
// renames: the key there is already the new one, and its chain is still fullchain.pem.new. Nothing looked at it, and the
// site, or the panel, had no HTTPS from the next start until the certificate was issued again: by hand, or once the old
// chain was due, which may be months away. It reports whether it did, or why it couldn't. Anything else is left as it is:
// a certificate that can be loaded, and a chain that isn't the one of the key there. It is only for the start, with no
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

// acmeAccountRefused reports whether Certbot's output says that the ACME server refused its account (deactivated, or
// unknown to it).
func acmeAccountRefused(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "accountdoesnotexist") || strings.Contains(lower, "account is not valid") || strings.Contains(lower, "account has been deactivated")
}

// acmeAccountsDirName is the folder of the certificates directory where the ACME accounts that Certbot makes are
// kept, one folder per e-mail, for every site's Certbot folder (copyACMEAccounts). Site names have no "_".
const acmeAccountsDirName = "_acme-accounts"

// acmeAccountsDir is the folder of the ACME accounts of an e-mail (acmeAccountsDirName): each e-mail keeps its own,
// as Certbot registers it with the account.
func acmeAccountsDir(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(email)))
	return sitesDir.Get() + putSlash(certificatesDirName) + acmeAccountsDirName + "/" + hex.EncodeToString(sum[:8]) + "/"
}

// copyACMEAccounts copies the accounts of each ACME server of from (a Certbot "accounts" folder, or the shared one of
// an e-mail) that to doesn't have: the server's folder whole, only folders and regular files, private (0700, 0600),
// and put in place at once. Certbot uses an account it finds there instead of making one. What fails is logged, and
// Certbot makes one, as before.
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

// copyPrivateTree copies the folders and regular files of from to a new folder to, readable only by Turbo: symbolic
// links and anything else are left out.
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
