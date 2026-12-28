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
	"crypto/tls"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"turbo/customNetHttp"
	"unicode"
)

// Answers that the code compares by these names. The API gives them as they are.
const (
	msgValueUnchanged       = "Value unchanged"           // Already the one in use: not reset to its default
	msgSitesDirUnchanged    = "Sites directory unchanged" // "M", the same
	msgFixedReplacement     = "Fixed replacement"         // One that can't be changed: no mistake of turbo.config
	msgExpiredDate          = "Expired UNIX date"         // A denial that has ended: no mistake of turbo.config
	msgDeniedIPUnchanged    = "Denied IP unchanged"       // Entries of a list of turbo.config that repeat what is in use
	msgResponseUnchanged    = "Response unchanged"
	msgReplacementUnchanged = "Replacement unchanged"
	certificateWaitStatus   = `"status":"WAIT"` // In the answer of a certificate action while Certbot works
)

// joinedSite is the key of a subdomain of a site in the maps of the sites: "www.example.com", or the site itself for its
// root ("").
func joinedSite(subdomain string, domain string) string {
	if subdomain != "" {
		return subdomain + "." + domain
	}
	return domain
}

func missingSiteMessage(subdomain string) string {
	if subdomain != "" {
		return "Subdomain not found"
	}
	return "Site not found"
}

// listEntryUnchanged reports whether adding an entry to a list ("_", "@", "#") answered that it was there already.
func listEntryUnchanged(answer string) bool {
	return answer == msgDeniedIPUnchanged || answer == msgResponseUnchanged || answer == msgReplacementUnchanged
}

// certificateWait is the answer of a certificate action while Certbot works: JSON, sent to the panel with 202.
func certificateWait(text string) string {
	return `{"message":"` + text + `",` + certificateWaitStatus + `}`
}

func isCertificateWait(answer string) bool {
	return strings.Contains(answer, certificateWaitStatus)
}

var (
	currentDirPlaceholder = "TURBO_CURRENT_DIR"
	rawConfigMap          map[string]map[string]interface{}

	// Variables so that tests can make them slow, or fail
	siteDirStat         = os.Stat
	siteFileRemove      = os.Remove
	siteDirMake         = makeSiteFolder
	certificateFileRead = os.ReadFile
	certificatePairLoad = tls.LoadX509KeyPair

	adminDeleteHandlers = map[string]func(string) (bool, string){
		"@": func(ip string) (bool, string) {
			ip = ipAddr(strings.TrimSpace(ip)) // As it was saved: canonical
			if _, exists := deniedIPsInUse()[ip]; !exists {
				return false, "IP not found"
			}
			setDeniedIPs(func(list map[string]int64) { delete(list, ip) })
			return true, "Denied IP removed"
		},
		"#": func(httpCode string) (bool, string) {
			code, err := strconv.Atoi(httpCode)
			if err != nil {
				return false, "Invalid HTTP code"
			}
			var exists bool
			if _, exists = (*httpResponses.Load())[code]; !exists {
				return false, "Response not found"
			}
			if _, exists = fixedHTTPResponses[code]; exists {
				return false, "Fixed response"
			}
			setHTTPResponses(func(responses map[int]string) { delete(responses, code) })
			return true, "HTTP code response removed"
		},
		"_": func(char string) (bool, string) { // The character as sent: delCharsReplace is one of the literalActions
			var exists bool
			if _, exists = charReplacements[char]; !exists {
				return false, "Replacement not found"
			}
			if _, exists = fixedCharReplacements[char]; exists {
				return false, msgFixedReplacement
			}
			delete(charReplacements, char)
			return true, "Character replacement removed"
		},
	}

	adminAddHandlers = map[string]func(string, string) (bool, string){
		"@": func(ip string, unixDate string) (bool, string) {
			ip = strings.TrimSpace(ip)
			parsedIP := net.ParseIP(ip)
			if parsedIP == nil || parsedIP.IsUnspecified() {
				return false, "Invalid IP"
			}
			if parsedIP.IsLoopback() {
				return false, "Loopback IP"
			}
			address := ipAddr(ip)
			// An IPv6 denial covers its /64 (deniedNetworks): one of ::/64 would deny ::1, which health checks, local
			// proxies and SSH tunnels use
			if limiterKey(address) == limiterKey("::1") {
				return false, "Loopback IP: its /64 holds ::1"
			}
			dateText := strings.TrimSpace(unixDate)
			parsedUnix, parseErr := strconv.ParseInt(dateText, 10, 64)
			if parseErr != nil {
				return false, "Invalid UNIX date"
			}
			existingUnix, exists := deniedIPsInUse()[address] // Also while a turbo.config is applied
			if parsedUnix == 0 || time.Now().Unix() > parsedUnix {
				if exists {
					setDeniedIPs(func(list map[string]int64) { delete(list, address) })
					return true, "Denied IP removed"
				}
				return false, msgExpiredDate
			}
			isModified, answer := true, "Denied IP added"
			if exists && existingUnix == parsedUnix { // Compared as numbers: "05" is 5
				isModified, answer = false, msgDeniedIPUnchanged
			} else if exists {
				answer = "Denied IP modified"
			}
			setDeniedIPs(func(list map[string]int64) { list[address] = parsedUnix })
			return isModified, answer
		},
		"#": func(httpCode string, response string) (bool, string) {
			value := response
			codeInt, parseErr := strconv.Atoi(httpCode)
			if parseErr != nil {
				return false, "Invalid HTTP code"
			}
			if (codeInt < 400 || codeInt > 599) && codeInt != 0 {
				return false, "HTTP code out of range"
			}
			value = strings.TrimSpace(value)
			length := len(value)
			if length < 1 || length > 2048 {
				return false, "Response too short or too long"
			}
			current, exists := httpResponsesInUse()[codeInt] // Also while a turbo.config is applied
			if exists && current == value {
				return false, msgResponseUnchanged
			}
			setHTTPResponses(func(responses map[int]string) { responses[codeInt] = value })
			return true, "Response saved"
		},
		"_": func(char string, replacement string) (bool, string) { // replacement is the token that stands for char
			if char != " " {
				char = strings.TrimSpace(char)
			}
			if fixedCharReplacements[char] { // After the trim: " ;" is the fixed ";"
				return false, msgFixedReplacement
			}
			if length := len(char); length < 1 {
				return false, "No character"
			} else if length > 4 {
				return false, "Too many characters"
			}
			replacement = strings.TrimSpace(replacement)
			if length := len(replacement); length < 2 || length > 16 {
				return false, "Replacement too short or too long"
			}
			if problem := replacementTokenProblem(char, replacement); problem != "" {
				return false, problem
			}
			if current, exists := charReplacements[char]; exists && current == replacement {
				return false, msgReplacementUnchanged
			}
			charReplacements[char] = replacement
			return true, "Character replacement saved"
		},
	}

	// shortcutWordReplacers gives the value of each placeholder of a rewrite target, for a request served by site whose
	// clean path (requestPath) matched the rewrite key rewriteMatch. shortcutWordsChecked encodes the values for where
	// they go.
	shortcutWordReplacers = map[string]func(request *customNetHttp.Request, site siteMatch, rewriteMatch string, requestPath string) string{
		"WILDCARD_SITE": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string {
			return joinedSite(site.siteSubdomain, site.siteDomain)
		},
		"WILDCARD_DOMAIN":    func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string { return site.siteDomain },
		"WILDCARD_SUBDOMAIN": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string { return site.siteSubdomain },
		"DOMAIN": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string {
			return site.servedName(site.domain)
		},
		"SUBDOMAIN": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string {
			if strings.IndexByte(site.subdomain, '*') != -1 { // Through an alias of a wildcard subdomain, no labels take its place
				return ""
			}
			return site.subdomain
		},
		"SITE": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string {
			return site.servedName(joinedSite(site.subdomain, site.domain))
		},
		"FIRST_DOMAIN":    func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string { return site.firstDomain },
		"FIRST_SUBDOMAIN": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string { return site.firstSubdomain },
		"FIRST_SITE": func(_ *customNetHttp.Request, site siteMatch, _ string, _ string) string {
			return joinedSite(site.firstSubdomain, site.firstDomain)
		},
		"FIRST_REQUEST": func(_ *customNetHttp.Request, _ siteMatch, _ string, requestPath string) string { return requestPath },
		"FIRST_QUERY": func(request *customNetHttp.Request, _ siteMatch, _ string, _ string) string {
			_, query, _ := strings.Cut(request.RequestURI, "?")
			return query
		},
		"DIR": func(_ *customNetHttp.Request, _ siteMatch, _ string, requestPath string) string {
			if requestDir := dir(requestPath); requestDir != "/" {
				return requestDir
			}
			return ""
		},
		"FILE": func(_ *customNetHttp.Request, _ siteMatch, _ string, requestPath string) string {
			if requestPath != "" && requestPath[len(requestPath)-1] != '/' {
				return serverFuncBase(requestPath)
			}
			return ""
		},
		"EXT": func(_ *customNetHttp.Request, _ siteMatch, _ string, requestPath string) string {
			return ext(requestPath)
		},
		"REWRITE": func(_ *customNetHttp.Request, _ siteMatch, rewriteMatch string, _ string) string { return rewriteMatch },
		"REWRITE_COMPLEMENT": func(request *customNetHttp.Request, _ siteMatch, rewriteMatch string, requestPath string) string {
			// What follows the key in the decoded, clean path it matched, and the query
			complement := ""
			if length := matchedPrefixLength(requestPath, rewriteMatch); length < len(requestPath) {
				complement = requestPath[length:]
			}
			if queryStart := strings.IndexByte(request.RequestURI, '?'); queryStart != -1 {
				complement += request.RequestURI[queryStart:]
			}
			return complement
		},
	}
)

// matchedPrefixLength is how many bytes of the request path the rewrite key matched. What matched may be written
// otherwise and be longer or shorter than the key ("/%E2%84%AAilo/", with a kelvin sign, for "/kilo/"): it is then the
// whole path or, for the key of a folder, up to the same "/", as no other character is taken for one. For a folder
// named without its final "/" it is more than the path has.
func matchedPrefixLength(path string, key string) int {
	if strings.HasPrefix(path, key) || len(path) < len(key) && key == path+"/" {
		return len(key)
	}
	if !strings.HasSuffix(key, "/") {
		return len(path)
	}
	folders := strings.Count(key, "/")
	for i := 0; i < len(path); i++ {
		if path[i] == '/' {
			if folders--; folders == 0 {
				return i + 1
			}
		}
	}
	return len(path) + 1 // The path with a final "/": nothing follows
}

// replacementTokenProblem says why token can't stand for char, or "": a token can't have a replaced character, contain
// another token or be inside one, and char can't be inside another token. Otherwise undoing the replacements would
// depend on their order, or change a text typed on purpose. Callers hold the global lock.
func replacementTokenProblem(char string, token string) string {
	// A URL carries letters and digits as they are, and a token for one could turn a site's name into another
	if strings.IndexFunc(char, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) != -1 {
		return "Letters and digits are never replaced"
	}
	if strings.Contains(token, char) {
		return "Replacement with its own character"
	}
	others := make([]string, 0, len(charReplacements))
	for other := range charReplacements {
		others = append(others, other)
	}
	sort.Strings(others)
	for _, other := range others {
		if other == char {
			continue
		}
		otherToken := charReplacements[other]
		switch {
		case strings.Contains(token, other):
			return "Replacement with a replaced character (" + other + ")"
		case strings.Contains(token, otherToken) || strings.Contains(otherToken, token):
			return "Replacement that overlaps with that of " + other + " (" + otherToken + ")"
		case strings.Contains(otherToken, char):
			return "Character present in the replacement of " + other + " (" + otherToken + ")"
		}
	}
	return ""
}
