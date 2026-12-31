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

// The validators of what a site has: its settings section, rewrites, MIME types, headers, preprocessors, indexes and
// aliases, for turbo.config and the panel.

import (
	"log/slog"
	"mime"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"turbo/customNetHttp"
	"turbo/internal/expr"
)

// indexPosition reads the position of an index ("1" or 1); anything else goes last.
var indexPosition = func(value interface{}) int {
	if text, isValue := configNumberOrString(value); isValue {
		if number, err := strconv.Atoi(text); err == nil && number > 0 {
			return number
		}
	}
	return int(^uint(0) >> 1)
}

var subdomainContentCheckers = map[string]func(bool, interface{}, bool, ...string) (bool, string){
	"!": func(printErrors bool, configData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Settings of the site
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for configurations"
		}
		mapData, isMap := configData.(map[string]interface{})
		if !isMap {
			return false, "Invalid configuration data"
		}

		if isFromFile {
			for _, key := range sortedKeys(mapData) {
				if _, known := siteSSLSettingCheckers[key]; !known {
					slog.Warn("turbo.config site setting ignored: no setting of a site has that name", "site", siteKeys[0], "subdomain", siteKeys[1], "setting", key)
				}
			}
		}
		for _, setting := range siteSSLSettingOrder {
			if _, exists := mapData[setting]; !exists {
				continue
			}

			strVal, isValue := configNumberOrString(mapData[setting]) // A string or a JSON integer
			if !isValue {
				boolVal, isBool := mapData[setting].(bool)
				if isBool {
					isValue = true
					if boolVal {
						strVal = "1"
					} else {
						strVal = "0"
					}
				} else {
					intVal, isInt := mapData[setting].(int)
					if isInt {
						isValue = true
						strVal = strconv.Itoa(intVal)
					}
				}
			}

			if !isValue {
				if printErrors {
					return false, "Invalid configuration value"
				}
				slog.Warn("turbo.config site setting discarded: wrong type", "site", siteKeys[0], "subdomain", siteKeys[1], "setting", setting)
				continue
			}

			if applied, msg := siteSSLSettingCheckers[setting](isFromFile, strVal, siteKeys[0], siteKeys[1]); !applied {
				if printErrors {
					return false, msg
				}
				// No mistakes of the file: the state of the certificate (C), an empty e-mail or adapter, and R or W off
				// in a subdomain, as Turbo saves them
				redirectOffInSubdomain := (setting == "R" || setting == "W") && siteKeys[1] != "" && strVal == "0"
				if setting != "C" && strVal != "" && !redirectOffInSubdomain {
					slog.Warn("turbo.config site setting discarded", "site", siteKeys[0], "subdomain", siteKeys[1], "setting", setting, "value", strVal, "reason", msg)
				}
			}
		}
		return true, "Configurations processed"
	},
	"=": func(printErrors bool, rewriteData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Rewrites
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for rewrites"
		}
		mapData, isMap := rewriteData.(map[string]interface{})
		if !isMap {
			return false, "Invalid rewrites content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}

		for _, targetURI := range sortedKeys(mapData) {
			rawTarget := mapData[targetURI]
			strVal, isString := rawTarget.(string)
			if !isString {
				if printErrors {
					return false, "Invalid rewrite value"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, "the target is not a text")
				continue
			}

			if !isFromFile { // turbo.config keeps the values decoded
				targetURI = replaceURIChars(targetURI)
			}
			current, isExisting := sitesMap[siteKeys[0]][siteKeys[1]][targetURI]
			valueLen := len(targetURI)
			if valueLen < 1 || strings.Contains(targetURI, "//") || strings.Contains(targetURI, "..") || targetURI[0] != '/' {
				if printErrors {
					return false, "Invalid relative address"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, `the path it takes must start with "/", without "//" nor ".."`)
				continue
			}
			if valueLen > 128 {
				if printErrors {
					return false, "Relative address too long"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, "the path it takes is longer than 128 bytes")
				continue
			}
			if !isFromFile {
				strVal = replaceURIChars(strVal)
			}
			// A proxy is kept as a rewrite, after a P
			strVal, proxied := cutProxy(strVal)
			target, mark, noun := expr.RewriteTarget, "", "Rewrite"
			if proxied {
				target, mark, noun = expr.ProxyTarget, "P", "Proxy"
			}
			if source, isExpression := expressionSource(normalizedExpression(strVal)); isExpression {
				// Kept with the mode X. One of turbo.config that doesn't compile is kept too, and its paths answer 500
				// until it is fixed: dropped, they would be served as they were named. What it gives is checked as it
				// is placed (choose).
				program, err := compileExpression(target, "", source)
				if err != nil {
					if printErrors {
						return false, err.Error()
					}
					if !isFromFile {
						continue
					}
					slog.Warn("turbo.config rewrite whose expression doesn't compile: the paths it takes answer 500", "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI, "reason", err.Error())
				} else if !(isExisting && current == mark+"X"+source) { // Not again for one unchanged
					if program.LabelsBeforeOneLabel() {
						slog.Warn("Rewrite whose host is SUBDOMAIN and one label: under a wildcard subdomain, the visitor chooses the whole domain of the redirection. Write the rest of the host as a domain of the site", "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
					}
					if program.LabelsBeforeAnAliasName() {
						slog.Warn("Rewrite whose host is SUBDOMAIN and FIRST_DOMAIN or FIRST_SITE: these give nothing for a request that comes through no alias and no wildcard domain, and such a request answers 500", "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
					}
					if program.ValueMayJoinTexts() {
						slog.Warn(valueJoinsTextsWarning, "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
					}
				}
				if isExisting && current == mark+"X"+source {
					if printErrors {
						return false, noun + " unchanged"
					}
					continue
				}
				sitesMap[siteKeys[0]][siteKeys[1]][targetURI] = mark + "X" + source
				if printErrors {
					if !isExisting {
						return true, noun + " created"
					}
					return true, noun + " changed"
				}
				continue
			}
			valueLen = len(strVal)
			if valueLen < 1 || strings.Contains(strVal, "..") {
				if printErrors {
					return false, "Invalid rewrite"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, `the target is empty or has ".."`)
				continue
			}
			if proxied {
				if problem := proxyTargetProblem(strVal); problem != "" {
					if printErrors {
						return false, problem
					}
					discardedFromFile(isFromFile, "proxy", joinedSite(siteKeys[1], siteKeys[0]), targetURI, problem)
					continue
				}
			}
			schemeMode := "N"
			if lower := strings.ToLower(strVal); strings.HasPrefix(lower, "http://") { // The scheme in any case
				schemeMode = "H"
				strVal = strVal[7:]
			} else if strings.HasPrefix(lower, "https://") {
				schemeMode = "S"
				strVal = strVal[8:]
			}
			if schemeMode != "N" && (strVal == "" || strings.IndexByte(redirectHostStarters, strVal[0]) != -1) { // "https://" alone, or with "/" or "\" after it, would redirect anywhere
				if printErrors {
					return false, "The target needs a host"
				}
				if isFromFile {
					slog.Warn("Rewrite discarded: the target has no host", "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI)
				}
				continue
			}
			// A browser ends the host at a "\" too: "https://{SUBDOMAIN}.com\.example.com/" would go to a domain that
			// the client chooses
			if host := strVal; schemeMode != "N" {
				if end := strings.IndexAny(host, "/?#"); end != -1 {
					host = host[:end]
				}
				if strings.IndexByte(host, '\\') != -1 {
					if printErrors {
						return false, "The host of a redirection can't have a \\"
					}
					if isFromFile {
						slog.Warn("Rewrite discarded: the host of a redirection can't have a \\", "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI)
					}
					continue
				}
			}
			if problem := textTargetProblem(schemeMode + strVal); problem != "" { // Before unknownPlaceholder: {TURBO_CURRENT_DIR} is no keyword of a rewrite
				if printErrors {
					return false, problem
				}
				if isFromFile {
					slog.Warn("Rewrite discarded: "+problem, "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI)
				}
				continue
			}
			if unknown := unknownPlaceholder(strVal); unknown != "" {
				if printErrors {
					return false, "Unknown keyword: " + unknown
				}
				if isFromFile {
					slog.Warn("Rewrite discarded: unknown keyword", "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI, "keyword", unknown)
				}
				continue
			}
			if strings.Contains(strVal, "//") {
				if printErrors {
					return false, "Invalid rewrite"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, `the target has "//"`)
				continue
			}
			if schemeMode == "N" && strVal[0] != '/' {
				if printErrors {
					return false, "The rewrite must start with /, http:// or https://"
				}
				if isFromFile { // Older versions accepted it
					slog.Warn("Rewrite discarded: the target must start with /, http:// or https://", "site", siteKeys[0], "subdomain", siteKeys[1], "source", targetURI, "target", strVal)
				}
				continue
			}
			if valueLen > 512 {
				if printErrors {
					return false, "Rewrite too long"
				}
				discardedFromFile(isFromFile, "rewrite", joinedSite(siteKeys[1], siteKeys[0]), targetURI, "the target is longer than 512 bytes")
				continue
			}
			// Compared as it is kept: decoded, and with its scheme in a letter
			if isExisting && current == mark+schemeMode+strVal {
				if printErrors {
					return false, noun + " unchanged"
				}
				continue
			}
			if proxied && proxyOfOnePath(targetURI, strVal) {
				slog.Warn("Proxy whose target has a path without keywords: every request that it takes asks the backend for that path. To add what follows the source, end it with {REWRITE_COMPLEMENT}; to send the path as it comes, leave the host alone, without its final /", "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
			}
			if labelsBeforeOneLabel(schemeMode + strVal) {
				slog.Warn("Rewrite whose host is {SUBDOMAIN} and one label: under a wildcard subdomain, the visitor chooses the whole domain of the redirection. Write the rest of the host as a domain of the site", "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
			}
			if labelsBeforeAnAliasKeyword(schemeMode + strVal) {
				slog.Warn("Rewrite whose host is {SUBDOMAIN} and {FIRST_DOMAIN} or {FIRST_SITE}: these give nothing for a request that comes through no alias and no wildcard domain, and such a request answers 500", "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
			}
			if textTargetValueJoins(schemeMode + strVal) {
				slog.Warn(valueJoinsTextsWarning, "site", joinedSite(siteKeys[1], siteKeys[0]), "source", targetURI)
			}
			sitesMap[siteKeys[0]][siteKeys[1]][targetURI] = mark + schemeMode + strVal
			if printErrors {
				if !isExisting {
					return true, noun + " created"
				} else {
					return true, noun + " changed"
				}
			}
		}
		return true, "Rewrites processed"
	},
	"$": func(printErrors bool, mimeData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // MIME types
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for MIMEs"
		}
		entries, isMap := mimeData.(map[string]interface{})
		if !isMap {
			return false, "Invalid MIMEs content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}
		siteKeys[1] = joinedSite(siteKeys[1], siteKeys[0])

		if _, exists := mimeTypes[siteKeys[1]]; !exists {
			return false, "No MIMEs defined"
		}

		for _, writtenExt := range sortedKeys(entries) {
			rawMIME := entries[writtenExt]
			ext := strings.ToLower(writtenExt)
			// ".HTML" and "html" are the same extension
			if _, repeated := mimeTypes[siteKeys[1]][strings.TrimPrefix(ext, ".")]; isFromFile && repeated {
				slog.Warn("MIME repeated in turbo.config (with a dot or in other case): the first one is kept", "site", siteKeys[1], "extension", writtenExt)
				continue
			}
			mimeType, isString := rawMIME.(string)
			if !isString {
				if printErrors {
					return false, "Invalid MIME value"
				}
				discardedFromFile(isFromFile, "MIME type", siteKeys[1], writtenExt, "the type is not a text")
				continue
			}

			var existed bool
			if !isFromFile {
				mimeType = replaceURIChars(mimeType)
			}
			if current, exists := mimeTypes[siteKeys[1]][strings.TrimPrefix(ext, ".")]; exists {
				existed = true
				if current == mimeType {
					if printErrors {
						return false, "MIME unchanged"
					}
					continue
				}
			} else {
				existed = false
			}
			extLen := len(ext)
			if extLen > 12 {
				if printErrors {
					return false, "Extension too long"
				}
				discardedFromFile(isFromFile, "MIME type", siteKeys[1], writtenExt, "the extension is longer than 12 bytes")
				continue
			}
			if extLen > 0 && !extChars(ext) {
				if printErrors {
					return false, "Invalid extension"
				}
				discardedFromFile(isFromFile, "MIME type", siteKeys[1], writtenExt, `the extension is what follows the last dot of a name, with letters, digits and "-"`)
				continue
			}
			if extLen > 0 && ext[0] == '.' {
				ext = ext[1:]
			}
			if mimeLen := len(mimeType); mimeLen < 4 || mimeLen > 128 {
				if printErrors {
					return false, "MIME too long or too short"
				}
				discardedFromFile(isFromFile, "MIME type", siteKeys[1], writtenExt, "the type has less than 4 bytes or more than 128")
				continue
			}
			_, _, parseErr := mime.ParseMediaType(mimeType)
			if parseErr != nil {
				if printErrors {
					return false, "Invalid MIME"
				}
				discardedFromFile(isFromFile, "MIME type", siteKeys[1], writtenExt, "the type isn't a media type: "+parseErr.Error())
				continue
			}
			mimeTypes[siteKeys[1]][ext] = mimeType
			if printErrors {
				if !existed {
					return true, "MIME created"
				} else {
					return true, "MIME changed"
				}
			}
		}
		return true, "MIMEs processed"
	},
	".": func(printErrors bool, headerData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Headers
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for headers"
		}
		entries, isMap := headerData.(map[string]interface{})
		if !isMap {
			return false, "Invalid headers content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}
		siteKeys[1] = joinedSite(siteKeys[1], siteKeys[0])

		if _, exists := customHeaders[siteKeys[1]]; !exists {
			return false, "No headers defined"
		}

		for _, header := range sortedKeys(entries) {
			rawValue := entries[header]
			if isFromFile && headerSetCaseInsensitive(customHeaders[siteKeys[1]], header) {
				slog.Warn("Header repeated in turbo.config (in upper or lower case): the first one is kept", "site", siteKeys[1], "header", header)
				continue
			}
			value, isString := rawValue.(string)
			if !isString {
				if printErrors {
					return false, "Invalid header value"
				}
				discardedFromFile(isFromFile, "header", siteKeys[1], header, "the value is not a text")
				continue
			}

			var existed bool
			if !isFromFile {
				value = replaceURIChars(value)
			}
			value = normalizedExpression(value)
			if _, exists := customHeaders[siteKeys[1]][header]; exists {
				existed = true
				if customHeaders[siteKeys[1]][header] == value {
					if printErrors {
						return false, "Header unchanged"
					}
					continue
				}
			} else {
				existed = false
			}
			if !headerChars(header) {
				if printErrors {
					return false, "Invalid header"
				}
				discardedFromFile(isFromFile, "header", siteKeys[1], header, "the name has characters a header can't have")
				continue
			}
			if nameLen := len(header); nameLen < 1 || nameLen > maxHeaderKeyLength {
				if printErrors {
					return false, "Header too long or too short"
				}
				discardedFromFile(isFromFile, "header", siteKeys[1], header, "the name is empty or too long")
				continue
			}
			if source, isExpression := expressionSource(value); isExpression {
				// One of turbo.config that doesn't compile is kept, and the site answers 500 until it is fixed:
				// dropped, its pages would go out without a header that may protect them. What it gives is checked for
				// each request.
				if _, err := compileExpression(expr.HeaderValue, header, source); err != nil {
					if printErrors {
						return false, err.Error()
					}
					if !isFromFile {
						continue
					}
					slog.Warn("turbo.config header whose expression doesn't compile: what the site serves answers 500. A value that starts with = is an expression: a text that starts with it is written as one, between quotes", "site", siteKeys[1], "header", header, "reason", err.Error())
				}
			} else if valueLen := len(value); valueLen < 1 || valueLen > maxHeaderValueLength {
				if printErrors {
					return false, "Content too long or too short"
				}
				discardedFromFile(isFromFile, "header", siteKeys[1], header, "the value is empty or longer than "+strconv.Itoa(maxHeaderValueLength)+" bytes")
				continue
			}
			if reservedResponseHeaders[customNetHttp.CanonicalHeaderKey(header)] {
				if printErrors {
					return false, "Header reserved"
				}
				if isFromFile {
					slog.Warn("turbo.config header discarded: Header reserved, HTTP sets it", "site", siteKeys[1], "header", header)
				}
				continue
			}
			if !isFromFile { // The same header in other case is replaced: both would go out
				for existing := range customHeaders[siteKeys[1]] {
					if existing != header && strings.EqualFold(existing, header) {
						delete(customHeaders[siteKeys[1]], existing)
						existed = true
					}
				}
			}
			customHeaders[siteKeys[1]][header] = value
			if printErrors {
				if !existed {
					return true, "Header created"
				} else {
					return true, "Header changed"
				}
			}
		}
		return true, "Headers processed"
	},
	"?": func(printErrors bool, preprocessorData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Preprocessors
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for preprocessors"
		}
		entries, isMap := preprocessorData.(map[string]interface{})
		if !isMap {
			return false, "Invalid preprocessors content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}
		siteKeys[1] = joinedSite(siteKeys[1], siteKeys[0])

		if _, exists := preprocessors[siteKeys[1]]; !exists {
			return false, "No preprocessors defined"
		}

		defer closeIntendedExtensions(siteKeys[1]) // Once every entry is read: one that can be used wins
		for _, writtenExt := range sortedKeys(entries) {
			rawValue := entries[writtenExt]
			ext := strings.ToLower(writtenExt) // Looked up in lower case (ext): ".PHP" is also preprocessed
			site := siteKeys[1]
			if _, repeated := preprocessors[site][strings.TrimPrefix(ext, ".")]; repeated && isFromFile {
				slog.Warn("Preprocessor repeated in turbo.config (in upper or lower case): the first one is kept", "site", site, "extension", writtenExt)
				continue
			}
			// An entry of turbo.config that can't be used is kept, so that saving doesn't lose it, and the extension it
			// was meant for answers 500: the source of its files is never served
			keepFailing := func(value string, reason string) {
				if value == "" { // Empty, it would mean no preprocessor
					value = invalidPreprocessorMark
				}
				key := failingPreprocessorKey(ext)
				preprocessors[site][key] = value
				closed, closes := key, true // The extension whose files answer 500
				if !preprocessorKeyIsExtension(key) {
					closed = intendedExtension(key)
					closes = closed != ""
				}
				if !closes {
					slog.Warn("turbo.config preprocessor that can't be used, and whose key is no extension: it matches no file", "site", site, "entry", writtenExt, "reason", reason)
					return
				}
				slog.Warn("turbo.config preprocessor that can't be used: the files of its extension answer 500 until it is fixed", "site", site, "entry", writtenExt, "extension", closed, "reason", reason)
			}
			value, isString := rawValue.(string) // As sent: without character replacements (literalActions)
			if !isString {
				if printErrors {
					return false, "Invalid preprocessor value"
				}
				keepFailing(invalidPreprocessorMark, "the value is not a string")
				continue
			}
			if extLen := len(ext); extLen > 12 || extLen > 0 && !extChars(ext) {
				reason := "Invalid extension"
				dotInside := strings.IndexByte(strings.TrimPrefix(ext, "."), '.') != -1
				switch {
				case extLen > 12:
					reason = "Extension too long"
				case dotInside:
					reason = "Invalid extension: it is what follows the last dot of a name (php, not blade.php)"
				}
				if printErrors {
					return false, reason
				}
				keepFailing(invalidPreprocessorMark+value, reason)
				continue
			}
			ext = strings.TrimPrefix(ext, ".")

			var existed bool
			if current, exists := preprocessors[site][ext]; exists && current != closedExtensionMark { // Closed by another entry: this one opens it
				existed = true
				if current == value {
					if printErrors {
						return false, "Preprocessor unchanged"
					}
					continue
				}
			}
			executable, problem := preprocessorCommand(value)
			if problem != "" {
				if printErrors {
					return false, problem
				}
				keepFailing(value, problem)
				continue
			}
			if info, err := diskStat(executable); err != nil || info.IsDir() {
				if printErrors {
					if closedToTurbo(err) {
						return false, "Preprocessor not found. The user that Turbo runs as can't look at it" + orderToReach(executable)
					}
					if err != nil {
						return false, "Preprocessor not found"
					}
					return false, "Invalid preprocessor"
				}
				keepFailing(value, noProgram(executable, err))
				continue
			}

			preprocessors[site][ext] = value // As written: {TURBO_CURRENT_DIR} is replaced when it runs
			if printErrors {
				if !existed {
					return true, "Preprocessor added"
				} else {
					return true, "Preprocessor modified"
				}
			}
		}
		return true, "Preprocessors processed"
	},
	"-": func(printErrors bool, indexData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Indexes
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for indexes"
		}
		entries, isMap := indexData.(map[string]interface{})
		if !isMap {
			return false, "Invalid indexes content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}
		siteKeys[1] = joinedSite(siteKeys[1], siteKeys[0])

		if _, exists := indexFiles[siteKeys[1]]; !exists {
			return false, "No indexes defined"
		}

		// From turbo.config, each index comes with its position; from the panel, it goes last.
		names := sortedKeys(entries) // Those with the same position go by name
		sort.SliceStable(names, func(left, right int) bool {
			return indexPosition(entries[names[left]]) < indexPosition(entries[names[right]])
		})
		for _, name := range names {
			if !isFromFile {
				name = replaceURIChars(name)
			}
			length := len(name)
			if length < 1 || length > 48 {
				if printErrors {
					return false, "Index file too long or too short"
				}
				discardedFromFile(isFromFile, "index", siteKeys[1], name, "the name is empty or longer than 48 bytes")
				continue
			}
			// The rules of Windows on every system: there, "index.php." or "INDEX~1.PHT" would open another file than
			// the name says, without its preprocessor.
			if strings.IndexByte(name, '\\') != -1 || strings.IndexByte(name, '/') != -1 || strings.Contains(name, "..") || !textAllowed(name, false) || !pathSegmentAllowed(name, true) {
				if printErrors {
					return false, "Invalid index file"
				}
				if isFromFile {
					slog.Warn("turbo.config index discarded: name not allowed", "site", siteKeys[1], "index", name)
				}
				continue
			}
			if _, exists := indexFiles[siteKeys[1]][name]; exists && printErrors {
				// It keeps its place
				return false, "Index unchanged"
			}
			addIndex(siteKeys[1], name)
			if printErrors {
				return true, "Index assigned"
			}
		}
		return true, "Indexes processed"
	},
	"&": func(printErrors bool, aliasData interface{}, isFromFile bool, siteKeys ...string) (bool, string) { // Aliases
		if len(siteKeys) != 2 {
			return false, msgMissingData + " for aliases"
		}
		entries, isMap := aliasData.(map[string]interface{})
		if !isMap {
			return false, "Invalid aliases content"
		}

		if printErrors && !siteExists(siteKeys[0], siteKeys[1]) {
			return false, missingSiteMessage(siteKeys[1])
		}
		siteKeys[1] = joinedSite(siteKeys[1], siteKeys[0])

		for _, alias := range sortedKeys(entries) {
			if strings.IndexByte(alias, '*') != -1 {
				if printErrors {
					return false, "Wildcards not allowed"
				}
				discardedFromFile(isFromFile, "alias", siteKeys[1], alias, "an alias is a host, without wildcards")
				continue
			}
			validHost, hostMsg := hostOk(alias)
			if !validHost {
				if printErrors {
					return false, hostMsg
				}
				discardedFromFile(isFromFile, "alias", siteKeys[1], alias, "it isn't a host name in lower case ("+hostMsg+")")
				continue
			}
			if siteNamedAsIP(alias) { // Only the site * serves an IP address
				if printErrors {
					return false, "Only the site * serves an IP address: an alias " + alias + " would never be reached"
				}
				discardedFromFile(isFromFile, "alias", siteKeys[1], alias, "only the site * serves an IP address")
				continue
			}
			if hostServedBySite(alias) { // The alias would hide the site (aliases go first)
				if printErrors {
					return false, "The alias is a site's host"
				}
				// dropAliasesOfSites discards the aliases of the sites that come after
				slog.Warn("Alias discarded: its host is a site's", "alias", alias, "site", siteKeys[1])
				continue
			}
			if target, assigned := domainAliases[alias]; assigned {
				if target == siteKeys[1] && printErrors {
					return false, "Alias unchanged"
				}
				if printErrors {
					return false, "Alias already assigned"
				}
				if isFromFile && target != siteKeys[1] {
					slog.Warn("Alias of two sites: the first one is kept", "alias", alias, "site", target, "discarded", siteKeys[1])
				}
				continue
			}
			domainAliases[alias] = siteKeys[1]
			if printErrors {
				return true, "Alias assigned"
			}
		}
		return true, "Aliases processed"
	},
}

// subdomainContentDeleters delete an entry of a subdomain ("", the site itself) that exists: the del<…> actions of the
// panel. Callers hold the global lock.
var subdomainContentDeleters = map[string]func(entry string, domain string, subdomain string) (bool, string){
	"=": func(source string, domain string, subdomain string) (bool, string) {
		noun := "Rewrite"
		if source = replaceURIChars(source); isProxy(sitesMap[domain][subdomain][source]) {
			noun = "Proxy"
		}
		return deleteEntry(sitesMap[domain][subdomain], source, noun)
	},
	"$": func(extension string, domain string, subdomain string) (bool, string) {
		return deleteEntry(mimeTypes[joinedSite(subdomain, domain)], strings.TrimPrefix(strings.ToLower(extension), "."), "MIME")
	},
	".": func(header string, domain string, subdomain string) (bool, string) {
		headers, deleted := customHeaders[joinedSite(subdomain, domain)], false
		for existing := range headers { // In any case, as they are added
			if strings.EqualFold(existing, header) {
				delete(headers, existing)
				deleted = true
			}
		}
		if !deleted {
			return false, "Header not found"
		}
		return true, "Header deleted"
	},
	"?": func(extension string, domain string, subdomain string) (bool, string) {
		siteKey := joinedSite(subdomain, domain)
		extension = strings.ToLower(extension)
		if _, asKept := preprocessors[siteKey][extension]; !asKept { // One that can't be used may be kept with its dot
			extension = strings.TrimPrefix(extension, ".")
		}
		if preprocessors[siteKey][extension] == closedExtensionMark { // Closed by another entry: that one has to be deleted
			return false, "Preprocessor not found"
		}
		defer closeIntendedExtensions(siteKey) // Opens again what the deleted entry closed
		return deleteEntry(preprocessors[siteKey], extension, "Preprocessor")
	},
	"-": func(name string, domain string, subdomain string) (bool, string) {
		return deleteEntry(indexFiles[joinedSite(subdomain, domain)], replaceURIChars(name), "Index")
	},
	"&": func(alias string, domain string, subdomain string) (bool, string) {
		if owner, exists := domainAliases[alias]; exists && owner != joinedSite(subdomain, domain) {
			return false, "Alias of another site"
		}
		return deleteEntry(domainAliases, alias, "Alias")
	},
}

// deleteEntry deletes a key of a list of a site, called name in its message.
func deleteEntry[Value any](list map[string]Value, key string, name string) (bool, string) {
	if _, exists := list[key]; !exists {
		return false, name + " not found"
	}
	delete(list, key)
	return true, name + " deleted"
}

// unknownPlaceholder returns the first "{NAME}" of a rewrite target that isn't a placeholder, or "".
func unknownPlaceholder(target string) string {
	for {
		openBraceIdx := strings.IndexByte(target, '{')
		if openBraceIdx == -1 {
			return ""
		}
		closeBraceIdx := strings.IndexByte(target[openBraceIdx:], '}')
		if closeBraceIdx == -1 {
			return ""
		}
		placeholder := target[openBraceIdx : openBraceIdx+closeBraceIdx+1]
		if _, known := shortcutWordReplacers[placeholder[1:len(placeholder)-1]]; !known {
			return placeholder
		}
		target = target[openBraceIdx+closeBraceIdx+1:]
	}
}

// reservedResponseHeaders are the headers that HTTP sets for the connection and the length of a body, by canonical
// name: a site could cut a response with them, or join it with the next one. For CGIs, see cgiHopByHopHeaders.
var reservedResponseHeaders = map[string]bool{"Content-Length": true, "Transfer-Encoding": true, "Connection": true, "Keep-Alive": true, "Proxy-Connection": true, "Te": true, "Trailer": true, "Upgrade": true}

func headerSetCaseInsensitive(headers map[string]string, name string) bool {
	for header := range headers {
		if strings.EqualFold(header, name) {
			return true
		}
	}
	return false
}

// discardedFromFile logs an entry of turbo.config, or of a site that comes back, that is dropped because it can't be
// used: it may be a rewrite or a header that protected something. For the panel (isFromFile false), the action answers
// the reason.
func discardedFromFile(isFromFile bool, list string, site string, entry string, reason string) {
	if !isFromFile {
		return
	}
	if len(entry) > 128 {
		entry = entry[:128] + "…"
	}
	slog.Warn("turbo.config entry discarded: "+reason, "list", list, "site", site, "entry", entry)
}

// invalidPreprocessorMark starts the value of a preprocessor of turbo.config with a wrong extension or type, followed
// by the value as written, for saving. No written value can have a NUL.
const invalidPreprocessorMark = "\x00"

// closedExtensionMark is the value of an extension that only an entry that can't be used was meant for: its files
// answer 500. It isn't saved (createSubdomainData), as it comes from that entry each time the site is read.
const closedExtensionMark = invalidPreprocessorMark + invalidPreprocessorMark

// intendedExtension is the extension that the key of a preprocessor that can't be used was meant for, or "": what
// follows its last dot, without anything but letters and digits at its ends ("php ", "*.PHP" and "blade.php" are php).
func intendedExtension(written string) string {
	edges := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }
	ext := strings.TrimFunc(strings.ToLower(written), edges)
	if dot := strings.LastIndexByte(ext, '.'); dot != -1 {
		ext = strings.TrimFunc(ext[dot+1:], edges)
	}
	if len(ext) > 12 || !extChars(ext) {
		return ""
	}
	return ext
}

// preprocessorKeyIsExtension reports whether the key of a preprocessor, as kept, is an extension that files have. The
// empty one is that of the files without an extension.
func preprocessorKeyIsExtension(key string) bool {
	return key == "" || len(key) <= 12 && key[0] != '.' && extChars(key)
}

// failingPreprocessorKey is the key under which an entry that can't be used is kept: ext without its first dot, but "."
// alone stays, as the empty key would close the files without an extension.
func failingPreprocessorKey(ext string) string {
	if key := strings.TrimPrefix(ext, "."); key != "" || ext == "" {
		return key
	}
	return ext
}

// closeIntendedExtensions marks, among the preprocessors of site, the extensions that only entries that can't be used
// were meant for (closedExtensionMark), and takes the mark from those that no entry closes any more. Callers hold the
// global lock.
func closeIntendedExtensions(site string) {
	entries := preprocessors[site]
	closing := map[string]bool{}
	for key, value := range entries {
		if value == closedExtensionMark {
			delete(entries, key)
		} else if !preprocessorKeyIsExtension(key) {
			if intended := intendedExtension(key); intended != "" {
				closing[intended] = true
			}
		}
	}
	for intended := range closing {
		if _, kept := entries[intended]; !kept {
			entries[intended] = closedExtensionMark
		}
	}
}

// preprocessorCommand returns the executable that a preprocessor value ("[<mode>>]<path>", as written) runs, or why it
// can't run.
func preprocessorCommand(value string) (executable string, problem string) {
	_, executable, problem = preprocessorParts(value)
	return executable, problem
}

// preprocessorParts returns the mode and the executable of a preprocessor value, or why it can't run. The mode is "cgi"
// by default, and {TURBO_CURRENT_DIR} is replaced in the path, whose limit of 128 bytes is for the path as written.
func preprocessorParts(value string) (mode preprocessorMode, executable string, problem string) {
	if value == closedExtensionMark {
		return nil, "", "an entry of turbo.config meant for this extension can't be used"
	}
	if strings.HasPrefix(value, invalidPreprocessorMark) {
		return nil, "", "invalid turbo.config entry"
	}
	name, path, hasMode := strings.Cut(value, ">")
	if !hasMode {
		name, path = "cgi", value
	}
	if pathLen := len(path); pathLen < 1 || pathLen > 128 {
		return nil, "", "Preprocessor path too long or too short"
	}
	if mode = preprocessorModes[strings.ToLower(name)]; mode == nil {
		return nil, "", "Invalid preprocessor protocol."
	}
	placeholder := "{" + currentDirPlaceholder + "}"
	if !strings.Contains(path, placeholder) {
		return mode, path, "" // Spares most requests to a CGI asking for the working directory
	}
	return mode, strings.Replace(path, placeholder, currentDir(), 1), ""
}
