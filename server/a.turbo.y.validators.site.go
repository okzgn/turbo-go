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

// The validators of the settings of a site (its "!", cfg<KEY> in the API).

import (
	"log/slog"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// msgAnyHostSiteHasNoWWW refuses R and W for the site *: "www." before an IP address is no host.
const msgAnyHostSiteHasNoWWW = "The site * serves any host, IP addresses included: it has no www to redirect"

// siteSSLSettingOrder is the order of the settings of "!": with R and W both at 1, R is applied and W refused.
var siteSSLSettingOrder = []string{"M", "S", "C", "R", "W", "E", "A", "Z", "D"}

var validCertbotAdapter = regexp.MustCompile(`^dns-[a-z0-9-]{2,30}$`) // A DNS plugin of Certbot, passed as --<adapter>

var siteSSLSettingCheckers = map[string]func(bool, ...string) (bool, string){
	"M": setSiteMode,
	"E": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for E"
		}
		// turbo.config keeps it URL-encoded, with a "+" as "%2B" (createSiteSettingsList). One written by hand stays a
		// "+", as no e-mail has a space.
		if fromFile {
			email, err := url.PathUnescape(args[0])
			if err != nil {
				return false, "Invalid e-mail value"
			}
			args[0] = email
		}
		if args[0] != "" {
			if problem := certbotEmailProblem(args[0]); problem != "" {
				return false, problem
			}
		}

		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}
		if args[2] != "" {
			args[2] += "." + args[1]
		} else {
			args[2] = args[1]
		}

		if _, exists := siteSSLConfig[args[2]]; !exists {
			return false, "No configuration defined"
		}
		// An empty one removes it: the certificate stays, and is no longer renewed (renewCertificates,
		// obtainCertificate)
		if args[0] == "" {
			if siteSSLConfig[args[2]].email == "" {
				return false, "E-mail unchanged"
			}
			siteSSLConfig[args[2]].email = ""
			return true, "E-mail removed"
		}
		siteSSLConfig[args[2]].email = args[0]
		return true, "E-mail saved"
	},
	"A": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for A"
		}

		// turbo.config keeps it URL-encoded (createSiteSettingsList)
		adapter := args[0]
		if fromFile {
			decoded, err := url.QueryUnescape(adapter)
			if err != nil {
				return false, "Invalid adapter: dns-<provider> is accepted"
			}
			adapter = decoded
		}
		if adapter != "" && !validCertbotAdapter.MatchString(adapter) { // Empty: webroot
			return false, "Invalid adapter: dns-<provider> is accepted"
		}
		args[0] = adapter

		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}
		domain, subdomain := args[1], args[2]
		if args[2] != "" {
			args[2] += "." + args[1]
		} else {
			args[2] = args[1]
		}

		if _, exists := siteSSLConfig[args[2]]; !exists {
			return false, "No configuration defined"
		}

		wasAuto := siteIsAuto(domain, subdomain)
		siteSSLConfig[args[2]].adapter = args[0]
		if !fromFile && !wasAuto && siteIsAuto(domain, subdomain) { // It was manual for its adapter: it goes on so, and Certbot with it
			siteSSLConfig[args[2]].mode = modeManual
		}
		return true, "Adapter saved"
	},
	"C": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 6 { // The sixth, of "Delete SSL": "1" also takes the certificate out of use
			return false, msgMissingData + " for C"
		}

		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}

		siteKey := joinedSite(args[2], args[1])
		siteDir := sitesDir.Get() + siteFolder(args[1], args[2])

		if _, exists := siteSSLConfig[siteKey]; !exists {
			return false, "No configuration defined"
		}
		stopUsing := false
		if argCount == 6 {
			switch args[5] {
			case "", "0":
			case "1":
				stopUsing = true
			default:
				return false, "Invalid value for x: 0 or 1"
			}
		}
		if argCount >= 5 {
			// Both are checked before either is saved
			if args[3] != "" {
				if problem := certbotEmailProblem(args[3]); problem != "" {
					return false, problem
				}
			}
			if args[4] != "" && !validCertbotAdapter.MatchString(args[4]) {
				return false, "Invalid adapter: dns-<provider> is accepted"
			}
			if args[3] != "" {
				siteSSLConfig[siteKey].email = args[3]
			}
			if args[4] != "" {
				siteSSLConfig[siteKey].adapter = args[4]
			}
		}

		anyFile := false // One that can't be looked at (permissions, an I/O error) counts as there: its deletion says why
		for _, name := range []string{certFileName, keyFileName} {
			if fileInfo, err := diskStat(siteDir + name); err == nil && !fileInfo.IsDir() || err != nil && !os.IsNotExist(err) {
				anyFile = true
			}
		}

		// "Delete SSL", also of a certificate that no longer counts (certificateStateIn) or with only one file left.
		// The one in use stays until another is installed or Turbo restarts, so that replacing it doesn't leave the
		// site without HTTPS, unless stopUsing: the site then has no HTTPS, nor redirection to it. Without files,
		// stopUsing takes out of use the one that an earlier deletion left.
		_, inUse := siteCertificates[siteKey]
		// Certbot would bring its files back, or put it in use without them
		if !fromFile && args[0] == "0" && (certbotBusyWith(siteKey) || certPending[siteKey]) {
			return false, certificateBeingIssued
		}
		if !fromFile && args[0] == "0" && (anyFile || (stopUsing && inUse)) {
			// The files go once the global lock is released (removeFiles): if they can't, undo puts back what changes
			// here
			previousState, previousCertificate := siteSSLConfig[siteKey].certificate, siteCertificates[siteKey]
			undo := func() {
				if settings, kept := siteSSLConfig[siteKey]; kept {
					settings.certificate = previousState
				}
				if _, replaced := siteCertificates[siteKey]; previousCertificate != nil && !replaced {
					setSiteCertificate(siteKey, previousCertificate)
				}
			}
			if removeFiles("Error deleting the SSL files", undo, siteDir+certFileName, siteDir+keyFileName) != nil {
				return false, "Error deleting the SSL files"
			}
			siteSSLConfig[siteKey].certificate = certificateState{}
			if stopUsing && inUse {
				setSiteCertificate(siteKey, nil)
				slog.Info("The certificate of a site was deleted and is no longer in use: the site has no HTTPS until another one is installed", "site", siteKey)
				if !anyFile {
					return true, "SSL certificate no longer in use"
				}
				return true, "SSL certificate deleted, and no longer in use"
			}
			return true, "SSL certificate deleted"
		}

		var inPlace certificateState // What its files give now
		if fromFile || args[0] != "0" {
			inPlace = certificateStateIn(diskCertificate(siteDir))
		}

		// An error of the last attempt waits there for the next "Create SSL"
		state := siteSSLConfig[siteKey].certificate
		if fromFile || args[0] == "1" || !state.failed {
			siteSSLConfig[siteKey].certificate = inPlace
		}

		// Answered once, also if the previous certificate is still there: it may be the error of a renewal
		if !fromFile && args[0] == "1" && state.failed {
			return false, state.failure
		}

		if inPlace.current() {
			return true, "SSL certificate active"
		}

		// Certbot only runs when the administrator asks for it (a=1). A certificate that is due or expired stays in use
		// until the new one is in place.
		if fromFile || args[0] != "1" {
			return false, "No certificate"
		}

		if siteSSLConfig[siteKey].email == "" {
			return false, "E-mail required to create the certificate"
		}
		if certbotBusyWith(siteKey) {
			return false, certificateWait("Please wait, certificate being processed")
		}
		if away := diskAway(); away != "" {
			return false, away
		}

		certificatesDir := certificatesFolder()
		fileInfo, statErr := diskStat(certificatesDir)
		if statErr != nil || !fileInfo.IsDir() {
			slog.Info("Creating the certificates directory", "directory", certificatesDir)
			if diskMakeDir(certificatesDir, 0700) != nil {
				return false, "Error creating the certificates directory"
			}
		}
		certDir := certificatesDir + changeWildcards(siteKey) // One Certbot folder per site

		obtainCertificate(siteKey, certDir, siteDir)

		if !certbotBusyWith(siteKey) {
			return false, certificateWait("Please wait, certificate busy on " + currentCertDomain)
		}
		return false, certificateWait("Please wait, certificate in process")
	},
	"S": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for S"
		}
		// The action needs the current password when a is "0", so the panel sends 0 or 1 exactly. turbo.config takes
		// any integer: older versions saved there the index of a certificate.
		if !fromFile && args[0] != "0" && args[0] != "1" {
			return false, "Invalid value: 0 or 1"
		}
		value, err := strconv.Atoi(args[0])
		if err != nil {
			return false, "Invalid value"
		}

		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}
		configKey := joinedSite(args[2], args[1])

		if _, exists := siteSSLConfig[configKey]; !exists {
			return false, "No configuration defined"
		}

		if value != 0 {
			if _, exists := siteCertificates[configKey]; exists {
				return false, "HTTPS redirect already enabled"
			}
			if loadSiteCertificate(configKey, sitesDir.Get()+siteFolder(args[1], args[2])) != nil {
				if siteIsAuto(args[1], args[2]) { // Its certificate comes by itself: until then, nothing is redirected (httpsRedirect)
					if siteSSLConfig[configKey].https && !fromFile {
						return false, "HTTPS redirect already enabled"
					}
					siteSSLConfig[configKey].https = true
					return true, "HTTPS redirect enabled"
				}
				if !fromFile && autoCovers(configKey) { // The one that it had in the automatic mode
					if siteSSLConfig[configKey].https {
						return false, "HTTPS redirect already enabled"
					}
					siteSSLConfig[configKey].https = true
					publishCertificates()
					return true, "HTTPS redirect enabled"
				}
				if !fromFile {
					return false, "SSL certificates invalid or missing"
				}
				// From turbo.config, HTTPS stays on until its files can be loaded: turned off, the next save would
				// write "S": 0 for good. Meanwhile nothing is redirected to HTTPS (httpsRedirect), and
				// loadPendingCertificates tries every 30 s.
				siteSSLConfig[configKey].https = true
				if certificatesBeforeApply[configKey] == nil { // Else the one in use stays, and keepCertificatesInUseLocked says so
					slog.Warn("HTTPS is on, but the site's certificate can't be loaded: it is tried again every 30 s", "site", configKey)
				}
				return true, "HTTPS redirect enabled, certificate pending"
			}
			siteSSLConfig[configKey].https = true
			if servers[0] != nil && !httpsListening.Load() {
				safeServerStart(servers[0], tlsConfig) // Opens httpsAddr (:443)
			}

			slog.Info("HTTPS enabled", "site", configKey)
			return true, "HTTPS redirect enabled"
		}

		setSiteCertificate(configKey, nil)
		siteSSLConfig[configKey].https = false
		return true, "HTTPS redirect disabled"
	},
	"R": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for R"
		}
		if args[2] != "" { // It applies to www.<site>
			return false, "Only set at the site's root (empty d): it redirects www.<site> to <site>"
		}
		if args[0] != "0" && args[0] != "1" {
			return false, "Invalid value"
		}
		if !siteExists(args[1], "") {
			return false, "Site not found"
		}
		siteKey := args[1]
		if _, exists := siteSSLConfig[siteKey]; !exists {
			return false, "No configuration defined"
		}
		if args[0] == "0" {
			if settings := siteSSLConfig[siteKey]; settings.wwwToRoot && !fromFile { // www.<site> is its own while it is redirected (hostExist)
				if problem := panelHostProblem("that redirection", func() { settings.wwwToRoot = false }, func() { settings.wwwToRoot = true }); problem != "" {
					return false, problem
				}
			}
			siteSSLConfig[siteKey].wwwToRoot = false
			return true, "Redirect to root disabled"
		}
		if siteSSLConfig[siteKey].rootToWWW {
			return false, "Redirect to www enabled"
		}
		if siteKey == "*" {
			return false, msgAnyHostSiteHasNoWWW
		}
		siteSSLConfig[siteKey].wwwToRoot = true
		return true, "Redirect to root enabled"
	},
	"W": func(fromFile bool, args ...string) (bool, string) {
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for W"
		}
		if args[2] != "" { // It applies to <site>
			return false, "Only set at the site's root (empty d): it redirects <site> to www.<site>"
		}
		if args[0] != "0" && args[0] != "1" {
			return false, "Invalid value"
		}
		if !siteExists(args[1], "") {
			return false, "Site not found"
		}
		siteKey := args[1]
		if _, exists := siteSSLConfig[siteKey]; !exists {
			return false, "No configuration defined"
		}
		if args[0] == "0" {
			siteSSLConfig[siteKey].rootToWWW = false
			return true, "Redirect to WWW disabled"
		}
		if siteSSLConfig[siteKey].wwwToRoot {
			return false, "Redirect to root enabled"
		}
		if siteKey == "*" {
			return false, msgAnyHostSiteHasNoWWW
		}
		siteSSLConfig[siteKey].rootToWWW = true
		return true, "Redirect to WWW enabled"
	},
	"Z": func(fromFile bool, args ...string) (bool, string) { // Precompressed files
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for Z"
		}
		if args[0] != "0" && args[0] != "1" {
			return false, "Invalid value"
		}
		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}
		siteKey := joinedSite(args[2], args[1])
		if _, exists := siteSSLConfig[siteKey]; !exists {
			return false, "No configuration defined"
		}
		if siteSSLConfig[siteKey].precompressed = args[0] == "1"; args[0] == "1" {
			return true, "Precompressed files enabled"
		}
		return true, "Precompressed files disabled"
	},
	"D": func(fromFile bool, args ...string) (bool, string) { // The folders in which the scripts of the site can write
		argCount := len(args)
		if argCount < 3 || argCount > 5 {
			return false, msgMissingData + " for D"
		}
		if fromFile { // As createSiteSettingsList writes it
			folders, err := url.QueryUnescape(args[0])
			if err != nil {
				return false, "Invalid value"
			}
			args[0] = folders
		}
		writable, valid := cleanWritable(args[0])
		if !valid {
			return false, "Invalid folder: they are paths inside " + publicDirName + ", separated by commas, or /"
		}
		if !siteExists(args[1], args[2]) {
			return false, missingSiteMessage(args[2])
		}
		siteKey := joinedSite(args[2], args[1])
		if _, exists := siteSSLConfig[siteKey]; !exists {
			return false, "No configuration defined"
		}
		if !fromFile {
			public := sitesDir.Get() + siteFolder(args[1], args[2]) + publicDirName + "/"
			for _, folder := range writableFolders(writable) {
				if folder == wholePublicFolder {
					continue
				}
				if info, err := diskStat(public + folder); err != nil || !info.IsDir() {
					return false, "Folder not found: " + folder
				}
			}
		}
		siteSSLConfig[siteKey].writable = writable
		return true, "Writable folders saved"
	},
}

// certbotEmailProblem says why an e-mail can't be given to Certbot, or "". It is stricter than the standard: it takes
// no "--" nor a leading "-", as it goes in Certbot's arguments.
func certbotEmailProblem(email string) string {
	local, domain, found := strings.Cut(email, "@")
	if !found || local == "" || strings.IndexByte(domain, '@') != -1 || strings.IndexByte(domain, '.') == -1 || !textAllowed(email, false) ||
		strings.ContainsAny(email, "# ") || strings.Contains(email, "--") || email[0] == '-' {
		return "Invalid e-mail value"
	}
	if len(email) < 5 || len(email) > 40 {
		return "Invalid e-mail length"
	}
	return ""
}
