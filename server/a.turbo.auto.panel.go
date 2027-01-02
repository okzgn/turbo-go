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

// The settings of the automatic certificates in turbo.config, and what the panel asks and is told of them.

import (
	"cmp"
	"encoding/json"
	"log/slog"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

// webHomeName is, in the data folder of Windows, the home folder of the web process's account.
const webHomeName = "web"

// autoStopWait is how long Turbo waits for the automatic certificates when it stops.
const autoStopWait = 2 * time.Second

// validMode reports whether a value of CM, M or PCM is a mode.
func validMode(mode string) bool { return mode == modeAuto || mode == modeManual }

// loadAutoSettings takes CM, CE, CT and PCM from "." of turbo.config, without those that can't be used. It runs before
// the sites: the HTTPS of each ("S") depends on its mode.
func loadAutoSettings(settings map[string]interface{}) {
	autoGlobalMode, autoEmail, autoTerms, autoPanelMode = modeAuto, "", false, ""
	if value, present := settings["CM"]; present {
		if mode, _ := value.(string); validMode(mode) {
			autoGlobalMode = mode
		} else {
			slog.Warn("turbo.config setting discarded: the mode of the certificates is auto or manual", "key", "CM")
		}
	}
	if value, present := settings["CE"]; present {
		if email, isString := value.(string); isString && certbotEmailProblem(email) == "" {
			autoEmail = email
		} else {
			slog.Warn("turbo.config setting discarded: invalid e-mail of the automatic certificates", "key", "CE")
		}
	}
	if value, present := settings["CT"]; present {
		if terms, isValue := configNumberOrString(value); isValue && terms == "1" || value == true {
			autoTerms = true
		} else if terms != "0" && value != false {
			slog.Warn("turbo.config setting discarded: the acceptance of the terms is 0 or 1", "key", "CT")
		}
	}
	if value, present := settings["PCM"]; present {
		if mode, _ := value.(string); validMode(mode) {
			autoPanelMode = mode
		} else {
			slog.Warn("turbo.config setting discarded: the mode of the panel's certificate is auto or manual", "key", "PCM")
		}
	}
}

// autoSettingsJSON is CM, CE, CT and PCM for "." of turbo.config and, for the panel (withStatus), what it shows of the
// automatic mode: "CAA", whether it works; "CAU", the page of the CA; "CAH", whether HTTPS can be reached from outside;
// and the status of the panel's own hosts ("PMM", "PMS" and "PMU": autoStatusFields). Callers hold the global lock.
func autoSettingsJSON(withStatus bool) string {
	settings := ""
	if autoGlobalMode != modeAuto {
		settings += ",\"CM\":" + jsonString(autoGlobalMode)
	}
	if autoEmail != "" {
		settings += ",\"CE\":" + jsonString(autoEmail)
	}
	if autoTerms {
		settings += ",\"CT\":\"1\""
	}
	if autoPanelMode != "" {
		settings += ",\"PCM\":" + jsonString(autoPanelMode)
	}
	if !withStatus {
		return settings
	}
	active := "0"
	if autoActive() {
		active = "1"
	}
	reachable := "1"
	if address, _, err := net.SplitHostPort(httpsAddr); err == nil {
		if loopbackHost(address) {
			reachable = "0"
		}
	}
	settings += ",\"CAA\":\"" + active + "\",\"CAH\":\"" + reachable + "\",\"CAU\":" + jsonString(autoTermsPage())
	mode, names := panelMode(), autoPanelNames()
	if !autoActive() || len(names) == 0 {
		mode = modeManual
	}
	return settings + autoStatusFields("PM", mode, panelCertDirName, names)
}

// loopbackHost reports whether an address is only of this machine.
func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// autoTermsPage is the page of the terms of the CA.
func autoTermsPage() string {
	if autoDirectory == letsEncrypt {
		return "https://letsencrypt.org/repository/"
	}
	return autoDirectory
}

// autoPanelNames are the panel's own hosts that can have an automatic certificate. Callers hold the global lock.
func autoPanelNames() []string {
	return slices.DeleteFunc(panelOwnHosts(), func(name string) bool { return autoNameProblem(name) != "" })
}

// autoStatusJSON is what the panel shows of the mode of a site: "MM", the one it has (siteIsAuto), its status and "MH",
// whether its own name has a certificate in the automatic mode, whatever happens to the others. Callers hold the global
// lock.
func autoStatusJSON(domain string, subdomain string, aliases []string) string {
	mode, served, names := modeManual, "0", autoNamesOf(domain, subdomain, aliases)
	if autoActive() && siteMode(joinedSite(subdomain, domain)) == modeAuto && len(names) > 0 {
		if mode = modeAuto; certificateValid(certificateFor(names[0]), time.Now()) {
			served = "1"
		}
	}
	return autoStatusFields("M", mode, domain, names) + ",\"MH\":\"" + served + "\""
}

// autoStatusFields are the mode of some names (prefix and "M"), their state ("S", of autoStatus) and its date ("U"), or
// "", escaped as the settings of a site. Each is always there: the panel keeps what it read of the site before.
func autoStatusFields(prefix string, mode string, group string, names []string) string {
	state, date := "", ""
	if mode == modeAuto {
		status := autoStatus(group, names, time.Now())
		if state = status.state; !status.when.IsZero() {
			date = status.when.UTC().Format("2006-01-02")
		}
	}
	return ",\"" + prefix + "M\":\"" + mode + "\",\"" + prefix + "S\":\"" + state + "\",\"" + prefix + "U\":\"" + date + "\""
}

// The states of autoStatus.
const (
	autoStateActive  = "active"  // Every name has a certificate: when is the day that it expires
	autoStateWorking = "working" // It is being asked for
	autoStateWaiting = "waiting" // It is its turn soon
	autoStateFailed  = "failed"  // reason is why, and when is the next try
	autoStateEnding  = "ending"  // As failed, of a renewal: there is a certificate, which expires soon
)

type autoStatusOf struct {
	state  string
	reason string
	when   time.Time
}

// autoStatus is how the certificate of some names of a group is. Callers hold the global lock.
func autoStatus(group string, names []string, now time.Time) autoStatusOf {
	var missing, ending []string
	failed, notRenewed := autoStateFailed, ""
	var until time.Time
	working := false
	for _, name := range names {
		working = working || autoWorking[name] || autoRequested[name]
		cert := certificateFor(name)
		if !certificateValid(cert, now) {
			missing = append(missing, name)
			continue
		}
		if certificateExpiresSoon(certificateLeaf(cert), now) {
			ending = append(ending, name)
		}
		if expiry := certificateLeaf(cert).NotAfter; until.IsZero() || expiry.Before(until) {
			until = expiry
		}
	}
	switch {
	case working:
		return autoStatusOf{state: autoStateWorking}
	case len(missing)+len(ending) == 0:
		return autoStatusOf{state: autoStateActive, when: until}
	case len(missing) == 0:
		failed, notRenewed = autoStateEnding, "The certificate in use expires on "+until.UTC().Format("2006-01-02")+", and it couldn't be renewed: "
	}
	for _, name := range append(missing, ending...) {
		if failure, known := autoState.Names[name]; known {
			return autoStatusOf{failed, notRenewed + name + ": " + failure.Reason, failure.Next}
		}
	}
	for _, shard := range sortedKeys(autoState.Shards) {
		if strings.HasPrefix(shard, group+"/") {
			return autoStatusOf{failed, notRenewed + autoState.Shards[shard].Reason, autoState.Shards[shard].Next}
		}
	}
	if len(missing) == 0 {
		return autoStatusOf{state: autoStateActive, when: until}
	}
	if autoState.Paused(now) {
		return autoStatusOf{autoStateFailed, "The certificate authority asked to wait", autoState.PausedUntil}
	}
	return autoStatusOf{state: autoStateWaiting}
}

// setSiteMode is the checker of "M", the mode chosen for a site: auto, manual or, empty, the global one.
func setSiteMode(fromFile bool, args ...string) (bool, string) {
	if len(args) < 3 || len(args) > 5 {
		return false, msgMissingData + " for M"
	}
	mode, domain, subdomain := args[0], args[1], args[2]
	if mode != "" && !validMode(mode) {
		return false, "Invalid value: auto, manual or nothing"
	}
	if !siteExists(domain, subdomain) {
		return false, missingSiteMessage(subdomain)
	}
	siteKey := joinedSite(subdomain, domain)
	settings, exists := siteSSLConfig[siteKey]
	if !exists {
		return false, "No configuration defined"
	}
	if !fromFile && mode == modeAuto && len(autoNamesOf(domain, subdomain, aliasesOf(siteKey))) == 0 {
		return false, "No automatic certificate for \"" + siteKey + "\": " + autoNameProblem(siteKey)
	}
	wasAuto := siteIsAuto(domain, subdomain)
	settings.mode = mode
	if fromFile {
		return true, "Certificate mode saved"
	}
	if wasAuto && !siteIsAuto(domain, subdomain) {
		keepEmailForCertbot(siteKey)
	}
	publishCertificates()
	wakeAutoCertificates()
	if siteIsAuto(domain, subdomain) {
		return true, "Automatic certificate: on"
	}
	return true, "Automatic certificate: off"
}

// keepEmailForCertbot gives a site that leaves the automatic mode the e-mail of it, if it has none: Certbot renews its
// certificate with it. Callers hold the global lock.
func keepEmailForCertbot(siteKey string) {
	if settings := siteSSLConfig[siteKey]; settings != nil && settings.email == "" {
		settings.email = autoEmail
	}
}

// changeAutoMode is cfgAC: the mode of every site and of the panel, whatever was chosen for each, the e-mail of the
// account and the acceptance of the terms; without a mode, only the e-mail. All or nothing. Callers hold the global lock.
func changeAutoMode(mode string, email string, emailSent bool, terms bool) (bool, string) {
	if mode != "" && !validMode(mode) {
		return false, "Invalid value: auto, manual or nothing"
	}
	if email != "" {
		if problem := certbotEmailProblem(email); problem != "" {
			return false, problem
		}
	}
	if mode == modeAuto && !terms && !autoActive() {
		return false, "The terms of the certificate authority must be accepted (t=1)"
	}
	before, leaving := autoHosts(), ""
	if autoActive() && mode == modeManual {
		leaving = autoGlobalMode
	}
	if emailSent {
		autoEmail = email
	}
	if mode == "" {
		wakeAutoCertificates()
		return true, "E-mail of the automatic certificates saved"
	}
	autoGlobalMode, autoPanelMode, autoTerms = mode, "", autoTerms || terms
	for siteKey := range siteSSLConfig {
		siteSSLConfig[siteKey].mode = ""
	}
	forgetDormantModes(leaving)
	still := make(map[string]bool)
	for _, host := range autoHosts() {
		still[host.site] = true
	}
	for _, host := range before {
		if still[host.site] {
			continue
		}
		if host.site != panelCertDirName {
			keepEmailForCertbot(host.site)
		} else if panelCertEmail == "" {
			panelCertEmail = autoEmail
		}
	}
	publishCertificates()
	wakeAutoCertificates()
	switch {
	case mode == modeAuto:
		return true, "Automatic certificates: on. Save the configuration to keep it"
	case terms:
		return true, "Automatic certificates: only in the sites that you choose. Save the configuration to keep it"
	}
	return true, "Automatic certificates: off. Save the configuration to keep it"
}

// forgetDormantModes takes the mode out of the settings kept for the sites whose folder isn't there. If the automatic mode
// is left, leaving is the global one until now, and those that had it get the e-mail for Certbot, as keepEmailForCertbot.
// Callers hold the global lock.
func forgetDormantModes(leaving string) {
	for domain := range dormantSites {
		for subdomain, section := range dormantSites[domain] {
			var settings map[string]json.RawMessage
			var ssl map[string]json.RawMessage
			if json.Unmarshal([]byte(section), &settings) != nil || json.Unmarshal(settings["!"], &ssl) != nil || ssl == nil {
				continue
			}
			value := func(key string) (text string) {
				_ = json.Unmarshal(ssl[key], &text)
				return text
			}
			mode := cmp.Or(value("M"), leaving)
			if value("M") == "" && value("A") != "" { // As siteMode
				mode = modeManual
			}
			if leaving != "" && mode == modeAuto && value("E") == "" {
				ssl["E"] = json.RawMessage(jsonString(url.QueryEscape(autoEmail)))
			}
			delete(ssl, "M")
			settings["!"], _ = json.Marshal(ssl)
			if changed, err := json.Marshal(settings); err == nil {
				dormantSites[domain][subdomain] = string(changed)
			}
		}
	}
}

// changePanelMode is cfgPM: the mode chosen for the panel's own hosts. Callers hold the global lock.
func changePanelMode(mode string) (bool, string) {
	if mode != "" && !validMode(mode) {
		return false, "Invalid value: auto, manual or nothing"
	}
	if mode == modeAuto && len(autoPanelNames()) == 0 {
		return false, "The panel has no host of its own that can have a certificate"
	}
	autoPanelMode = mode
	if panelMode() == modeManual && panelCertEmail == "" {
		panelCertEmail = autoEmail
	}
	publishCertificates()
	wakeAutoCertificates()
	return true, "Panel certificate: " + panelMode()
}

// tryAutoNow is cfgN and cfgPN: with again, the names without a certificate, or whose renewal failed, are asked
// for now, whatever failed before. It answers how they are. Callers hold the global lock.
func tryAutoNow(again bool, isAuto bool, group string, names []string) (bool, string) {
	if !isAuto || len(names) == 0 {
		return false, "The automatic certificates are off here"
	}
	now := time.Now()
	status := autoStatus(group, names, now)
	if again && status.state != autoStateActive && status.state != autoStateWorking {
		state := cloneAutoState(autoState)
		requested := maps.Clone(autoRequested)
		if requested == nil {
			requested = make(map[string]bool)
		}
		for _, name := range names {
			delete(state.Names, name)
			if cert := certificateFor(name); !certificateValid(cert, now) || certificateExpiresSoon(certificateLeaf(cert), now) {
				requested[name] = true
			}
		}
		for shard := range state.Shards {
			if strings.HasPrefix(shard, group+"/") {
				delete(state.Shards, shard)
			}
		}
		autoState, autoRequested = state, requested
		wakeAutoCertificates()
		status = autoStatus(group, names, now)
	}
	switch status.state {
	case autoStateActive:
		return true, "Automatic certificate in use until " + status.when.UTC().Format("2006-01-02")
	case autoStateFailed, autoStateEnding:
		return false, status.reason + ". Next try: " + status.when.UTC().Format("2006-01-02 15:04 UTC")
	}
	return false, certificateWait("Please wait, automatic certificate in process")
}

// automaticCertificates answers the actions of the automatic certificates that are of no site's settings: cfgAC, cfgPM,
// cfgN and cfgPN.
func (action *panelAction) automaticCertificates(key string) {
	form := action.request.Form
	value := func(name string) string { return form.Get(name) }
	needed := []string{"a"}
	if key == "N" {
		needed = append(needed, "s", "d")
	}
	for _, name := range needed {
		if _, sent := form[name]; !sent {
			badReq(action.responseWriter, msgMissingData)
			return
		}
	}
	if key == "AC" || key == "PM" && value("a") != modeAuto {
		if !dangerousActionPasswordOK(action.responseWriter, action.request, action.session, form, "b") {
			return
		}
	}
	applied, message := action.lockedCheck(func() (bool, string) {
		switch key {
		case "AC":
			_, emailSent := form["z"]
			return changeAutoMode(value("a"), value("z"), emailSent, value("t") == "1")
		case "PM":
			return changePanelMode(value("a"))
		case "PN":
			return tryAutoNow(value("a") == "1", autoActive() && panelMode() == modeAuto, panelCertDirName, autoPanelNames())
		}
		if !siteExists(value("s"), value("d")) {
			return false, missingSiteMessage(value("d"))
		}
		siteKey := joinedSite(value("d"), value("s"))
		return tryAutoNow(value("a") == "1", siteIsAuto(value("s"), value("d")), value("s"), autoNamesOf(value("s"), value("d"), aliasesOf(siteKey)))
	})
	switch {
	case !applied && isCertificateWait(message): // In progress, not an error
		action.responseWriter.Header().Set(contentTypeHeader, jsonContentType)
		action.responseWriter.WriteHeader(202)
		respond(action.responseWriter, message)
	case !applied:
		action.refused(message)
	default:
		respond(action.responseWriter, message)
	}
}
