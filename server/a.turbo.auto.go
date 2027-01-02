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

// The automatic certificates: which names they are for (the mode of each site), their store on the disk, the work that
// asks for them and renews them, and their place among those of the sites' folders. internal/autocert talks to the CA.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"turbo/customNetHttp"
	"turbo/internal/autocert"
)

// The modes of CM, M and PCM.
const (
	modeAuto   = "auto"
	modeManual = "manual"
)

const (
	letsEncrypt     = "https://acme-v02.api.letsencrypt.org/directory"
	autoFolderName  = "_auto" // No site has it: their names have no "_"
	autoAccountFile = "account.json"
	autoStateFile   = "state.json"
	autoCertPrefix  = "cert-"
)

// The settings of the automatic certificates, in "." of turbo.config. Guarded by globalMutex.
var (
	autoGlobalMode = modeAuto // "CM": that of the sites that chose none
	autoEmail      string     // "CE": of the account of the CA
	autoTerms      bool       // "CT": the terms of the CA were accepted
	autoPanelMode  string     // "PCM": what was chosen for the panel's own hosts, or ""
)

// What the store has, in use. Guarded by globalMutex; each certificate is replaced whole, never changed.
var (
	autoCertificates []*autocert.Certificate // The newest first
	autoState        autocert.State
	autoAccountKnown bool            // There is an account: the terms were accepted, also if turbo.config wasn't saved
	autoLoaded       bool            // The store of the sites directory in use was read (resetSitesLocked empties it)
	autoWorking      map[string]bool // The names being asked for now
	autoRequested    map[string]bool // Those of "Try now", until the next pass begins
)

// The CA, and how often the work looks at what there is to do. Variables for the tests, and TURBO_ACME_CA.
var (
	autoDirectory    = letsEncrypt
	autoInterval     = 30 * time.Second
	autoPollInterval = 2 * time.Second
	autoOrderLimit   = 15 * time.Minute // For a whole certificate
	autoLookup       = func(ctx context.Context, name string) error {
		_, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
		return err
	}
)

var autoChallenges autocert.Challenges // Read without globalMutex

func init() {
	tlsConfig.GetConfigForClient = configForACME
}

// configForACME is the TLS configuration of a validation by TLS-ALPN-01, or nil: the usual one. A CA offers only that
// protocol (RFC 8737).
func configForACME(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != autocert.TLSProtocol {
		return nil, nil
	}
	certificate := autoChallenges.TLS(strings.ToLower(hello.ServerName))
	if certificate == nil {
		return nil, nil
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{autocert.TLSProtocol}, Certificates: []tls.Certificate{*certificate}}, nil
}

// answerACMEChallenge answers a validation by HTTP-01 in progress, and reports whether it was one. It goes before the
// limits of requests: the CA asks for a hundred names at once from a few addresses.
func answerACMEChallenge(responseWriter customNetHttp.ResponseWriter, request *customNetHttp.Request) bool {
	token, isChallenge := strings.CutPrefix(request.RequestURI, acmeChallengePath)
	if !isChallenge || request.Method != customNetHttp.MethodGet {
		return false
	}
	answer, found := autoChallenges.HTTP(requestHostName(request.Host), token)
	if !found {
		return false
	}
	responseWriter.Header().Set(contentTypeHeader, "text/plain")
	_, _ = responseWriter.Write([]byte(answer))
	return true
}

// ---------------------------------------------------------------- The names

// autoActive reports whether the automatic mode works: until the terms are accepted, every site is as in the manual
// one. Callers hold the global lock.
func autoActive() bool { return autoTerms || autoAccountKnown }

// autoNameProblem is why a name can't have an automatic certificate, or "".
func autoNameProblem(name string) string {
	switch {
	case strings.Contains(name, "*"):
		return "a wildcard needs a DNS adapter"
	case net.ParseIP(name) != nil || !strings.Contains(name, "."):
		return "it isn't a public name"
	}
	for _, suffix := range []string{".local", ".localhost", ".test", ".example", ".invalid", ".internal", ".lan", ".home.arpa", ".onion"} {
		if strings.HasSuffix(name, suffix) {
			return "it isn't a public name"
		}
	}
	return ""
}

// siteMode is the mode of a site: what was chosen for it; else the manual one if it has a DNS adapter, which says that
// HTTP doesn't reach it; else the global one. Callers hold the global lock.
func siteMode(siteKey string) string {
	switch settings := settingsOf(siteKey); {
	case settings.mode != "":
		return settings.mode
	case settings.adapter != "":
		return modeManual
	}
	return autoGlobalMode
}

// panelMode is siteMode for the panel's own hosts. Callers hold the global lock.
func panelMode() string {
	switch {
	case autoPanelMode != "":
		return autoPanelMode
	case panelCertAdapter != "":
		return modeManual
	}
	return autoGlobalMode
}

// aliasesOf are the aliases of a site. Callers hold the global lock.
func aliasesOf(siteKey string) []string {
	var aliases []string
	for alias, target := range domainAliases {
		if target == siteKey {
			aliases = append(aliases, alias)
		}
	}
	slices.Sort(aliases)
	return aliases
}

// aliasesBySite are the aliases of every site, for what goes over all of them. Callers hold the global lock.
func aliasesBySite() map[string][]string {
	aliases := make(map[string][]string)
	for alias, target := range domainAliases {
		aliases[target] = append(aliases[target], alias)
	}
	for _, ofSite := range aliases {
		slices.Sort(ofSite)
	}
	return aliases
}

// autoNamesOf are the names that a site answers to and that can have an automatic certificate: its own, www if it is
// redirected to it, and its aliases. Callers hold the global lock.
func autoNamesOf(domain string, subdomain string, aliases []string) []string {
	siteKey := joinedSite(subdomain, domain)
	names := append([]string{siteKey}, aliases...)
	if subdomain == "" && settingsOf(siteKey).wwwToRoot && !siteExists(domain, "www") {
		names = append(names, "www."+siteKey)
	}
	return slices.DeleteFunc(names, func(name string) bool { return autoNameProblem(name) != "" })
}

// siteIsAuto reports whether a site has the automatic mode, and some name for it. Callers hold the global lock.
func siteIsAuto(domain string, subdomain string) bool {
	siteKey := joinedSite(subdomain, domain)
	return autoActive() && siteMode(siteKey) == modeAuto && len(autoNamesOf(domain, subdomain, aliasesOf(siteKey))) > 0
}

// autoHost is what a name of the automatic mode belongs to. The names of a group go in the same certificate.
type autoHost struct {
	site  string // A site key, or panelCertDirName
	group string // Its domain, or panelCertDirName
}

// autoHosts are all the names of the automatic mode. Callers hold the global lock.
func autoHosts() map[string]autoHost {
	hosts := make(map[string]autoHost)
	if !autoActive() {
		return hosts
	}
	aliases := aliasesBySite()
	for domain := range sitesMap {
		for subdomain := range sitesMap[domain] {
			siteKey := joinedSite(subdomain, domain)
			if siteMode(siteKey) != modeAuto {
				continue
			}
			for _, name := range autoNamesOf(domain, subdomain, aliases[siteKey]) {
				hosts[name] = autoHost{siteKey, domain}
			}
		}
	}
	if panelMode() == modeAuto {
		for _, name := range panelOwnHosts() {
			if _, ofSite := hosts[name]; !ofSite && autoNameProblem(name) == "" {
				hosts[name] = autoHost{panelCertDirName, panelCertDirName}
			}
		}
	}
	return hosts
}

// autoWanted are the names of each group that need an automatic certificate: not those that a certificate of a folder
// covers and isn't due yet or, if it is of another site, whose renewal isn't late. Callers hold the global lock.
func autoWanted(now time.Time) map[string][]string {
	type covering struct {
		site string
		leaf *x509.Certificate
	}
	covers := make(map[string][]covering) // By covered name, "*.example.com" for wildcards
	note := func(site string, cert *tls.Certificate) {
		if certificateValid(cert, now) {
			for _, name := range certificateNames(cert) {
				covers[name] = append(covers[name], covering{site, certificateLeaf(cert)})
			}
		}
	}
	for siteKey, cert := range siteCertificates {
		note(siteKey, cert)
	}
	note(panelCertDirName, panelCertificate)
	wanted := make(map[string][]string)
	for name, host := range autoHosts() {
		enough := func(has covering) bool {
			if has.site == host.site {
				return now.Before(certificateDueAt(has.leaf))
			}
			return !certificateExpiresSoon(has.leaf, now)
		}
		_, parent, _ := strings.Cut(name, ".")
		if !slices.ContainsFunc(covers[name], enough) && !slices.ContainsFunc(covers["*."+parent], enough) {
			wanted[host.group] = append(wanted[host.group], name)
		}
	}
	return wanted
}

// mayUseAuto reports whether a name can be served with an automatic certificate: one of the automatic mode, or of the
// panel; in the manual mode, those of a site with HTTPS on ("S"), as it was before they existed. Once it expires, only the
// site's own name goes on with it, while Certbot tries to get another one: that of its aliases and of the www that is
// redirected to it isn't renewed, and they are better without HTTPS. Callers hold the global lock.
func mayUseAuto(name string, valid bool, hosts map[string]autoHost, panelHosts map[string]bool) bool {
	if _, auto := hosts[name]; auto || panelHosts[name] {
		return true
	}
	if !valid {
		return httpsEnabled(name)
	}
	if root, isWWW := strings.CutPrefix(name, "www."); isWWW && settingsOf(root).wwwToRoot {
		return httpsEnabled(root)
	}
	return httpsEnabled(servingSite(name))
}

// autoCovers reports whether a valid automatic certificate covers a name. Callers hold the global lock.
func autoCovers(name string) bool {
	now := time.Now()
	return slices.ContainsFunc(autoCertificates, func(certificate *autocert.Certificate) bool {
		return slices.Contains(certificate.Leaf.DNSNames, name) && certificateValid(certificate.TLS, now)
	})
}

// takeAutoCertificates gives the automatic certificates the names, in byName, that can use them (mayUseAuto) and that no
// valid one of a folder covers or, in the automatic mode, whose one is due. Callers hold the global lock.
func takeAutoCertificates(byName map[string]*tls.Certificate, now time.Time) {
	if len(autoCertificates) == 0 {
		return
	}
	hosts, panelHosts, taken := autoHosts(), panelAccess.Load().hosts, make(map[string]bool)
	for _, valid := range []bool{true, false} {
		for _, certificate := range autoCertificates {
			if certificateValid(certificate.TLS, now) != valid {
				continue
			}
			for _, name := range certificateNames(certificate.TLS) {
				_, auto := hosts[name]
				if taken[name] || !mayUseAuto(name, valid, hosts, panelHosts) {
					continue
				}
				current := byName[name]
				if _, parent, _ := strings.Cut(name, "."); current == nil {
					current = byName["*."+parent]
				}
				if current != nil && (!valid || certificateValid(current, now) && (!auto || now.Before(certificateDueAt(certificateLeaf(current))))) {
					continue
				}
				byName[name], taken[name] = certificate.TLS, true
			}
		}
	}
}

// autoTakesCare reports whether Certbot has nothing to do with the certificate of a site, or of the panel, that is due:
// it is of the automatic mode and, when it is about to expire, there is one. Callers hold the global lock.
func autoTakesCare(name string, leaf *x509.Certificate, hosts map[string]autoHost, now time.Time) bool {
	if _, auto := hosts[name]; !auto {
		return false
	}
	return !certificateExpiresSoon(leaf, now) || slices.ContainsFunc(autoCertificates, func(certificate *autocert.Certificate) bool {
		return slices.Contains(certificate.Leaf.DNSNames, name) && !certificateExpiresSoon(certificate.Leaf, now)
	})
}

// servedByDueAuto reports whether a name of the manual mode is still served with an automatic certificate, which is due:
// Certbot takes over. Callers hold the global lock.
func servedByDueAuto(name string, hosts map[string]autoHost, now time.Time) bool {
	if _, auto := hosts[name]; auto {
		return false
	}
	cert := certificateFor(name)
	return slices.ContainsFunc(autoCertificates, func(certificate *autocert.Certificate) bool {
		return certificate.TLS == cert && !now.Before(certificateDueAt(certificate.Leaf))
	})
}

// ---------------------------------------------------------------- The store

// autoFolder is the folder of the store, with a final "/". On Windows with two processes, the web process can only read
// that of Certbot, and this one is in its own home.
func autoFolder() string {
	if certificatesOfRoot != "" {
		return path.Dir(certificatesOfRoot) + "/" + webHomeName + "/" + autoFolderName + "/"
	}
	return sitesDir.Get() + certificatesDirName + "/" + autoFolderName + "/"
}

// autoAccount is the file of the account of the CA.
type autoAccount struct {
	CA       string `json:"ca"`
	Location string `json:"location"`
	Key      string `json:"key"`
	Email    string `json:"email"`
}

// loadAutoStore reads the store of the sites directory in use, if it wasn't read. One that can't be read isn't an empty
// one: nothing is asked for until it can be. It reports whether it is loaded.
func loadAutoStore() bool {
	var loaded bool
	var epoch uint64
	var folder string
	withReadLock(func() { loaded, epoch, folder = autoLoaded, certSitesEpoch, autoFolder() })
	if loaded {
		return true
	}
	unreadable := func(err error) bool {
		if logDueOnceAMinute("automatic certificates unreadable") {
			slog.Error("The automatic certificates can't be read: none is asked for until they can be", "folder", folder, "error", err)
		}
		return false
	}
	if problem := sitesDirProblem("no certificate is asked for"); problem != "" {
		return unreadable(errors.New(problem))
	}
	entries, err := os.ReadDir(folder)
	if err != nil && !os.IsNotExist(err) {
		return unreadable(err)
	}
	var certificates []*autocert.Certificate
	var state autocert.State
	known, others := false, 0
	for _, entry := range entries {
		name := entry.Name()
		isCertificate := strings.HasPrefix(name, autoCertPrefix) && strings.HasSuffix(name, ".json")
		if !isCertificate && name != autoAccountFile && name != autoStateFile {
			continue
		}
		content, err := os.ReadFile(folder + name) // #nosec G304 -- a file of Turbo's own folder
		if err != nil {
			return unreadable(err)
		}
		if name == autoAccountFile {
			var account autoAccount
			known = json.Unmarshal(content, &account) == nil && account.CA == autoDirectory
			continue
		}
		if name == autoStateFile {
			if json.Unmarshal(content, &state) != nil {
				state = autocert.State{}
			}
			continue
		}
		certificate := &autocert.Certificate{ID: name}
		err = json.Unmarshal(content, certificate)
		if err == nil {
			var issued *autocert.Issued
			if issued, err = autocert.Parse([]byte(certificate.PEM)); err == nil {
				certificate.TLS, certificate.Leaf = issued.TLS, issued.Leaf
				certificates = append(certificates, certificate)
				if certificate.CA != autoDirectory {
					others++
				}
			}
		}
		if err != nil {
			slog.Warn("An automatic certificate can't be read: another one will be asked for", "file", folder+name, "error", err)
		}
	}
	if others > 0 && logDueOnceAMinute("automatic certificates of another authority") {
		slog.Warn("There are automatic certificates of another authority: they stay in use until they are due. To ask for others now, delete them with Turbo stopped", "folder", folder, "certificates", others, "authority", autoDirectory)
	}
	slices.SortStableFunc(certificates, func(a, b *autocert.Certificate) int { return b.Issued.Compare(a.Issued) })
	withGlobalLock(func() {
		if epoch != certSitesEpoch {
			return
		}
		if loaded = true; autoLoaded { // Meanwhile, by another call
			return
		}
		autoCertificates, autoState, autoAccountKnown, autoLoaded = certificates, state, known, true
		publishCertificates()
		openHTTPSForAuto()
	})
	return loaded
}

// openHTTPSForAuto opens httpsAddr (:443) if there is an automatic certificate to serve. Callers hold the global lock.
func openHTTPSForAuto() {
	if len(autoCertificates) > 0 && servers[0] != nil && !httpsListening.Load() {
		safeServerStart(servers[0], tlsConfig)
	}
}

// saveAutoFile writes a file of the store, whole.
func saveAutoFile(folder string, name string, value any) error {
	content, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeFileAtomic(folder+name, content)
}

// autoFolderProblem makes the folder of the store if it isn't there, and is why nothing can be written in it, or "": a
// certificate that couldn't be saved would be asked for again, up to the limit of the CA.
func autoFolderProblem(folder string) string {
	if problem := sitesDirProblem("no certificate is asked for"); problem != "" {
		return problem
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "the folder of the automatic certificates can't be made: " + err.Error()
	}
	if err := writeFileAtomic(folder+"check", make([]byte, 64<<10)); err != nil { // An empty one fits in a full disk
		return "the automatic certificates can't be saved: " + err.Error()
	}
	_ = os.Remove(folder + "check")
	return ""
}

// ---------------------------------------------------------------- The work

// The work has a goroutine of its own, as an order takes minutes.
var (
	autoWake       = make(chan struct{}, 1)
	autoStop       = func() {}
	autoStopped    <-chan struct{} // nil: it was never started
	autoClient     *acme.Client    // Of autoDirectory. Only for the goroutine, as the next ones
	autoAccountFor acme.Account    // Registered, with its key
	autoAccountIn  string          // The folder that it was read from

	autoAccountEmail string // The e-mail that it was last used with
)

// wakeAutoCertificates has the work look now at what there is to do.
func wakeAutoCertificates() {
	select {
	case autoWake <- struct{}{}:
	default: // It is going to look anyway
	}
}

// startAutoCertificates starts the work, until autoStop.
func startAutoCertificates() {
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	autoStop, autoStopped = cancel, stopped
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(autoInterval)
		defer ticker.Stop()
		for ctx.Err() == nil {
			runRecovering("automatic certificates", func() { autoPass(ctx) })
			select {
			case <-ctx.Done():
			case <-autoWake:
			case <-ticker.C:
			}
		}
	}()
}

// waitAutoCertificates waits, after autoStop, for the work to end: it tells the CA that its order is abandoned.
func waitAutoCertificates(wait time.Duration) {
	if autoStopped == nil {
		return
	}
	select {
	case <-autoStopped:
	case <-time.After(wait):
		slog.Warn("The automatic certificates didn't end in time while Turbo stops: they aren't waited for any more")
	}
}

// autoPass does what there is to do now: most times, nothing. Each certificate is asked for once in each pass.
func autoPass(ctx context.Context) {
	if !loadAutoStore() {
		return
	}
	defer func() {
		idle := false
		withReadLock(func() { idle = len(autoWorking) == 0 })
		if !idle {
			withGlobalLock(func() { autoWorking = nil })
		}
	}()
	requested := false
	withReadLock(func() { requested = len(autoRequested) > 0 })
	if requested {
		withGlobalLock(func() { autoWorking, autoRequested = autoRequested, nil })
	}
	publishChangedNames()
	deleteExpiredAuto()
	refreshAutoRenewals(ctx)
	asked := make(map[string]bool)
	for ctx.Err() == nil {
		var orders []autocert.Order
		var epoch uint64
		var folder string
		withReadLock(func() {
			if !autoLoaded { // The sites directory changed: its store is read in the next pass
				return
			}
			now := time.Now()
			orders = autocert.Plan(autoWanted(now), autoCertificates, autoState, now, certificateExpiresSoon)
			epoch, folder = certSitesEpoch, autoFolder()
		})
		next := slices.IndexFunc(orders, func(order autocert.Order) bool { return !asked[autocert.ShardKey(order.Group, order.Shard)] })
		if next < 0 {
			return
		}
		asked[autocert.ShardKey(orders[next].Group, orders[next].Shard)] = true
		askForAuto(ctx, orders[next], folder, epoch)
	}
}

// notInDNS is why a name isn't asked for: it is looked for again every dnsWait, as it may be new.
const (
	notInDNS = "the DNS doesn't have this name"
	dnsWait  = 15 * time.Minute
)

// askForAuto asks the CA for a certificate, saves it and puts it in use, and notes what failed.
func askForAuto(ctx context.Context, order autocert.Order, folder string, epoch uint64) {
	shard, asked := autocert.ShardKey(order.Group, order.Shard), order.Names
	// finish notes the result, and says whether the sites directory is still the one it was asked for.
	finish := func(certificate *autocert.Certificate, failed map[string]string, reason string) (current bool) {
		var state autocert.State
		var news []string // The names with another reason than before: the others are in the log already
		withGlobalLock(func() {
			for _, name := range asked {
				delete(autoWorking, name)
			}
			if current = epoch == certSitesEpoch; !current {
				return
			}
			now := time.Now()
			state = cloneAutoState(autoState)
			for name, why := range failed {
				previous := state.Names[name]
				var expiry time.Time
				if leaf := certificateLeaf(certificateFor(name)); leaf != nil {
					expiry = leaf.NotAfter
				}
				if state.Names[name] = autocert.NextFailure(previous, now, why, expiry); why == notInDNS {
					state.Names[name] = autocert.Failure{At: now, Next: now.Add(dnsWait), Reason: why}
				}
				if previous.Reason != why {
					news = append(news, name)
				}
			}
			if delete(state.Shards, shard); reason != "" {
				var expiry time.Time
				if order.Replaces != nil {
					expiry = order.Replaces.Leaf.NotAfter
				}
				state.Shards[shard] = autocert.NextFailure(autoState.Shards[shard], now, reason, expiry)
			}
			if certificate != nil {
				for _, name := range certificate.Leaf.DNSNames {
					delete(state.Names, name)
				}
				autoCertificates = append([]*autocert.Certificate{certificate}, autoCertificates...)
				publishCertificates()
				openHTTPSForAuto()
			}
			autoState = state
		})
		if current {
			if err := saveAutoFile(folder, autoStateFile, state); err != nil {
				slog.Warn("The state of the automatic certificates can't be saved", "error", err)
			}
		}
		slices.Sort(news)
		for _, name := range news {
			slog.Warn("No automatic certificate for a name", "name", name, "reason", logLine(failed[name]))
		}
		if reason != "" {
			slog.Warn("Automatic certificate not issued", "site", order.Group, "reason", logLine(reason))
		}
		return current
	}
	if problem := autoFolderProblem(folder); problem != "" {
		finish(nil, nil, problem)
		return
	}
	withGlobalLock(func() {
		if autoWorking == nil {
			autoWorking = make(map[string]bool)
		}
		for _, name := range order.Names {
			if !slices.Contains(order.Have, name) {
				autoWorking[name] = true
			}
		}
	})
	ctx, cancel := context.WithTimeout(ctx, autoOrderLimit)
	defer cancel()
	failed := make(map[string]string)
	order.Names = slices.DeleteFunc(slices.Clone(order.Names), func(name string) bool {
		var notFound *net.DNSError
		if errors.As(autoLookup(ctx, name), &notFound) && notFound.IsNotFound {
			failed[name] = notInDNS
		}
		return failed[name] != ""
	})
	if !order.Needs(order.Names) {
		finish(nil, failed, "")
		return
	}
	slog.Info("Asking for an automatic certificate", "site", order.Group, "names", strings.Join(order.Names, ","))
	issued, refused, err := obtainAuto(ctx, order, folder)
	for name, why := range refused {
		failed[name] = why
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) { // Turbo stops: it isn't a failure
			return
		}
		if autocert.RateLimited(err) {
			withGlobalLock(func() { autoState.PausedUntil = time.Now().Add(autocert.LimitWait) })
		}
		finish(nil, failed, err.Error())
		return
	}
	if issued == nil {
		finish(nil, failed, "")
		return
	}
	now := time.Now()
	last := now
	if order.Replaces != nil && !now.After(order.Replaces.Issued) { // That one, with the clock ahead: this one is the last all the same
		last = order.Replaces.Issued.Add(time.Second)
	}
	certificate := &autocert.Certificate{ID: newAutoCertificateID(), Group: order.Group, Shard: order.Shard, CA: autoDirectory, PEM: string(issued.PEM),
		Issued: last, RenewAt: certificateDueAt(issued.Leaf), CheckAt: now.Add(autoCheckEvery), TLS: issued.TLS, Leaf: issued.Leaf}
	if issued.Renew != nil {
		noteRenewal(certificate, *issued.Renew, now)
	}
	if err := saveAutoFile(folder, certificate.ID, certificate); err != nil { // Used until Turbo stops, and asked for again then
		slog.Error("An automatic certificate can't be saved", "file", folder+certificate.ID, "error", err)
	}
	if !finish(certificate, failed, "") {
		slog.Warn("Automatic certificate issued for the sites directory used before it changed: it stays there", "folder", folder)
		return
	}
	slog.Info("Automatic certificate in use", "names", strings.Join(issued.Leaf.DNSNames, ","), "expires", issued.Leaf.NotAfter.UTC().Format(time.RFC3339))
}

// cloneAutoState is a copy of a state, with its maps made.
func cloneAutoState(state autocert.State) autocert.State {
	copied := autocert.State{Names: make(map[string]autocert.Failure), Shards: make(map[string]autocert.Failure), PausedUntil: state.PausedUntil}
	for name, failure := range state.Names {
		copied.Names[name] = failure
	}
	for shard, failure := range state.Shards {
		copied.Shards[shard] = failure
	}
	return copied
}

func newAutoCertificateID() string {
	random := make([]byte, 8)
	_, _ = rand.Read(random) // Never fails
	return autoCertPrefix + hex.EncodeToString(random) + ".json"
}

// obtainAuto asks for the certificate with the account of the store or, without one or if the CA has forgotten it, with
// a new one.
func obtainAuto(ctx context.Context, order autocert.Order, folder string) (*autocert.Issued, map[string]string, error) {
	for again := false; ; again = true {
		if err := useAutoAccount(ctx, folder, again); err != nil {
			return nil, nil, err
		}
		issuer := &autocert.Issuer{Client: autoClient, Account: autoAccountFor, Challenges: &autoChallenges, TLSReady: autoHTTPSReady}
		issued, failed, err := issuer.Obtain(ctx, order)
		if again || !autocert.AccountGone(err) {
			return issued, failed, err
		}
		slog.Warn("The certificate authority doesn't know the account any more: a new one is registered")
	}
}

// autoHTTPSReady opens httpsAddr (:443) if it isn't, for a validation by TLS-ALPN-01, and reports whether it is open.
func autoHTTPSReady() bool {
	if servers[0] != nil && !httpsListening.Load() {
		safeServerStart(servers[0], tlsConfig)
	}
	return httpsListening.Load()
}

// useAutoAccount leaves in autoClient and autoAccountFor those of autoDirectory: the account of the store or, with
// renew or without one, a new one.
func useAutoAccount(ctx context.Context, folder string, renew bool) error {
	var email string
	withReadLock(func() { email = autoEmail })
	if autoClient == nil || autoClient.Directory != autoDirectory {
		autoClient, autoAccountIn = autocert.NewClient(autoDirectory, serverName+"/"+turboVersion), ""
		autoClient.PollInterval = autoPollInterval
	}
	if autoAccountIn == folder && autoAccountEmail == email && !renew {
		return nil
	}
	autoAccountEmail = email
	if content, err := os.ReadFile(folder + autoAccountFile); err == nil && !renew { // #nosec G304 -- a file of Turbo's own folder
		var saved autoAccount
		if json.Unmarshal(content, &saved) == nil && saved.CA == autoDirectory {
			if block, _ := pem.Decode([]byte(saved.Key)); block != nil {
				if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
					autoAccountFor, autoAccountIn = acme.Account{Location: saved.Location, PrivateKey: key}, folder
					changeAutoAccountEmail(ctx, folder, saved, email)
					return nil
				}
			}
		}
	} else if err != nil && !os.IsNotExist(err) {
		return errors.New("the account of the certificate authority can't be read: " + err.Error())
	}
	account, key, err := autocert.NewAccount(ctx, autoClient, email)
	if err != nil {
		return autocert.Step("the account of the certificate authority can't be registered", err)
	}
	autoAccountFor, autoAccountIn = account, folder
	if err := saveAutoFile(folder, autoAccountFile, autoAccount{autoDirectory, account.Location, string(key), email}); err != nil {
		return errors.New("the account of the certificate authority can't be saved: " + err.Error())
	}
	withGlobalLock(func() { autoAccountKnown = true })
	return nil
}

// changeAutoAccountEmail tells the CA the new e-mail of the account, once: if it can't be, the certificates go on without
// it.
func changeAutoAccountEmail(ctx context.Context, folder string, saved autoAccount, email string) {
	if email == "" || email == saved.Email {
		return
	}
	account := autoAccountFor
	account.Contact = []string{"mailto:" + email}
	if _, err := autoClient.UpdateAccount(ctx, account); err != nil {
		slog.Warn("The certificate authority didn't take the new e-mail of the account", "error", err)
	}
	saved.Email = email
	if err := saveAutoFile(folder, autoAccountFile, saved); err != nil {
		slog.Warn("The account of the certificate authority can't be saved", "error", err)
	}
}

// autoCheckEvery is how often the CA is asked when to renew a certificate, if it doesn't say.
const autoCheckEvery = 6 * time.Hour

// noteRenewal takes what the CA says of when to renew a certificate. The moment stays while its window is the same.
func noteRenewal(certificate *autocert.Certificate, renewal acme.RenewalInfo, now time.Time) {
	certificate.CheckAt = now.Add(autoCheckEvery)
	if renewal.RetryAfter != nil {
		certificate.CheckAt = now.Add(min(max(renewal.RetryAfter.Sub(now), time.Hour), 24*time.Hour))
	}
	if !renewal.SuggestedWindow.Start.Equal(certificate.WindowStart) || !renewal.SuggestedWindow.End.Equal(certificate.WindowEnd) {
		certificate.WindowStart, certificate.WindowEnd, certificate.RenewAt = renewal.SuggestedWindow.Start, renewal.SuggestedWindow.End, renewal.SelectedTime
	}
}

// refreshAutoRenewals asks the CA when to renew the certificates whose turn it is (ARI, RFC 9773). If it doesn't answer,
// what was known stays, and the others wait for the next pass. Those that another one replaced aren't renewed.
func refreshAutoRenewals(ctx context.Context) {
	var due []*autocert.Certificate
	var folder string
	now := time.Now()
	withReadLock(func() {
		folder = autoFolder()
		replaced := make(map[string]bool)
		for _, certificate := range autoCertificates { // The newest first
			shard := autocert.ShardKey(certificate.Group, certificate.Shard)
			if replaced[shard] {
				continue
			}
			replaced[shard] = true
			its := !now.Before(certificate.CheckAt) || certificate.CheckAt.After(now.Add(24*time.Hour)) // Noted with a wrong clock
			if autoActive() && certificate.CA == autoDirectory && its && now.Before(certificate.Leaf.NotAfter) {
				due = append(due, certificate)
			}
		}
	})
	for _, certificate := range due {
		if autoClient == nil || autoClient.Directory != autoDirectory {
			autoClient, autoAccountIn = autocert.NewClient(autoDirectory, serverName+"/"+turboVersion), ""
			autoClient.PollInterval = autoPollInterval
		}
		limited, cancel := context.WithTimeout(ctx, time.Minute)
		renewal, err := autoClient.GetRenewalInfo(limited, certificate.Leaf)
		cancel()
		if ctx.Err() != nil {
			return
		}
		checked := *certificate
		if checked.CheckAt = now.Add(autoCheckEvery); err == nil {
			noteRenewal(&checked, renewal, now)
		}
		replaced := false
		withGlobalLock(func() {
			if at := slices.Index(autoCertificates, certificate); at >= 0 {
				autoCertificates[at], replaced = &checked, true
			}
		})
		if replaced {
			if saveErr := saveAutoFile(folder, checked.ID, &checked); saveErr != nil {
				slog.Warn("An automatic certificate can't be saved", "file", folder+checked.ID, "error", saveErr)
			}
		}
		if err != nil {
			slog.Info("The certificate authority didn't say when to renew a certificate: its usual date stays", "names", strings.Join(checked.Leaf.DNSNames, ","), "error", err)
			if !errors.Is(err, acme.ErrUnsupported) {
				return
			}
		}
	}
}

// publishChangedNames puts in use the certificates of the store for the names that came back, as an alias that is added
// again or a site whose folder is there again, and takes the expired ones from those that can't go on with them: nothing
// else publishes them.
func publishChangedNames() {
	changed := false
	withReadLock(func() {
		if len(autoCertificates) == 0 {
			return
		}
		hosts, panelHosts, now := autoHosts(), panelAccess.Load().hosts, time.Now()
		for _, certificate := range autoCertificates {
			valid := certificateValid(certificate.TLS, now)
			for _, name := range certificate.Leaf.DNSNames {
				if used := certificateFor(name); valid && used == nil || !valid && used == certificate.TLS {
					changed = changed || mayUseAuto(name, valid, hosts, panelHosts) == valid
				}
			}
		}
	})
	if changed {
		withGlobalLock(publishCertificates)
	}
}

// autoKeptExpired is how long an expired certificate stays in the store.
const autoKeptExpired = 30 * 24 * time.Hour

func deleteExpiredAuto() {
	var expired []string
	old := func(certificate *autocert.Certificate) bool {
		return time.Since(certificate.Leaf.NotAfter) > autoKeptExpired
	}
	var folder string
	withReadLock(func() {
		folder = autoFolder()
		for _, certificate := range autoCertificates {
			if old(certificate) {
				expired = append(expired, certificate.ID)
			}
		}
	})
	if len(expired) == 0 {
		return
	}
	withGlobalLock(func() {
		autoCertificates = slices.DeleteFunc(slices.Clone(autoCertificates), old)
		publishCertificates()
	})
	for _, name := range expired {
		_ = os.Remove(folder + name)
	}
}

// warnAutoCertificatesEnding logs the automatic certificates in use that should have been renewed by now. It runs daily.
func warnAutoCertificatesEnding() {
	now := time.Now()
	var ending []*autocert.Certificate
	withReadLock(func() {
		served := make(map[*tls.Certificate]bool)
		if byName := certificatesByName.Load(); byName != nil {
			for _, cert := range *byName {
				served[cert] = true
			}
		}
		for _, certificate := range autoCertificates {
			if served[certificate.TLS] && certificateExpiresSoon(certificate.Leaf, now) {
				ending = append(ending, certificate)
			}
		}
	})
	for _, certificate := range ending {
		attributes := append([]any{"names", strings.Join(certificate.Leaf.DNSNames, ",")}, expiryAttributes(certificate.Leaf.NotAfter)...)
		slog.Warn("An automatic certificate expires soon, and it couldn't be renewed", attributes...)
	}
}
