//go:build linux || windows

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

// The user and the permissions of each site, in the web process. The root process gives each site its user
// (a.turbo.main.root.users.go), and this one sees that its folders have the permissions of that user, which each system
// sets in its own way (a.turbo.main.sites.linux.go, a.turbo.main.sites.windows.go).
//
// Everything rests on the @ of a site: only Turbo and the user of the site can enter it. The site can read what it has
// inside but not change it, except in the folders of its "D". The permissions are set in the background. Until they are,
// or if someone changes those of the @, the scripts of the site wait.

import (
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"turbo/customNetHttp"
)

// siteAccess is what is known of the user and the permissions of a site.
type siteAccess struct {
	account  siteUser // Its number is 0 until the root process says it
	owner    string   // The site that it is the user of: this one or, for a subdomain, the one above
	writable string   // The "D" that the permissions were set for
	set      bool     // They were
	setting  bool     // They are being, or wait for their turn
	problem  string   // Why they couldn't be. They are tried again with the next review, and not with each request
	foreign  string   // On Linux, the number of who has the @, if it is someone else, and it stays as it is
	through  string   // The site whose user runs the scripts of this one, as its @ is the same folder, or has this one's inside
}

// siteAccesses are those of the active sites, by folder ("example.com/shop"), in the sites directory dir.
var siteAccesses = struct {
	sync.Mutex
	dir   string
	sites map[string]*siteAccess
}{sites: map[string]*siteAccess{}}

// accessTurns has a place for each site whose permissions may be set at once.
var accessTurns = make(chan struct{}, 4)

// sitesHaveUsers says whether each site has its user: with a root process that can give them.
func sitesHaveUsers() bool { return rootProcess != nil && isolation().notice == "" }

// siteScripts is what runs the scripts of a site, which user, and whether they can run yet. "" is Turbo's own user.
func siteScripts(site string, writable string) (start scriptStarter, account string, ready bool) {
	if !sitesHaveUsers() {
		return nil, "", true
	}
	account, site, ready = readySite(site, writable)
	if !ready {
		return nil, "", false
	}
	root := rootProcess
	return func(program customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error) {
		return root.run(site, program)
	}, account, true
}

// readySite looks at the @ of a site: if its permissions are those of its user, it returns the number of that user, and
// the site to start its programs for. If not, they are set in the background.
func readySite(site string, writable string) (account string, runSite string, ready bool) {
	dir := sitesDir.Get()
	public := dir + site + "/" + publicDirName
	info, err := os.Stat(public)
	if err != nil { // An upload may be replacing it
		return "", "", false
	}
	siteAccesses.Lock()
	access := accessLocked(dir, site)
	through := access.through
	if through == "" {
		defer siteAccesses.Unlock()
		if access.set && access.writable == writable && access.right(public, info) {
			return strconv.FormatUint(uint64(access.account.ID), 10), site, true
		}
		if access.problem == "" {
			access.start(dir, site, writable)
		}
		return "", "", false
	}
	siteAccesses.Unlock()
	return readySite(through, writableOfSites()[through]) // Which isn't through another one
}

// writableOfSites is the "D" of each active site, by its folder: "example.com", or "example.com/shop".
func writableOfSites() map[string]string {
	sites := map[string]string{}
	withReadLock(func() {
		for domain, subdomains := range sitesMap {
			for subdomain := range subdomains {
				sites[strings.TrimSuffix(siteFolder(domain, subdomain), "/")] = settingsOf(joinedSite(subdomain, domain)).writable
			}
		}
	})
	return sites
}

// accessLocked is what is known of a site. Callers hold siteAccesses.
func accessLocked(dir string, site string) *siteAccess {
	if siteAccesses.dir != dir {
		siteAccesses.dir, siteAccesses.sites = dir, map[string]*siteAccess{}
	}
	access := siteAccesses.sites[site]
	if access == nil {
		access = &siteAccess{}
		siteAccesses.sites[site] = access
	}
	return access
}

// start sets the permissions of a site in the background, if that isn't being done. Callers hold siteAccesses.
func (access *siteAccess) start(dir string, site string, writable string) {
	if access.setting {
		return
	}
	access.setting = true
	go func() {
		accessTurns <- struct{}{}
		defer func() { <-accessTurns }()
		found, err := setSiteAccess(dir, site, writable)
		siteAccesses.Lock()
		defer siteAccesses.Unlock()
		before := access.problem
		if err != nil {
			found = siteAccess{problem: err.Error()}
		}
		*access = found
		if err != nil && found.problem != before {
			slog.Error("The user of a site, or its permissions, can't be set: its scripts aren't run. It is tried again every 30 s", "site", site, "error", err)
		}
	}()
}

// inFolders says whether a path is one of folders, or is in one of them. "/" has everything.
func inFolders(path string, folders []string) bool {
	return slices.ContainsFunc(folders, func(folder string) bool {
		return folder == wholePublicFolder || path == folder || strings.HasPrefix(path, folder+"/")
	})
}

// sharedPublicFolder is the site whose user runs the scripts of site, or "": the @ of one of them is a link, or its
// folder is, and it is that of the other or is inside it.
func sharedPublicFolder(dir string, site string) string {
	real := func(site string) (folder string, linked bool) {
		folder, err := realFolder(dir + site + "/" + publicDirName)
		if err != nil {
			return "", false
		}
		base, err := realFolder(dir)
		return folder, err != nil || !sameName(folder, base+"/"+site+"/"+publicDirName)
	}
	folder, linked := real(site)
	if !linked {
		return ""
	}
	best, bestFolder, bestLinked := site, folder, true
	for other := range writableOfSites() {
		theirs, linked := real(other)
		if other == site || theirs == "" || folder != theirs && !strings.HasPrefix(folder, theirs+"/") {
			continue
		}
		switch {
		case len(theirs) != len(bestFolder): // The outer one: both are above folder
			if len(theirs) > len(bestFolder) {
				continue
			}
		case linked != bestLinked:
			if linked {
				continue
			}
		case other > best:
			continue
		}
		best, bestFolder, bestLinked = other, theirs, linked
	}
	if best == site {
		return ""
	}
	return best
}

// reviewSites looks at the permissions of every site, at the start and every 30 seconds, and sets what isn't right: a
// site may be new, or someone may have changed them by hand.
func reviewSites() {
	if !sitesHaveUsers() {
		return
	}
	dir, sites := sitesDir.Get(), writableOfSites()
	for site, writable := range sites {
		public := dir + site + "/" + publicDirName
		info, err := os.Stat(public)
		if err != nil {
			continue // An upload is replacing it, or the site has gone
		}
		given := writableGiven(public, writable)
		siteAccesses.Lock()
		access := accessLocked(dir, site)
		if !access.setting && (access.through != "" || !access.set || access.writable != writable || !access.right(public, info) || access.foreign == "" && !given) {
			access.start(dir, site, writable)
		}
		siteAccesses.Unlock()
	}
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	for site, access := range siteAccesses.sites {
		if _, active := sites[site]; !active && !access.setting {
			delete(siteAccesses.sites, site)
		}
	}
}

// sitesDirChanged has the root process take the sites directory in use, once Turbo has started, and says again whether
// its sites have users.
func sitesDirChanged() {
	if rootProcess == nil || isolationInUse.Load() == nil {
		return
	}
	decideIsolation()
	siteAccesses.Lock()
	siteAccesses.sites = map[string]*siteAccess{} // What was asked for meanwhile, of a directory that the root process didn't have
	siteAccesses.Unlock()
	reviewSites()
}

// settleSite has a site with its user and its permissions, and waits for them for a while. It returns what the panel
// says if they can't be set, or "".
func settleSite(site string) string {
	if !sitesHaveUsers() {
		return ""
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		dir, writable := sitesDir.Get(), writableOfSites()[site]
		if _, _, ready := readySite(site, writable); ready {
			return ""
		}
		siteAccesses.Lock()
		problem := accessLocked(dir, site).problem
		siteAccesses.Unlock()
		if problem != "" {
			return ", but its scripts won't run for now: its user can't be set (" + problem + ")"
		}
		if time.Now().After(end) {
			return ", but its scripts won't run for now: its user is still being set"
		}
	}
}

// resetSiteAccess has the permissions of a site set again, also if they seem right.
func resetSiteAccess(site string) {
	if !sitesHaveUsers() {
		return
	}
	siteAccesses.Lock()
	defer siteAccesses.Unlock()
	access := accessLocked(sitesDir.Get(), site)
	access.set, access.problem = false, ""
}

// permissionsOfUpload sets those of the folder of an upload before it takes the place of the @ of a site. If they can't
// be, the upload goes on, and the scripts of the site wait for them.
func permissionsOfUpload(site string, folder string, writable string) {
	if !sitesHaveUsers() {
		return
	}
	answer, err := rootProcess.ask(rootRequest{Do: "user", Site: site})
	if err == nil {
		access := siteAccess{account: siteUser{Name: answer.User, ID: answer.Number}, writable: writable}
		err = access.setPermissions(site, strings.TrimSuffix(folder, "/"), true)
	}
	if err != nil {
		slog.Warn("The permissions of an upload can't be set: the scripts of its site wait until they are", "site", site, "error", err)
	}
}

// endSiteScripts ends what the scripts of a site that was deleted, and of its subdomains, have running.
func endSiteScripts(site string) {
	if !sitesHaveUsers() {
		return
	}
	if _, err := rootProcess.ask(rootRequest{Do: "end", Site: site}); err != nil {
		slog.Warn("What the scripts of a deleted site have running can't be ended", "site", site, "error", err)
	}
}
