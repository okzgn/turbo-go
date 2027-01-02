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

// The folders of a site in which its scripts can write ("D"), on every system. What gives each site its user and its
// permissions is in a.turbo.main.sites.linux.go; the other systems don't have it (a.turbo.main.root.other.go).

import (
	"io/fs"
	"net/url"
	"path"
	"slices"
	"strings"

	"turbo/customNetHttp"
)

// maxWritableBytes bounds "D": a longer one couldn't be asked of the root process.
const maxWritableBytes = 4096

const wholePublicFolder = "/" // In "D", all of the @ of the site

// scriptStarter starts a program that runs the scripts of a site, as TurboStartProgram, which nil stands for.
type scriptStarter func(customNetHttp.TurboProgram) (customNetHttp.TurboProcess, error)

// validWritableFolder says whether folder can be one of "D": a path inside the @, or all of it.
func validWritableFolder(folder string) bool {
	return folder == wholePublicFolder || folder != "." && fs.ValidPath(folder) && textAllowed(folder, false) && !strings.ContainsAny(folder, ",\\")
}

// cleanWritable reads a "D" as someone writes it: folders separated by commas, each with or without a "/" at its ends.
// It returns them in order and once each, as they are kept.
func cleanWritable(value string) (writable string, valid bool) {
	var folders []string
	for folder := range strings.SplitSeq(value, ",") {
		folder = strings.TrimSpace(folder)
		if folder == "" {
			continue
		}
		// Each one by itself, without its spaces: Clean would make something else of a "..", up to all of the @.
		if slices.ContainsFunc(strings.Split(folder, "/"), func(name string) bool { return strings.TrimSpace(name) == ".." }) {
			return "", false
		}
		if folder = strings.TrimPrefix(path.Clean("/"+folder), "/"); folder == "" {
			folder = wholePublicFolder
		}
		if !validWritableFolder(folder) {
			return "", false
		}
		folders = append(folders, folder)
	}
	if slices.Contains(folders, wholePublicFolder) { // The others are inside it
		folders = []string{wholePublicFolder}
	}
	slices.Sort(folders)
	writable = strings.Join(slices.Compact(folders), ",")
	return writable, len(writable) <= maxWritableBytes
}

// writableFolders are the folders of a "D" as it is kept.
func writableFolders(writable string) []string {
	if writable == "" {
		return nil
	}
	return strings.Split(writable, ",")
}

// writableOfOldSection gives a site whose section comes from a version without "D", and has preprocessors, what its
// scripts could write until then: all of its @. Callers hold the global lock.
func writableOfOldSection(section map[string]interface{}, domain string, subdomain string) {
	settings, _ := section["!"].(map[string]interface{})
	siteKey := joinedSite(subdomain, domain)
	if _, written := settings["D"]; !written && len(preprocessors[siteKey]) > 0 && siteSSLConfig[siteKey] != nil {
		siteSSLConfig[siteKey].writable = wholePublicFolder
	}
}

// siteOfFolder is the site, or the subdomain, that has a folder of the sites directory: shop.example.com, of
// "example.com/shop".
func siteOfFolder(folder string) string {
	domain, subdomain, _ := strings.Cut(folder, "/")
	return putWildcards(joinedSite(subdomain, domain))
}

// siteSettingsForPanel is createSiteSettingsList for the panel, which also gets the user of the site: "U", its name;
// "UI", the site that it is of, if it is that of another one; and "UK", whether it has a password. turbo.config doesn't
// have them: only the root process says which user a site has. Callers hold the global lock.
func siteSettingsForPanel(domain string, subdomain string, aliases []string) string {
	settings, hasSettings := strings.CutSuffix(createSiteSettingsList(joinedSite(subdomain, domain)), "\"}")
	if !hasSettings {
		return settings
	}
	name, of, withPassword := siteUserShown(strings.TrimSuffix(siteFolder(domain, subdomain), "/"))
	password := "0"
	if withPassword {
		password = "1"
	}
	return settings + "\",\"U\":" + jsonString(url.QueryEscape(name)) + ",\"UI\":" + jsonString(url.QueryEscape(siteOfFolder(of))) + ",\"UK\":" + jsonString(password) + autoStatusJSON(domain, subdomain, aliases) + "}"
}
