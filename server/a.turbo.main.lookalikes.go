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

// A rewrite takes every path that opens its folder or file, however it is written: one that it missed would be served
// as if the rewrite weren't there. Which names are the same is for the disk to say: some ignore capitals, take a letter
// and its accent apart for the letter that has it, or "ß" for "ss", or ignore some invisible characters.
//
// rewrite finds by itself the path as it is written and, where names fold, in other capitals. The other rewrites that
// look like it are found here, and the disk says, without the global lock, whether both open the same. Nearly every
// path looks like none, and nothing is asked.

import (
	"math"
	"os"
	pathpkg "path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"turbo/customNetHttp"
)

// diskLookup is how resolveRequest, which holds the global lock, asks for what only the disk knows: it leaves the
// question here, once, and its next pass has the answer.
type diskLookup struct {
	acme       acmeLookup
	lookalikes lookalikeLookup
}

// answer looks at what the last pass of resolveRequest asked for, and reports whether it asked, for another pass.
// Callers don't hold the global lock.
func (look *diskLookup) answer() bool {
	if acme := &look.acme; acme.path != "" && !acme.checked {
		there := func(path string) bool {
			info, err := siteDirStat(path)
			return err == nil && info.Mode().IsRegular()
		}
		acme.own = there(ownChallengeFilePath(acme.path))
		acme.checked, acme.exists = true, acme.own || there(acme.path)
		return true
	}
	if lookalikes := &look.lookalikes; len(lookalikes.rewrites) > 0 && !lookalikes.answered {
		lookalikes.compare()
		return true
	}
	return false
}

// acmeLookup asks whether the file of an ACME challenge exists: path, in the @ of the site, where another client than
// Turbo's Certbot may leave it, or the one of Turbo's (own).
type acmeLookup struct {
	path                 string
	checked, exists, own bool
}

// lookalike is a rewrite that looks like the path asked for, or like one of its folders.
type lookalike struct {
	source string // As the rewrite is written
	asked  string // The path asked for, or its folder
}

// lookalikeLookup asks which of these rewrites, in order, is the first for what the path opens in root, the content
// folder of the site.
type lookalikeLookup struct {
	root     string
	rewrites []lookalike
	answered bool
	others   []lookalike // Those known to be for something else
}

// compare leaves in others the rewrites before the first that is for what the path opens; none, if the folder can't be
// opened.
func (lookup *lookalikeLookup) compare() {
	lookup.answered = true
	content, err := openContent(lookup.root)
	if err != nil {
		return
	}
	defer content.Close()
	for i, rewrite := range lookup.rewrites {
		if opensTheSame(content, rewrite.asked, rewrite.source) {
			return
		}
		lookup.others = lookup.rewrites[:i+1]
	}
}

// first returns the source of the first rewrite that isn't known to be for something else, or "". One added meanwhile
// counts: a rewrite that closes a folder isn't left out for what isn't known.
func (lookup *lookalikeLookup) first(rewrites []lookalike) string {
	for _, rewrite := range rewrites {
		if !slices.Contains(lookup.others, rewrite) {
			return rewrite.source
		}
	}
	return ""
}

// opensTheSame reports whether two paths of a site open the same file or folder, or that can't be known. A variable for
// the tests.
var opensTheSame = func(content *os.Root, asked string, source string) bool {
	opened, err := content.Stat(rootName(asked))
	if err != nil {
		return !contentMissing(err)
	}
	rewritten, err := content.Stat(rootName(source))
	if err != nil {
		return !contentMissing(err)
	}
	return sameFileInfo(opened, rewritten) || !listedApart(content, rootName(asked), rootName(source))
}

// sameFileInfo is a variable for the tests.
var sameFileInfo = os.SameFile

// listedApart reports whether two names that look alike are two files, though their numbers differ. Some disks give
// each name of a file its own number (a network share mounted with noserverino, the shared folders of VirtualBox), but
// list only the name that it has: they are two if, where they differ, the one asked for is listed as written.
func listedApart(content *os.Root, asked string, source string) bool {
	folder, names, sourceNames := ".", strings.Split(asked, "/"), strings.Split(source, "/")
	if len(names) != len(sourceNames) { // A last name that leaves nothing in the key
		return true
	}
	for i, name := range names {
		if name != sourceNames[i] && folderLists(content, folder, name) {
			return true
		}
		folder = pathpkg.Join(folder, name)
	}
	return false
}

// folderLists reports whether a folder has an entry called exactly name; false if it can't be read.
func folderLists(content *os.Root, folder string, name string) bool {
	opened, err := notHeldUp(func() (*os.File, error) { return content.Open(folder) })
	if err != nil {
		return false
	}
	defer opened.Close()
	for {
		names, err := opened.Readdirnames(256)
		if slices.Contains(names, name) {
			return true
		}
		if err != nil {
			return false
		}
	}
}

// rewriteLookalikes returns the rewrites of a site that look like a decoded, clean request path or one of its folders,
// and go before the one that rewrite found (matched, or ""), in the order of rewrite. Those that look like each other
// go in byte order. Callers hold the global lock, for reading or for writing.
func rewriteLookalikes(path string, matched string, domain string, subdomain string) []lookalike {
	rewrites := sitesMap[domain][subdomain]
	if len(rewrites) == 0 || matched == path {
		return nil
	}
	alike := lookalikeRewritesOf(domain, subdomain)
	if len(alike.byKey) == 0 && isLookalikeKey(path) { // Path and rewrites are their own keys: none looks like it
		return nil
	}
	taken := 0 // Only a rewrite that takes more of the path goes before it
	if matched != "" {
		taken = matchedPrefixLength(path, matched)
	}
	if taken == len(path) {
		return nil
	}
	var found []lookalike // The last to go, first
	look := func(key []byte, asked string) {
		if sources := alike.byKey[string(key)]; sources != nil {
			for _, source := range slices.Backward(sources) {
				found = append(found, lookalike{source, asked})
			}
		} else if _, plain := rewrites[string(key)]; plain {
			found = append(found, lookalike{string(key), asked})
		}
	}
	key, end := make([]byte, 0, 128), 0 // The key of the path up to each name, and where it ends
	for name := range strings.SplitAfterSeq(path, "/") {
		key, end = appendLookalikeKey(key, name, alike.longest), end+len(name)
		if name == "" || len(key) > alike.longest { // Nothing after the final "/", or no rewrite is as long
			break
		}
		if end < len(path) {
			if end > 1 && end > taken { // The root is only itself
				look(key, path[:end])
			}
			continue
		}
		if taken < len(path) && !strings.HasSuffix(path, "/") {
			look(append(key, '/'), path)
		}
		look(key, path)
	}
	slices.Reverse(found)
	return found
}

// lookalikeRewrites are the rewrites of a site by lookalikeKey, in byte order, but for the keys whose only rewrite is
// written as them. longest is the length of the longest key of all. With a proxy among them, covering has them all by
// looseKey.
type lookalikeRewrites struct {
	byKey    map[string][]string
	longest  int
	covering map[string][]string
}

func newLookalikeRewrites(rewrites map[string]string) *lookalikeRewrites {
	alike := &lookalikeRewrites{byKey: make(map[string][]string)}
	proxied := false
	for source, target := range rewrites {
		proxied = proxied || isProxy(target)
		key := lookalikeKey(source)
		alike.longest = max(alike.longest, len(key))
		if key != source {
			alike.byKey[key] = append(alike.byKey[key], source)
		}
	}
	for key, sources := range alike.byKey {
		if _, plain := rewrites[key]; plain {
			sources = append(sources, key)
		}
		slices.Sort(sources)
		alike.byKey[key] = sources
	}
	if proxied {
		alike.covering = make(map[string][]string, len(rewrites))
		for source := range rewrites {
			key, _ := looseKey(source)
			alike.covering[key] = append(alike.covering[key], source)
		}
		for _, sources := range alike.covering { // Always the same, as keptViewCheck needs
			slices.Sort(sources)
		}
	}
	return alike
}

// lookalikeRewritesOf returns the lookalikeRewrites of a site, kept until the next write lock. Callers hold the global
// lock, for reading or for writing.
func lookalikeRewritesOf(domain string, subdomain string) *lookalikeRewrites {
	kept := viewsKept()
	if kept == nil {
		return newLookalikeRewrites(sitesMap[domain][subdomain])
	}
	site := rewriteSite{domain, subdomain}
	if alike, found := kept.lookalikeRewrites.Load(site); found {
		if keptViewCheck != nil {
			keptViewCheck("the lookalike rewrites of "+subdomain+"/"+domain, alike, func() any { return newLookalikeRewrites(sitesMap[domain][subdomain]) })
		}
		return alike.(*lookalikeRewrites)
	}
	alike, _ := kept.lookalikeRewrites.LoadOrStore(site, newLookalikeRewrites(sitesMap[domain][subdomain]))
	return alike.(*lookalikeRewrites)
}

// lookalikeKey returns a path without what some file system ignores in a name: capitals, accents, invisible characters,
// and letters written with others that stand for them ("ß", a ligature, a wide form). Two paths that a file system
// takes for one have the same key; two with the same key may be different: it only says what to ask.
func lookalikeKey(path string) string {
	if isLookalikeKey(path) {
		return path
	}
	return string(appendLookalikeKey(make([]byte, 0, len(path)), path, math.MaxInt))
}

// isLookalikeKey reports whether a path is its own lookalikeKey at first sight.
func isLookalikeKey(path string) bool {
	for i := 0; i < len(path); i++ {
		if c := path[i]; c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			return false
		}
	}
	return true
}

// appendLookalikeKey appends the lookalikeKey of a path to key. It stops once key is longer than enough, so that a
// request can't make it work for more than the rewrites need.
func appendLookalikeKey(key []byte, path string, enough int) []byte {
	var parts []byte
	for size := 0; path != "" && len(key) <= enough; path = path[size:] {
		if path[0] < utf8.RuneSelf {
			key, size = utf8.AppendRune(key, foldRune(rune(path[0]))), 1
			continue
		}
		_, size = utf8.DecodeRuneInString(path)
		parts = customNetHttp.NFKD.AppendString(parts[:0], path[:size])
		for _, r := range string(parts) {
			// Every mark goes, as file systems don't agree on them, but the iota subscript, which folds with the iota.
			if r >= utf8.RuneSelf && r != '\u0345' && unicode.In(r, unicode.M, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point) {
				continue
			}
			switch r = foldRune(r); {
			case r == '/': // Inside a character ("℅"), where it separates no folders
				key = append(key, ':')
			case r == 'ß': // The only letter that folds to two and isn't made of them
				key = append(key, "ss"...)
			case r == 'ı': // Without a dot: its capital is the I
				key = append(key, 'i')
			case 'Ⴀ' <= r && r <= 'Ⴥ': // For HFS+, the capitals of today's Georgian letters
				key = utf8.AppendRune(key, r-'Ⴀ'+'ა')
			default:
				key = utf8.AppendRune(key, r)
			}
		}
	}
	return key
}
