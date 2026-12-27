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

// A rewrite is for a folder or a file of its site, and takes every path that opens it, however it is written: one that it
// didn't take would be served as if the rewrite weren't there. Which names are the same one is for the disk to say, and each
// kind has its rules. Windows and macOS ignore capitals. macOS, a folder with casefold (Linux) and a ZFS with normalization
// take a letter and its accent apart for the letter that has it; the first two, "ß" for "ss"; and that folder and HFS+
// don't look at some invisible characters. So the disk is asked. What rewrite finds by itself needs no question: the path
// as it is written and, where names fold, in other capitals. Of the other rewrites, those that look like the path are
// looked for (rewriteLookalikes), and the disk says whether both open the same, without the global lock (diskLookup).
// Nearly every path looks like none, and nothing is asked.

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

// diskLookup is how resolveRequest asks for what only the disk knows, which is never looked at with the global lock held: it
// leaves the question and returns nil, and its next pass has the answer. Each question is asked once.
type diskLookup struct {
	acme       acmeLookup
	lookalikes lookalikeLookup
}

// answer looks at what the last pass of resolveRequest asked for, if anything: then it reports true, and another pass goes
// on with it. Callers don't hold the global lock.
func (look *diskLookup) answer() bool {
	if acme := &look.acme; acme.path != "" && !acme.checked {
		info, err := siteDirStat(acme.path)
		acme.checked, acme.exists = true, err == nil && info.Mode().IsRegular()
		return true
	}
	if lookalikes := &look.lookalikes; len(lookalikes.rewrites) > 0 && !lookalikes.answered {
		lookalikes.compare()
		return true
	}
	return false
}

// acmeLookup asks whether the file of an ACME challenge, path, exists.
type acmeLookup struct {
	path            string
	checked, exists bool
}

// lookalike is a rewrite that looks like the path asked for, or like one of its folders.
type lookalike struct {
	source string // The path that the rewrite takes, as it is written
	asked  string // The path asked for, or its folder
}

// lookalikeLookup asks which of the rewrites that look like a path is for what the path opens in root, the content folder of
// the site: the first of them, in the order in which they go.
type lookalikeLookup struct {
	root     string
	rewrites []lookalike
	answered bool
	others   []lookalike // Those known to be for something else
}

// compare finds the rewrites that go before the first that is for what the path opens. If the folder can't be opened, none
// is known to be for something else.
func (lookup *lookalikeLookup) compare() {
	lookup.answered = true
	content, err := os.OpenRoot(lookup.root)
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

// first returns the path that the first of these rewrites takes, without those known to be for something else, or "". One
// that wasn't asked about (it was added meanwhile) counts, as one that can't be known: a rewrite that closes a folder isn't
// left out for that.
func (lookup *lookalikeLookup) first(rewrites []lookalike) string {
	for _, rewrite := range rewrites {
		if !slices.Contains(lookup.others, rewrite) {
			return rewrite.source
		}
	}
	return ""
}

// opensTheSame reports whether two paths of a site open the same file or folder, through the Root that serves it, or that
// can't be known: an error that doesn't say that there is nothing by one of them (contentMissing). It is a variable so that
// the tests can answer as a disk that isn't there.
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

// sameFileInfo is os.SameFile, which goes by the number that the disk gives each file. It is a variable so that the tests can
// have a disk that gives one to each name of a file.
var sameFileInfo = os.SameFile

// listedApart reports whether two names that look alike, and open files with different numbers, are two files: where they
// differ, some name of the one asked for is in the list of its folder as it is written. Some disks give each name of a file a
// number of its own (a network share mounted with noserverino, the shared folders of VirtualBox), and their folders list
// only the name that it has. What can't be listed isn't known to be another file.
func listedApart(content *os.Root, asked string, source string) bool {
	folder, names, sourceNames := ".", strings.Split(asked, "/"), strings.Split(source, "/")
	if len(names) != len(sourceNames) { // A last name that leaves nothing in the key: one of them is inside the other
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

// folderLists reports whether a folder has an entry called name, written so.
func folderLists(content *os.Root, folder string, name string) bool {
	opened, err := content.Open(folder)
	if err != nil {
		return false
	}
	defer opened.Close()
	for {
		names, err := opened.Readdirnames(256)
		if slices.Contains(names, name) {
			return true
		}
		if err != nil { // The end, or what can't be read
			return false
		}
	}
}

// rewriteLookalikes returns the rewrites of a site that look like a decoded, clean request path or like one of its folders,
// and go before the one that rewrite found for it (matched, or ""), in the order in which rewrite looks for them: those of
// the path itself, of the folder named without its final "/", and of each folder that contains it, longest first. Those
// that look like each other go in byte order. Callers hold the global lock, for reading or for writing.
func rewriteLookalikes(path string, matched string, domain string, subdomain string) []lookalike {
	rewrites := sitesMap[domain][subdomain]
	if len(rewrites) == 0 || matched == path {
		return nil
	}
	alike := lookalikeRewritesOf(domain, subdomain)
	if len(alike.byKey) == 0 && isLookalikeKey(path) { // Each is its own key: another one would have another key
		return nil
	}
	taken := 0 // How much of the path the rewrite found takes: only a longer one goes before it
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
	key, end := make([]byte, 0, 128), 0 // Those of the path up to each name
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

// lookalikeRewrites are the rewrites of a site by their lookalikeKey, in byte order: those of the keys that some rewrite isn't
// written as. Any other key has at most the rewrite written as it, which isn't here. longest is the length of the longest key
// of all.
type lookalikeRewrites struct {
	byKey   map[string][]string
	longest int
}

func newLookalikeRewrites(rewrites map[string]string) *lookalikeRewrites {
	alike := &lookalikeRewrites{byKey: make(map[string][]string)}
	for source := range rewrites {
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
	return alike
}

// lookalikeRewritesOf returns the lookalikeRewrites of a site: those kept since the last write lock, made by the first
// request that needs them. Callers hold the global lock, for reading or for writing.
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

// lookalikeKey returns what is left of a path without what some file system doesn't look at when it compares two names: its
// capitals, its accents, its invisible characters, and whether its letters are written with others that stand for them
// ("ß", a ligature, a wide form). Two paths that a file system takes for one have the same key, and two that have the same
// may be different ones: it only says what to ask. A path that is its own key, as most are, is returned as it is.
func lookalikeKey(path string) string {
	if isLookalikeKey(path) {
		return path
	}
	return string(appendLookalikeKey(make([]byte, 0, len(path)), path, math.MaxInt))
}

// isLookalikeKey reports whether a path is its own lookalikeKey at first sight: ASCII without capitals.
func isLookalikeKey(path string) bool {
	for i := 0; i < len(path); i++ {
		if c := path[i]; c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			return false
		}
	}
	return true
}

// appendLookalikeKey appends the lookalikeKey of a path to key: what each of its characters gives, one after the other, and
// only a "/" gives a "/". Once key is longer than enough it leaves the rest, so that a request can't make it work for more
// than the rewrites need.
func appendLookalikeKey(key []byte, path string, enough int) []byte {
	var parts []byte // What a character is made of
	for size := 0; path != "" && len(key) <= enough; path = path[size:] {
		if path[0] < utf8.RuneSelf {
			key, size = utf8.AppendRune(key, foldRune(rune(path[0]))), 1
			continue
		}
		_, size = utf8.DecodeRuneInString(path)
		parts = customNetHttp.NFKD.AppendString(parts[:0], path[:size])
		for _, r := range string(parts) {
			// Every mark, the accents among them: the systems that take some for others, or put them in order, don't do it
			// alike. But the iota written below, which folds to an iota.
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
