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

// What is made from the state of the sites for their requests, kept until the next write lock.

import (
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"turbo/customNetHttp"
)

// stateLock is a sync.RWMutex that counts its write locks. generation is odd while it is write-locked, and another one
// after each: what was read under a read lock is still true while it is the same. TryLock is here because that of
// RWMutex wouldn't count.
type stateLock struct {
	sync.RWMutex
	generation atomic.Uint64
}

func (lock *stateLock) Lock() {
	lock.RWMutex.Lock()
	lock.generation.Add(1)
}

func (lock *stateLock) TryLock() bool {
	if !lock.RWMutex.TryLock() {
		return false
	}
	lock.generation.Add(1)
	return true
}

// Unlock counts before it releases the lock: no reader gets the changed state with the old generation.
func (lock *stateLock) Unlock() {
	lock.generation.Add(1)
	lock.RWMutex.Unlock()
}

// siteView is what a site serves its requests with, copied from the shared state. The plans of its requests share it
// without the lock: nothing changes one once it is made.
type siteView struct {
	mimeTypes         map[string]string
	preprocessors     map[string]string
	headers           map[string]string
	headerExpressions []headerExpression // By name
	brokenHeader      string             // The first whose expression doesn't compile; brokenWhy says why
	brokenWhy         string
	vary              []string // What the expressions of the headers read
	indexes           []string
	precompressed     bool
	writable          string // "D"
}

// newSiteView makes the view of the site of siteKey ("sub.example.com", or "example.com" for the domain). Callers hold
// the global lock.
func newSiteView(siteKey string) *siteView {
	view := &siteView{
		mimeTypes:     cloneOrNil(mimeTypes[siteKey]),
		preprocessors: cloneOrNil(preprocessors[siteKey]),
		precompressed: settingsOf(siteKey).precompressed,
		writable:      settingsOf(siteKey).writable,
	}
	view.headers, view.headerExpressions, view.brokenHeader, view.brokenWhy, view.vary = siteHeaderExpressions(customHeaders[siteKey])
	if len(indexFiles[siteKey]) > 0 {
		view.indexes = orderedIndexes(siteKey)
	}
	return view
}

// siteViews is what was made from the state since the write lock that left generation. It has at most an entry for each
// site or rewrite: the Host of a request is never a key.
type siteViews struct {
	generation         uint64
	bySiteKey          sync.Map // string → *siteView
	foldedRewrites     sync.Map // rewriteSite → map[string]string
	lookalikeRewrites  sync.Map // rewriteSite → *lookalikeRewrites
	rewriteExpressions sync.Map // Source of a rewrite's expression → compiledExpression
	proxyExpressions   sync.Map // The same of those of the proxies, which don't take the same
}

// rewriteSite is the domain and the subdomain of a site in sitesMap.
type rewriteSite struct{ domain, subdomain string }

var keptSiteViews atomic.Pointer[siteViews]

// keptViewCheck is a hook for the tests, which compare what is kept with one made anew. It runs with the lock of the
// caller.
var keptViewCheck func(name string, kept any, fresh func() any)

// viewsKept returns the views of this generation, or nil for a caller that has the write lock: it may be changing the
// state. Callers hold the global lock.
func viewsKept() *siteViews {
	generation := globalMutex.generation.Load()
	if generation&1 == 1 {
		return nil
	}
	kept := keptSiteViews.Load()
	if kept == nil || kept.generation != generation {
		// The others that hold the read lock are of the same generation, and take the new ones
		fresh := &siteViews{generation: generation}
		if keptSiteViews.CompareAndSwap(kept, fresh) {
			return fresh
		}
		if kept = keptSiteViews.Load(); kept.generation != generation {
			return nil
		}
	}
	return kept
}

// siteViewOf returns the view of the site of siteKey, kept until the next write lock. Callers hold the global lock, for
// reading or for writing.
func siteViewOf(siteKey string) *siteView {
	kept := viewsKept()
	if kept == nil {
		return newSiteView(siteKey)
	}
	if view, found := kept.bySiteKey.Load(siteKey); found {
		if keptViewCheck != nil {
			keptViewCheck("the view of "+siteKey, view, func() any { return newSiteView(siteKey) })
		}
		return view.(*siteView)
	}
	view, _ := kept.bySiteKey.LoadOrStore(siteKey, newSiteView(siteKey))
	return view.(*siteView)
}

// foldKey returns a key that two texts share exactly when strings.EqualFold takes them for equal (with foldNormalizes,
// their NFC). What isn't UTF-8 becomes U+FFFD, as EqualFold reads it.
func foldKey(s string) string {
	if foldNormalizes {
		s = nfcOf(s)
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			var folded strings.Builder
			folded.Grow(len(s))
			folded.WriteString(s[:i])
			for _, r := range s[i:] {
				folded.WriteRune(foldRune(r))
			}
			return folded.String()
		}
	}
	return s
}

// foldNormalizes is set on macOS, whose file system takes a letter and its accent written apart (NFD) for the letter
// that has it (NFC): "/cafe%CC%81/" opens the folder of "/café/", and must take its rewrites.
var foldNormalizes = runtime.GOOS == "darwin"

// nfcOf is s in the Unicode normalization form C, where ASCII is already.
func nfcOf(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return customNetHttp.NFC.String(s)
		}
	}
	return s
}

// foldRune returns the character that stands for those that differ from r only in case: the ASCII lower-case letter
// among them, or else the first.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}
	first := r
	for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
		first = min(first, next)
	}
	if 'A' <= first && first <= 'Z' {
		return first + 'a' - 'A'
	}
	return first
}

// newFoldedRewrites returns the rewrites by foldKey: of those that differ only in case, the first in byte order.
func newFoldedRewrites(rewrites map[string]string) map[string]string {
	folded := make(map[string]string, len(rewrites))
	for candidate := range rewrites {
		key := foldKey(candidate)
		if current, taken := folded[key]; !taken || candidate < current {
			folded[key] = candidate
		}
	}
	return folded
}

// foldedRewritesOf returns the newFoldedRewrites of a site, kept until the next write lock. Callers hold the global
// lock, for reading or for writing.
func foldedRewritesOf(domain string, subdomain string) map[string]string {
	kept := viewsKept()
	if kept == nil {
		return newFoldedRewrites(sitesMap[domain][subdomain])
	}
	site := rewriteSite{domain, subdomain}
	if folded, found := kept.foldedRewrites.Load(site); found {
		if keptViewCheck != nil {
			keptViewCheck("the folded rewrites of "+subdomain+"/"+domain, folded, func() any { return newFoldedRewrites(sitesMap[domain][subdomain]) })
		}
		return folded.(map[string]string)
	}
	folded, _ := kept.foldedRewrites.LoadOrStore(site, newFoldedRewrites(sitesMap[domain][subdomain]))
	return folded.(map[string]string)
}
