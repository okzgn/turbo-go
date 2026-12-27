package server

// The tests of B24 of the review of v2.5.5: a rewrite takes every path that opens what it is for, whichever names the disk
// of the site takes for the same one. Turbo only knew of the capitals and, on macOS, of the letters with their accent
// apart: where a disk takes more, or takes them where Turbo didn't expect it, a folder closed by a rewrite was served.

import (
	"maps"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"turbo/customNetHttp"
)

// foldsToMore are the characters that Unicode folds to more than one (the status F of its CaseFolding.txt), each with what
// it folds to. APFS and the folders with casefold of Linux compare names so, and Go has no table of them.
const foldsToMore = "\u00df:ss \u0130:i\u0307 \u0149:\u02bcn \u01f0:j\u030c \u0390:\u03b9\u0308\u0301 " +
	"\u03b0:\u03c5\u0308\u0301 \u0587:\u0565\u0582 \u1e96:h\u0331 \u1e97:t\u0308 \u1e98:w\u030a " +
	"\u1e99:y\u030a \u1e9a:a\u02be \u1e9e:ss \u1f50:\u03c5\u0313 \u1f52:\u03c5\u0313\u0300 " +
	"\u1f54:\u03c5\u0313\u0301 \u1f56:\u03c5\u0313\u0342 \u1f80:\u1f00\u03b9 \u1f81:\u1f01\u03b9 " +
	"\u1f82:\u1f02\u03b9 \u1f83:\u1f03\u03b9 \u1f84:\u1f04\u03b9 \u1f85:\u1f05\u03b9 \u1f86:\u1f06\u03b9 " +
	"\u1f87:\u1f07\u03b9 \u1f88:\u1f00\u03b9 \u1f89:\u1f01\u03b9 \u1f8a:\u1f02\u03b9 \u1f8b:\u1f03\u03b9 " +
	"\u1f8c:\u1f04\u03b9 \u1f8d:\u1f05\u03b9 \u1f8e:\u1f06\u03b9 \u1f8f:\u1f07\u03b9 \u1f90:\u1f20\u03b9 " +
	"\u1f91:\u1f21\u03b9 \u1f92:\u1f22\u03b9 \u1f93:\u1f23\u03b9 \u1f94:\u1f24\u03b9 \u1f95:\u1f25\u03b9 " +
	"\u1f96:\u1f26\u03b9 \u1f97:\u1f27\u03b9 \u1f98:\u1f20\u03b9 \u1f99:\u1f21\u03b9 \u1f9a:\u1f22\u03b9 " +
	"\u1f9b:\u1f23\u03b9 \u1f9c:\u1f24\u03b9 \u1f9d:\u1f25\u03b9 \u1f9e:\u1f26\u03b9 \u1f9f:\u1f27\u03b9 " +
	"\u1fa0:\u1f60\u03b9 \u1fa1:\u1f61\u03b9 \u1fa2:\u1f62\u03b9 \u1fa3:\u1f63\u03b9 \u1fa4:\u1f64\u03b9 " +
	"\u1fa5:\u1f65\u03b9 \u1fa6:\u1f66\u03b9 \u1fa7:\u1f67\u03b9 \u1fa8:\u1f60\u03b9 \u1fa9:\u1f61\u03b9 " +
	"\u1faa:\u1f62\u03b9 \u1fab:\u1f63\u03b9 \u1fac:\u1f64\u03b9 \u1fad:\u1f65\u03b9 \u1fae:\u1f66\u03b9 " +
	"\u1faf:\u1f67\u03b9 \u1fb2:\u1f70\u03b9 \u1fb3:\u03b1\u03b9 \u1fb4:\u03ac\u03b9 \u1fb6:\u03b1\u0342 " +
	"\u1fb7:\u03b1\u0342\u03b9 \u1fbc:\u03b1\u03b9 \u1fc2:\u1f74\u03b9 \u1fc3:\u03b7\u03b9 " +
	"\u1fc4:\u03ae\u03b9 \u1fc6:\u03b7\u0342 \u1fc7:\u03b7\u0342\u03b9 \u1fcc:\u03b7\u03b9 " +
	"\u1fd2:\u03b9\u0308\u0300 \u1fd3:\u03b9\u0308\u0301 \u1fd6:\u03b9\u0342 \u1fd7:\u03b9\u0308\u0342 " +
	"\u1fe2:\u03c5\u0308\u0300 \u1fe3:\u03c5\u0308\u0301 \u1fe4:\u03c1\u0313 \u1fe6:\u03c5\u0342 " +
	"\u1fe7:\u03c5\u0308\u0342 \u1ff2:\u1f7c\u03b9 \u1ff3:\u03c9\u03b9 \u1ff4:\u03ce\u03b9 " +
	"\u1ff6:\u03c9\u0342 \u1ff7:\u03c9\u0342\u03b9 \u1ffc:\u03c9\u03b9 \ufb00:ff \ufb01:fi \ufb02:fl " +
	"\ufb03:ffi \ufb04:ffl \ufb05:st \ufb06:st \ufb13:\u0574\u0576 \ufb14:\u0574\u0565 \ufb15:\u0574\u056b " +
	"\ufb16:\u057e\u0576 \ufb17:\u0574\u056d"

// B24: a character and whatever a file system takes it for have the same lookalikeKey: another case of it, its letter and
// its accent apart, what it folds to, or nothing, for those that aren't looked at. And a key goes character by character,
// so that two names that a file system takes for one have the same key.
func TestR255_B24_WhatDisksTakeForTheSameLooksAlike(t *testing.T) {
	failures := 0
	alike := func(why string, r rune, other string) {
		if key, otherKey := lookalikeKey(string(r)), lookalikeKey(other); key != otherKey {
			if failures++; failures <= 20 {
				t.Errorf("%s: %U %q has the key %q, and %q has %q", why, r, r, key, other, otherKey)
			}
		}
	}
	for r := rune(1); r <= unicode.MaxRune; r++ {
		if 0xd800 <= r && r < 0xe000 { // Not characters
			continue
		}
		if upper := unicode.ToUpper(r); upper != r {
			alike("its capital", r, string(upper))
		}
		if lower := unicode.ToLower(r); lower != r {
			alike("its small letter", r, string(lower))
		}
		if title := unicode.ToTitle(r); title != r {
			alike("its title", r, string(title))
		}
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			alike("another case", r, string(next))
		}
		if r < 0x80 {
			continue
		}
		written := string(r)
		for _, normalized := range []string{customNetHttp.NFC.String(written), customNetHttp.NFD.String(written), customNetHttp.NFKC.String(written), customNetHttp.NFKD.String(written)} {
			if normalized != written && !strings.Contains(normalized, "/") {
				alike("a normalization", r, normalized)
			}
		}
		if key := lookalikeKey(written); strings.Contains(key, "/") || lookalikeKey(key) != key {
			t.Errorf("%U %q has the key %q, whose key is %q", r, r, key, lookalikeKey(key))
		}
		if unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector, unicode.Cf) {
			alike("nothing", r, "")
		}
	}
	characters := 0
	for _, entry := range strings.Fields(foldsToMore) {
		from, to, _ := strings.Cut(entry, ":")
		alike("what it folds to", []rune(from)[0], to)
		characters++
	}
	if characters != 104 {
		t.Errorf("%d characters fold to more than one; expected 104", characters)
	}
	// HFS+ takes the old Georgian capitals for the letters of today, 0x30 further
	for r := rune(0x10a0); r <= 0x10c5; r++ {
		alike("Georgian, for HFS+", r, string(r+0x30))
	}
	// Those that nobody takes for the same, among them the ones that a key could join by mistake
	for _, names := range []string{"/a/ /b/", "/a/b /ab", "/a /a/", "/é/ /o/", "/c:o/ /c/o/", "/a.b /ab", "/0/ /o/", "/l/ /1/", "/ñ/ /m/", "/ /x"} {
		if a, b, _ := strings.Cut(names, " "); lookalikeKey(a) == lookalikeKey(b) {
			t.Errorf("%q and %q have the same key, %q", a, b, lookalikeKey(a))
		}
	}
	// A path of nothing but what is made of many characters doesn't take more work than the longest rewrite needs
	if key := appendLookalikeKey(nil, strings.Repeat("ﷺ", 1000), 50); len(key) < 50 || len(key) > 50+64 {
		t.Errorf("the key of a long path up to 50 bytes has %d", len(key))
	}
	if raceEnabled {
		return // The race detector allocates on its own
	}
	path := "/a/long/path/of/a/site/in/lower/case.html"
	if allocations := testing.AllocsPerRun(100, func() { lookalikeKey(path) }); allocations != 0 {
		t.Errorf("the key of a path without capitals: %.0f allocations; expected none", allocations)
	}
	initForTest(t)
	addSiteRewrites(t, map[string]string{"/a/": "/x", "/b/": "/y"})
	check := keptViewCheck // It makes again what is kept, to compare it
	keptViewCheck = nil
	defer func() { keptViewCheck = check }()
	withReadLock(func() {
		if allocations := testing.AllocsPerRun(100, func() { rewriteLookalikes(path, "/a/", "localhost", "") }); allocations != 0 {
			t.Errorf("a path without capitals, among rewrites without them: %.0f allocations; expected none", allocations)
		}
	})
}

// B24: the key of a text is that of its parts, one after the other, and it has as many "/": rewriteLookalikes makes that of
// each folder of a path from that of the folder that contains it.
func FuzzLookalikeKey(f *testing.F) {
	for i, sample := range foldSamples {
		f.Add(sample, foldSamples[(i+1)%len(foldSamples)])
	}
	f.Add("/α", "\u0345\u0301/x")
	f.Add("/a\u0301", "\u0323℅/／")
	f.Add("/한", "\u11a8/\u200c"+strings.Repeat("\u0301", 40))
	f.Fuzz(func(t *testing.T, a, b string) {
		whole := lookalikeKey(a + b)
		if strings.ToValidUTF8(a, "") == a && strings.ToValidUTF8(b, "") == b { // Cut inside a character, it isn't the same text
			if parts := lookalikeKey(a) + lookalikeKey(b); parts != whole {
				t.Fatalf("the key of %q and %q together is %q; one after the other, %q", a, b, whole, parts)
			}
		}
		if strings.Count(whole, "/") != strings.Count(a+b, "/") {
			t.Fatalf("the key of %q, %q, has another number of \"/\"", a+b, whole)
		}
		if again := lookalikeKey(whole); again != whole {
			t.Fatalf("the key of %q is %q, whose key is %q", a+b, whole, again)
		}
		// Up to a length: its start, which goes over it by the last character at most, or all of it
		if start := string(appendLookalikeKey(nil, a+b, 5)); !strings.HasPrefix(whole, start) || len(start) <= 5 && start != whole || len(start) > 5+64 {
			t.Fatalf("the key of %q up to 5 bytes is %q, of %q", a+b, start, whole)
		}
	})
}

// B24: rewriteLookalikes finds the rewrites that looking at each of them for each folder of the path finds, in the same
// order, whatever the names are made of. Of some, nothing is left in the key.
func TestR255_B24_EveryFolderIsLookedAt(t *testing.T) {
	initForTest(t)
	foldForTest(t, false)
	names := []string{"a", "A", "é", "e\u0301", "E", "ß", "SS", "\u200c", "℅", "x.txt", "ｘ.TXT"}
	random := rand.New(rand.NewPCG(24, 24)) // The same ones each time
	path := func() string {
		made := "/"
		for range random.IntN(4) {
			made += names[random.IntN(len(names))] + "/"
		}
		if random.IntN(2) == 0 {
			made += names[random.IntN(len(names))]
		}
		return made
	}
	found := 0
	for range 1500 {
		rewrites := make(map[string]string)
		for range 1 + random.IntN(8) {
			rewrites[path()] = "N/target"
		}
		withGlobalLock(func() { sitesMap["localhost"][""] = rewrites })
		withReadLock(func() {
			for range 10 {
				asked := path()
				_, matched := rewrite(asked, "localhost", "")
				taken := 0
				if matched != "" {
					taken = matchedPrefixLength(asked, matched)
				}
				var want []lookalike
				look := func(asked string, key string) {
					for _, source := range slices.Sorted(maps.Keys(rewrites)) {
						if lookalikeKey(source) == key {
							want = append(want, lookalike{source, asked})
						}
					}
				}
				if matched != asked {
					look(asked, lookalikeKey(asked))
					if !strings.HasSuffix(asked, "/") && taken < len(asked) {
						look(asked, lookalikeKey(asked)+"/")
					}
					for end := len(asked) - 1; end > 1 && end > taken; end-- {
						if asked[end-1] == '/' {
							look(asked[:end], lookalikeKey(asked[:end]))
						}
					}
				}
				if got := rewriteLookalikes(asked, matched, "localhost", ""); !slices.Equal(got, want) {
					t.Fatalf("%+q among the rewrites %+q, of which it has %+q: %+q; expected %+q", asked, slices.Sorted(maps.Keys(rewrites)), matched, got, want)
				}
				found += len(want)
			}
		})
	}
	if found < 1000 {
		t.Errorf("only %d rewrites that look like a path: it proves little", found)
	}
}

// namesOfTheSame are a name and others that some file system takes for it.
var namesOfTheSame = map[string][]string{
	"private": {"PRIVATE", "Private", "priv\u200cate", "priv\u00adate", "\ufeffprivate", "pr\u0131vate", "ｐｒｉｖａｔｅ"},
	"café":    {"cafe\u0301", "CAFÉ", "CAFE\u0301"},
	"strasse": {"straße", "STRAẞE", "\u017ftrasse"},
	"oﬃce":    {"office", "OFFICE", "of\ufb01ce"},
	"ἀρχαία":  {"α\u0313ρχαι\u0301α", "ἈΡΧΑΊΑ"},
	"\u1fc3":  {"η\u0345", "ηι", "Ηι"},
}

// askedDisk says how the disk of the tests takes each name of namesOfTheSame: whether it opens the file of the name. The
// tests pass whatever it says, and it is what tells which disks do what: go test -v -run TestR255_B24_TheDiskIsAsked.
func askedDisk(t *testing.T, root string, name string, other string) bool {
	content, err := os.ReadFile(root + other + "/secret.txt")
	opens := err == nil && string(content) == "SECRET"
	t.Logf("names: this disk (%s) opens %+q by %+q: %v", runtime.GOOS, name, other, opens)
	return opens
}

// B24: the rewrite of a folder takes the paths that open it by any of its names, on the disk of the tests as it is and with
// links to the folder, which do what the disks that aren't here do. A path that opens another folder doesn't take it.
func TestR255_B24_TheDiskIsAsked(t *testing.T) {
	dir := initForTest(t)
	serverRequestLimits.CII.Store(1 << 40) // It asks more at once than a client may
	root := dir + "localhost/@/"
	os.WriteFile(root+"denied.html", []byte("denied"), 0644)
	rewrites := make(map[string]string)
	for name := range namesOfTheSame {
		if err := os.Mkdir(root+name, 0755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(root+name+"/secret.txt", []byte("SECRET"), 0644)
		rewrites["/"+name+"/"] = "/denied.html"
	}
	addSiteRewrites(t, rewrites)
	base := startServer(t)
	check := func(name, other string, closed bool) {
		t.Helper()
		folder := "/" + url.PathEscape(other)
		for _, path := range []string{folder + "/secret.txt", folder + "/", folder, folder + "/more/x"} {
			res, body := requestTo(t, base, "GET", path)
			if body == "SECRET" || closed && (res.StatusCode != 200 || body != "denied") {
				t.Errorf("GET %s, which opens %q: %d %q; expected the target of the rewrite of /%s/", path, name, res.StatusCode, body, name)
			}
		}
	}
	linked := 0
	for name, others := range namesOfTheSame {
		check(name, name, true)
		for _, other := range others {
			opens := askedDisk(t, root, name, other)
			if !opens && os.Symlink(name, root+other) == nil {
				opens = true
				linked++
			}
			check(name, other, opens)
		}
	}
	if linked == 0 && runtime.GOOS != "windows" { // Windows only lets an administrator make a link
		t.Error("no folder got a second name through a link")
	}
	// Folders that only look like that of a rewrite: they are others, and stay as they are
	for _, name := range []string{"cafe", "stra\u00dfen", "privates"} {
		if err := os.Mkdir(root+name, 0755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(root+name+"/open.txt", []byte("open "+name), 0644)
		if res, body := requestTo(t, base, "GET", "/"+url.PathEscape(name)+"/open.txt"); res.StatusCode != 200 || body != "open "+name {
			t.Errorf("GET /%s/open.txt, another folder: %d %q; expected its file", name, res.StatusCode, body)
		}
	}
}

// B24: the same for the rewrite of a file, with a second name for it on every system (a hard link).
func TestR255_B24_AFileByAnotherName(t *testing.T) {
	dir := initForTest(t)
	root := dir + "localhost/@/"
	os.WriteFile(root+"key.txt", []byte("SECRET"), 0644)
	os.WriteFile(root+"open.txt", []byte("open"), 0644)
	os.WriteFile(root+"denied.html", []byte("denied"), 0644)
	for _, other := range []string{"k\u200bey.txt", "kéy.txt"} {
		if err := os.Link(root+"key.txt", root+other); err != nil {
			t.Skipf("this disk has no hard links: %v", err)
		}
	}
	os.WriteFile(root+"óp\u00aden.txt", []byte("another"), 0644)
	addSiteRewrites(t, map[string]string{"/key.txt": "/denied.html", "/open.txt": "/denied.html"})
	base := startServer(t)
	for path, want := range map[string]string{
		"/key.txt": "denied", "/k%E2%80%8Bey.txt": "denied", "/k%C3%A9y.txt": "denied", "/k%C3%A9y.txt?x=1": "denied",
		"/%C3%B3p%C2%ADen.txt": "another", // It looks like open.txt, and is another file
	} {
		if res, body := requestTo(t, base, "GET", path); res.StatusCode != 200 || body != want {
			t.Errorf("GET %s: %d %q; expected %q", path, res.StatusCode, body, want)
		}
	}
}

// aDiskThat makes opensTheSame answer as a disk that takes some names for the same, and returns what it was asked. It
// fails if a question comes with the global lock held.
func aDiskThat(t *testing.T, same func(asked, source string) bool) *[]string {
	t.Helper()
	previous := opensTheSame
	t.Cleanup(func() { opensTheSame = previous })
	questions := new([]string)
	opensTheSame = func(_ *os.Root, asked string, source string) bool {
		if globalMutex.TryLock() {
			globalMutex.Unlock()
		} else {
			t.Error("the disk was asked with the global lock held")
		}
		*questions = append(*questions, asked+" "+source)
		return same(asked, source)
	}
	return questions
}

// B24: which rewrite goes first, what it is given and what the disk is asked: only of those that look like the path and go
// before the one that it has as it is written, the longest first, and of nothing for the rest of the paths.
func TestR255_B24_WhatIsAskedAndWhatGoesFirst(t *testing.T) {
	dir := initForTest(t)
	foldForTest(t, false) // As in Linux
	normalizeForTest(t, false)
	yes := func(string, string) bool { return true }
	no := func(string, string) bool { return false }
	rewrites := map[string]string{
		"/":              "https://root.test/{REWRITE_COMPLEMENT}",
		"/private/":      "https://private.test/{REWRITE_COMPLEMENT}",
		"/private/deep/": "https://deep.test/{REWRITE_COMPLEMENT}",
		"/Straße/":       "https://eszett.test/{REWRITE_COMPLEMENT}",
		"/strasse/":      "https://ss.test/{REWRITE_COMPLEMENT}",
		"/file.txt":      "https://file.test/{FILE}#{REWRITE}",
		"/some/":         "=FILE == 'x' ? 'https://some.test/' + REWRITE_COMPLEMENT : ''",
		"/some/more/":    "https://more.test/{REWRITE_COMPLEMENT}",
		"/some/old.html": "https://old.test/x{REWRITE_COMPLEMENT}",
	}
	addSiteRewrites(t, rewrites)
	base := startServer(t)
	for _, c := range []struct {
		path  string
		same  func(asked, source string) bool
		want  string
		asked []string
	}{
		// As they are written, or without anything that looks like them: nothing is asked
		{"/private/x", no, "https://private.test/x", nil},
		{"/private", no, "https://private.test/", nil},
		{"/private/deep/x?q=1", no, "https://deep.test/x?q=1", nil},
		{"/css/site.css", yes, "https://root.test/css/site.css", nil},
		{"/Fotos/Ñandú.JPG", yes, "https://root.test/Fotos/%C3%91and%C3%BA.JPG", nil},
		{"/strasse/x", yes, "https://ss.test/x", nil},
		{"/Straße/x", yes, "https://eszett.test/x", nil},
		{"/", yes, "https://root.test/", nil},
		// What is after the folder looks like nothing: what follows is what was asked for
		{"/private/DEEP%20x/Y", yes, "https://private.test/DEEP%20x/Y", nil},
		// The same, for the disk
		{"/PRIVATE/x/Y?q=1", yes, "https://private.test/x/Y?q=1", []string{"/PRIVATE/ /private/"}},
		{"/pri\u200cvate", yes, "https://private.test/", []string{"/pri\u200cvate /private/"}},
		{"/PRIVATE/deep/x", yes, "https://deep.test/x", []string{"/PRIVATE/deep/ /private/deep/"}},
		{"/private/DEEP/x", yes, "https://deep.test/x", []string{"/private/DEEP/ /private/deep/"}},
		{"/some/OLD.html", yes, "https://old.test/x", []string{"/some/OLD.html /some/old.html"}}, // Nothing follows a file
		{"/File.txt?q=1", yes, "https://file.test/File.txt#/file.txt", []string{"/File.txt /file.txt"}},
		// A name that leaves nothing has its folder all the same
		{"/PRIVATE/\u200c", func(asked, _ string) bool { return asked == "/PRIVATE/" }, "https://private.test/%E2%80%8C", []string{"/PRIVATE/\u200c /private/", "/PRIVATE/ /private/"}},
		// Another folder, and those that contain it
		{"/PRIVATE/x", no, "https://root.test/PRIVATE/x", []string{"/PRIVATE/ /private/"}},
		{"/PRIVATE/deep/x", no, "https://root.test/PRIVATE/deep/x", []string{"/PRIVATE/deep/ /private/deep/", "/PRIVATE/ /private/"}},
		{"/PRIVATE/deep/x", func(asked, _ string) bool { return asked == "/PRIVATE/" }, "https://private.test/deep/x", []string{"/PRIVATE/deep/ /private/deep/", "/PRIVATE/ /private/"}},
		{"/private/DEEP/x", no, "https://private.test/DEEP/x", []string{"/private/DEEP/ /private/deep/"}},
		// Two that look alike, in byte order: the first that is the same
		{"/STRASSE/x", yes, "https://eszett.test/x", []string{"/STRASSE/ /Straße/"}},
		{"/STRASSE/x", func(_, source string) bool { return source == "/strasse/" }, "https://ss.test/x", []string{"/STRASSE/ /Straße/", "/STRASSE/ /strasse/"}},
		// The expression of a folder that gives nothing for a request, with a longer rewrite and without it
		{"/some/x", no, "https://some.test/x", nil},
		{"/SOME/more/y", yes, "https://more.test/y", []string{"/SOME/more/ /some/more/"}},
		{"/SOME/x", yes, "https://some.test/x", []string{"/SOME/ /some/"}},
	} {
		questions := aDiskThat(t, c.same)
		path, query, _ := strings.Cut(c.path, "?")
		target := (&url.URL{Path: path}).EscapedPath()
		if strings.Contains(path, "%") {
			target = path
		}
		if query != "" {
			target += "?" + query
		}
		res, _ := requestTo(t, base, "GET", target)
		if location := res.Header.Get("Location"); location != c.want || !slices.Equal(*questions, c.asked) {
			t.Errorf("GET %s: to %q, asking the disk of %q; expected %q, asking of %q", target, location, *questions, c.want, c.asked)
		}
	}
	// Another site, with others
	withGlobalLock(func() {
		constructSiteWithoutIndex("second.test", "")
		sitesMap["second.test"][""]["/other/"] = "Sother.test/"
	})
	aDiskThat(t, yes)
	os.MkdirAll(dir+"second.test/@", 0755)
	if res, _, err := rawGet(base, "second.test", "/OTHER/x"); err != nil || res.Header.Get("Location") != "https://other.test/" {
		t.Errorf("GET /OTHER/x of another site: %v, %v; expected the target of its rewrite", res, err)
	}
	// The expression gives nothing: the file asked for, which isn't there, and not the rewrite of "/"
	questions := aDiskThat(t, yes)
	if res, _ := requestTo(t, base, "GET", "/SOME/y"); res.StatusCode != 404 || len(*questions) != 1 {
		t.Errorf("GET /SOME/y: %d, asking the disk of %q; expected 404, asking of one", res.StatusCode, *questions)
	}
}

// B24: a rewrite that changes while the disk is asked counts as it is afterwards, and what can't be known closes the folder:
// one that was added meanwhile, and a disk that doesn't answer.
func TestR255_B24_WhatCannotBeKnown(t *testing.T) {
	dir := initForTest(t)
	foldForTest(t, false)
	addSiteRewrites(t, map[string]string{"/private/": "https://private.test/"})
	base := startServer(t)
	change := func(source string, target string) func(string, string) bool {
		return func(string, string) bool {
			withGlobalLock(func() {
				clear(sitesMap["localhost"][""])
				if source != "" {
					sitesMap["localhost"][""][source] = target
				}
			})
			return true
		}
	}
	for _, c := range []struct {
		what           string
		source, target string
		want           string
		status         int
	}{
		{"deleted", "", "", "", 404},
		{"changed", "/private/", "Sother.test/", "https://other.test/", 302},
		{"replaced by another that looks like it", "/Private/", "Sanother.test/", "https://another.test/", 302},
		{"replaced by the path itself", "/PRIVATE/", "Sitself.test/", "https://itself.test/", 302},
	} {
		withGlobalLock(func() {
			clear(sitesMap["localhost"][""])
			sitesMap["localhost"][""]["/private/"] = "Sprivate.test/"
		})
		aDiskThat(t, change(c.source, c.target))
		if res, _ := requestTo(t, base, "GET", "/PRIVATE/x"); res.StatusCode != c.status || res.Header.Get("Location") != c.want {
			t.Errorf("%s meanwhile: %d to %q; expected %d to %q", c.what, res.StatusCode, res.Header.Get("Location"), c.status, c.want)
		}
	}

	// The host is of another site meanwhile, with the same rewrites: what the disk said of the first folder says nothing of
	// the other one's
	os.MkdirAll(dir+"second.test/@", 0755)
	withGlobalLock(func() {
		constructSiteWithoutIndex("second.test", "")
		sitesMap["localhost"][""] = map[string]string{"/private/": "Sfirst.test/"}
		sitesMap["second.test"][""]["/private/"] = "Ssecond.test/"
		domainAliases["alias.test"] = "localhost"
	})
	questions := aDiskThat(t, func(string, string) bool {
		moved := false
		withGlobalLock(func() {
			moved = domainAliases["alias.test"] == "second.test"
			domainAliases["alias.test"] = "second.test"
		})
		return moved // Another folder in the first site, the same one in the second
	})
	if res, _, err := rawGet(base, "alias.test", "/PRIVATE/x"); err != nil || res.Header.Get("Location") != "https://second.test/" || len(*questions) != 2 {
		t.Errorf("the host is of another site meanwhile: %v, %v, asking the disk %d times; expected the target of its rewrite, asking twice", res, err, len(*questions))
	}

	// The disk itself: what isn't there isn't the same, and neither is another folder; an error says nothing
	os.MkdirAll(dir+"localhost/@/private", 0755)
	os.MkdirAll(dir+"localhost/@/other", 0755)
	content, err := os.OpenRoot(dir + "localhost/@")
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	for names, want := range map[string]bool{
		"/private/ /private/": true, "/private /private/": true, "/other/../private/ /private/": true, "/other/ /private/": false,
		"/missing/ /private/": false, "/private/ /missing/": false, "/missing/ /missing/": false, "/private/x/y /private/": false,
	} {
		if asked, source, _ := strings.Cut(names, " "); opensTheSameForReal(content, asked, source) != want {
			t.Errorf("%s and %s: %v; expected %v", asked, source, !want, want)
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 { // They read what is inside a folder without permission
		os.MkdirAll(dir+"localhost/@/locked/inside", 0755)
		os.MkdirAll(dir+"localhost/@/locked/other", 0755)
		release := r255Denied(t, dir+"localhost/@/locked")
		if !opensTheSameForReal(content, "/locked/inside/", "/private/") || !opensTheSameForReal(content, "/private/", "/locked/inside/") {
			t.Error("a folder that can't be read isn't the same as another; expected not to know")
		}
		release()
	}
	lookup := &lookalikeLookup{root: dir + "localhost/missing", rewrites: []lookalike{{"/private/", "/PRIVATE/"}}}
	if lookup.compare(); !lookup.answered || lookup.first(lookup.rewrites) != "/private/" {
		t.Errorf("a site whose folder can't be opened: %+v; expected its rewrite", lookup)
	}
}

// opensTheSameForReal is opensTheSame as Turbo has it, whatever a test left in its place.
var opensTheSameForReal = opensTheSame

// B24: some disks give each name of a file a number of its own (a network share mounted with noserverino, the shared folders
// of VirtualBox), and the numbers alone said that no two names were the same file. There, a name is another file only if its
// folder lists it, for the rewrites and for the directory of the sites, whose names in capitals Turbo looks at.
func TestR255_B24_ADiskWithANumberForEachName(t *testing.T) {
	dir := initForTest(t)
	foldForTest(t, false)
	root := dir + "localhost/@/"
	for _, folder := range []string{"private/deep", "area/deep", "área/deep"} {
		os.MkdirAll(root+folder, 0755)
		os.WriteFile(root+folder+"/secret.txt", []byte("SECRET"), 0644)
	}
	os.Mkdir(root+"many", 0755)
	for i := range 300 { // More than are read at once
		os.WriteFile(root+"many/"+strconv.Itoa(i), nil, 0644)
	}
	os.WriteFile(root+"many/z", nil, 0644)
	os.WriteFile(root+"many/ż", nil, 0644)
	previous := sameFileInfo
	t.Cleanup(func() { sameFileInfo = previous })
	sameFileInfo = func(os.FileInfo, os.FileInfo) bool { return false }
	content, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer content.Close()
	for names, apart := range map[string]bool{
		"área area": true, "área/deep area/deep": true, "área/deep/secret.txt area/deep/secret.txt": true, "many/ż many/z": true,
		"PRIVATE private": false, "private/DEEP private/deep": false, "private/deep/Secret.txt private/deep/secret.txt": false,
		"missing/PRIVATE missing/private": false, ". .": false, "area/\u200b area": true, "area area/\u200b": true,
	} {
		if asked, source, _ := strings.Cut(names, " "); listedApart(content, asked, source) != apart {
			t.Errorf("%s and %s, listed as two files: %v; expected %v", asked, source, !apart, apart)
		}
	}
	addSiteRewrites(t, map[string]string{"/private/": "https://private.test/", "/area/deep/": "https://area.test/"})
	base := startServer(t)
	folds := namesIgnoreCaseIn(t, dir)
	for path, want := range map[string]string{
		"/private/deep/secret.txt": "https://private.test/", "/%C3%A1rea/deep/secret.txt": "SECRET",
		"/PRIVATE/deep/secret.txt": "https://private.test/", "/AREA/Deep": "https://area.test/",
	} {
		if !folds && strings.ContainsAny(path, "RD") { // Nothing is there by that name
			want = "OKZGN Turbo\n404\n"
		}
		res, got := requestTo(t, base, "GET", path)
		if location := res.Header.Get("Location"); location != "" {
			got = location
		}
		if got != want {
			t.Errorf("GET %s: %d %q; expected %q", path, res.StatusCode, got, want)
		}
	}

	// The directory of the sites
	previousStat, previousRead := siteDirStat, siteDirRead
	t.Cleanup(func() { siteDirStat, siteDirRead = previousStat, previousRead })
	probe := func(what string, folds bool, known bool) {
		t.Helper()
		if gotFolds, gotKnown := probeNameFoldingKnown(dir, []diskSite{{"localhost", ""}}); gotFolds != folds || gotKnown != known {
			t.Errorf("%s: it folds names %v, known %v; expected %v, %v", what, gotFolds, gotKnown, folds, known)
		}
	}
	probe("this disk", folds, true)
	siteDirStat = func(name string) (os.FileInfo, error) {
		return os.Stat(strings.Replace(name, "LOCALHOST", "localhost", 1))
	}
	probe("a name in capitals that isn't listed", true, true)
	other := t.TempDir()
	os.Mkdir(other+"/LOCALHOST", 0755)
	siteDirRead = func(string) ([]os.DirEntry, error) { return os.ReadDir(other) }
	probe("a name in capitals that is another folder", false, true)
	siteDirRead = func(string) ([]os.DirEntry, error) { return nil, os.ErrPermission }
	probe("a directory that can't be listed", false, false)
}

// B24: while the disk of a site is asked, and it doesn't answer, the settings can change and the other sites are served.
func TestR255_B24_ASlowDiskHoldsOnlyItsRequest(t *testing.T) {
	dir := initForTest(t)
	foldForTest(t, false)
	os.WriteFile(dir+"localhost/@/index.html", []byte("hello"), 0644)
	addSiteRewrites(t, map[string]string{"/private/": "https://private.test/"})
	base := startServer(t)
	asked, answer := make(chan struct{}), make(chan struct{})
	aDiskThat(t, func(string, string) bool {
		close(asked)
		<-answer
		return true
	})
	held := make(chan string, 1)
	go func() {
		res, _, err := rawGet(base, "localhost", "/PRIVATE/x")
		if err != nil {
			held <- err.Error()
			return
		}
		held <- res.Header.Get("Location")
	}()
	<-asked
	changed := make(chan struct{})
	go func() {
		withGlobalLock(func() {})
		close(changed)
	}()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Error("the settings can't change while the disk is asked")
	}
	if res, body := requestTo(t, base, "GET", "/index.html"); body != "hello" && res.StatusCode != 301 {
		t.Errorf("another request meanwhile: %d %q", res.StatusCode, body)
	}
	close(answer)
	if location := <-held; location != "https://private.test/" {
		t.Errorf("the request that waited for the disk: %q; expected the target of its rewrite", location)
	}
}

// B24: with preprocessors, a name with a character that stands for the "." of its extension isn't served if the site runs
// that extension: a file system that takes one for the other opens the script, and its source went out as a text. The names
// that have such a character without looking like a script stay as they are.
func TestR255_B24_AScriptByANameWithAnotherDot(t *testing.T) {
	dir := initForTest(t)
	root := dir + "localhost/@/"
	files := []string{"x\uff0ecgi", "x\u2024cgi", "x\u2024CG\u0131", "wait\u2026.txt", "wait\u2026", "1\u20245", "v\u2024txt"}
	for _, name := range files {
		if err := os.WriteFile(root+name, []byte("SOURCE"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	base := startServer(t)
	get := func(name string) int {
		res, body := requestTo(t, base, "GET", "/"+url.PathEscape(name))
		if (res.StatusCode == 200) != (body == "SOURCE") {
			t.Errorf("GET /%s: %d %q", name, res.StatusCode, body)
		}
		return res.StatusCode
	}
	for _, name := range files { // Without preprocessors there are no scripts
		if status := get(name); status != 200 {
			t.Errorf("GET /%s without preprocessors: %d; expected 200", name, status)
		}
	}
	withGlobalLock(func() {
		if ok, message := subdomainContentCheckers["?"](true, map[string]interface{}{"cgi": toolPath("cgiecho")}, false, "localhost", ""); !ok {
			t.Fatal(message)
		}
	})
	for i, name := range files {
		want := 200
		if i < 3 {
			want = 404
		}
		if status := get(name); status != want {
			t.Errorf("GET /%s with preprocessors: %d; expected %d", name, status, want)
		}
	}
}

// B24, on Linux: a site whose folder is on a disk of Windows, which ignores capitals, while the one of the sites tells them
// apart: the rewrites of the site are asked of its own disk. TURBO_TEST_OTHER_DISK is a folder on such a disk (in WSL, one
// under /mnt/c), where the test makes its own and removes it.
func TestR255_B24_ASiteOnAnotherDisk(t *testing.T) {
	other := os.Getenv("TURBO_TEST_OTHER_DISK")
	if other == "" {
		t.Skip("set TURBO_TEST_OTHER_DISK to a folder on a disk that ignores capitals")
	}
	away, err := os.MkdirTemp(other, "turbo-b24-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(away) })
	os.MkdirAll(away+"/private", 0755)
	os.WriteFile(away+"/private/secret.txt", []byte("SECRET"), 0644)
	os.WriteFile(away+"/denied.html", []byte("denied"), 0644)
	if content, err := os.ReadFile(away + "/PRIVATE/secret.txt"); err != nil || string(content) != "SECRET" {
		t.Skipf("%s tells capitals apart", other)
	}
	dir := initForTest(t)
	if err := os.Rename(dir+"localhost/@", dir+"localhost/before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(away, filepath.Clean(dir+"localhost/@")); err != nil {
		t.Skipf("no link: %v", err)
	}
	addSiteRewrites(t, map[string]string{"/private/": "/denied.html"})
	base := startServer(t)
	previous := sameFileInfo
	t.Cleanup(func() { sameFileInfo = previous })
	for _, numbers := range []string{"a number for each file", "a number for each name"} {
		for _, path := range []string{"/private/secret.txt", "/PRIVATE/secret.txt", "/Private/SECRET.TXT", "/PRIVATE", "/PRIVATE/"} {
			if res, body := requestTo(t, base, "GET", path); res.StatusCode != 200 || body != "denied" {
				t.Errorf("GET %s, with %s: %d %q; expected the target of the rewrite", path, numbers, res.StatusCode, body)
			}
		}
		sameFileInfo = func(os.FileInfo, os.FileInfo) bool { return false }
	}
}
