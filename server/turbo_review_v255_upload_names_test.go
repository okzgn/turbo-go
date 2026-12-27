package server

// The tests of B16 of the review of v2.5.5: of two files of an upload with the same name, the second one was written over
// the first, and the answer was "Data uploaded", as if the site had both. They have the same name on any system if only the
// folder that each path starts with is another one, as it is left out; and on Windows and macOS, if they differ only in
// their capitals.

import (
	"bytes"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// uploadNamed uploads files with those names, as a client sends them. Each one has its place in the upload: "file 1"…
func (u *r255Uploads) uploadNamed(names ...string) (int, string) {
	u.t.Helper()
	var files [][2]string
	for i, name := range names {
		files = append(files, [2]string{name, fmt.Sprintf("file %d", i+1)})
	}
	return hardUploadFiles(u.t, u.base, u.token, files)
}

// leaves uploads files with those names, and checks that @ has exactly the ones in has afterwards, each with the content
// of its place, and that the answer lists the others.
func (u *r255Uploads) leaves(t *testing.T, what string, sent []string, has map[string]int, discarded ...string) {
	t.Helper()
	expected := "Data uploaded"
	if len(discarded) > 0 {
		expected += ". Discarded: " + strings.Join(discarded, ", ")
	}
	if code, answer := u.uploadNamed(sent...); code != 200 || answer != expected {
		t.Errorf("%s, %q: %d %q; expected 200 %q", what, sent, code, answer, expected)
	}
	u.same(what, "@", u.has("@"), r255Tree(func(name string) string { return fmt.Sprintf("file %d", has[name]) }, slices.Collect(maps.Keys(has))...))
}

// B16: the first one stays, and the answer lists the others, each as it was sent. The same goes for a file and a folder
// with the same name, at any depth, as before.
func TestR255_B16_TheFirstOfANameStays(t *testing.T) {
	u := r255UploadsSite(t)
	u.leaves(t, "two folders at once", []string{"one/index.html", "two/index.html", "two/about.html"},
		map[string]int{"index.html": 1, "about.html": 3}, "two/index.html")
	u.leaves(t, "several folders, without one that has them all", []string{"index.html", "css/main.css", "print/main.css", "js/main.js"},
		map[string]int{"index.html": 1, "main.css": 2, "main.js": 4}, "print/main.css")
	u.leaves(t, "the same file three times", []string{"site/a.txt", "site/a.txt", "site/b.txt", "site/a.txt"},
		map[string]int{"a.txt": 1, "b.txt": 3}, "site/a.txt", "site/a.txt")
	u.leaves(t, "with one bar and with the other", []string{`site\css\a.css`, "site/css/a.css"},
		map[string]int{"css/a.css": 1}, "site/css/a.css")
	u.leaves(t, "in a folder whose name a file has", []string{"site/a", "site/a/b", "site/a/c/d/e.txt", "site/f.txt"},
		map[string]int{"a": 1, "f.txt": 4}, "site/a/b", "site/a/c/d/e.txt")
	u.leaves(t, "the same, deeper", []string{"site/x/a", "site/x/a/b", "site/x/a/c/d.txt", "site/x/b/a/e.txt"},
		map[string]int{"x/a": 1, "x/b/a/e.txt": 4}, "site/x/a/b", "site/x/a/c/d.txt")
	u.leaves(t, "a file whose name a folder has", []string{"site/a/b/c.txt", "site/a/b", "site/a", "site/a/d.txt"},
		map[string]int{"a/b/c.txt": 1, "a/d.txt": 4}, "site/a/b", "site/a")
	u.leaves(t, "with a name that no site takes", []string{"site/a.txt", "site/a.txt", "site/CON.txt", "site/b.txt"},
		map[string]int{"a.txt": 1, "b.txt": 4}, "site/CON.txt", "site/a.txt")
	u.leaves(t, "each with a name of its own", []string{"site/a.txt", "site/b/a.txt", "site/b/b/a.txt"},
		map[string]int{"a.txt": 1, "b/a.txt": 2, "b/b/a.txt": 3})
	if said := r255Lines(u.logs, "level=ERROR"); len(said) != 0 {
		t.Errorf("the log says %q", said)
	}
}

// B16: the disk of the sites says which names are the same. As a rule, those that differ in their capitals are on Windows
// and macOS, but each disk has its own rules: a K and the kelvin sign have the same lower case, and NTFS has a file with
// each. Of the names that it takes for one, the first stays and the answer lists the others; all those that it tells
// apart are there.
func TestR255_B16_TheDiskSaysWhichNamesAreTheSame(t *testing.T) {
	u := r255UploadsSite(t)
	for _, names := range [][2]string{
		{"README.md", "readme.md"}, {"\u00c1RBOL.md", "\u00e1rbol.md"}, {"\u039f\u0394\u039f\u03a3.md", "\u03bf\u03b4\u03bf\u03c3.md"},
		{"\u03bf\u03b4\u03bf\u03c3.md", "\u03bf\u03b4\u03bf\u03c2.md"}, // The two small sigmas
		{"\u212a.md", "k.md"}, {"\u212b.md", "\u00e5.md"}, // The kelvin and the angstrom signs
		{"\u0130.md", "i.md"}, {"\u1e9e.md", "\u00df.md"}, // An I with a dot, and the capital of the sharp s
		{"\U00010400.md", "\U00010428.md"}, // Two units of UTF-16 each
		{"caf\u00e9.md", "cafe\u0301.md"},  // The accent in its letter, and after it
	} {
		first, second := names[0], names[1]
		alone := t.TempDir() + "/"
		if err := os.WriteFile(alone+first, nil, 0644); err != nil {
			t.Fatal(err)
		}
		_, err := os.Lstat(alone + second)
		same := err == nil
		t.Run(fmt.Sprintf("%+q and %+q, the same %v", first, second, same), func(t *testing.T) {
			files, inside, outside, folders := []string{"site/" + first, "site/" + second}, []string{"site/" + first, "site/" + second + "/x.md"},
				[]string{"site/" + first + "/x.md", "site/" + second}, []string{"site/" + first + "/x.md", "site/" + second + "/y.md", "site/" + second + "/x.md"}
			if same {
				u.leaves(t, "two files", files, map[string]int{first: 1}, files[1])
				u.leaves(t, "a file, and one in a folder", inside, map[string]int{first: 1}, inside[1])
				u.leaves(t, "one in a folder, and a file", outside, map[string]int{first + "/x.md": 1}, outside[1])
				u.leaves(t, "two folders", folders, map[string]int{first + "/x.md": 1, first + "/y.md": 2}, folders[2])
			} else {
				u.leaves(t, "two files", files, map[string]int{first: 1, second: 2})
				u.leaves(t, "a file, and one in a folder", inside, map[string]int{first: 1, second + "/x.md": 2})
				u.leaves(t, "one in a folder, and a file", outside, map[string]int{first + "/x.md": 1, second: 2})
				u.leaves(t, "two folders", folders, map[string]int{first + "/x.md": 1, second + "/y.md": 2, second + "/x.md": 3})
			}
		})
	}
}

// B16: a file that can't be written for any other reason is still an error of the server: nothing changes, the log says
// why, and it isn't taken for one whose name another has, which would leave the site without it.
func TestR255_B16_AFileThatCantBeWritten(t *testing.T) {
	u := r255UploadsSite(t)
	previous := afterUploadFolderMade
	t.Cleanup(func() { afterUploadFolderMade = previous })
	for _, test := range []struct {
		why   string
		does  func(folder string) (done bool, err error) // To the folder of the upload, before its files are written
		names []string                                   // The last one can't be
	}{
		{"the folder of the upload isn't there", func(folder string) (bool, error) { return true, os.RemoveAll(folder) }, []string{"index.html"}},
		{"nor to make another in it", func(folder string) (bool, error) { return true, os.RemoveAll(folder) }, []string{"css/a.css"}},
		{"no new file in a folder", func(folder string) (bool, error) { return r255NoNewFiles(folder + "/css") }, []string{"index.html", "css/a.css"}},
	} {
		done := false
		afterUploadFolderMade = func() {
			uploads, _ := u.aside()
			if len(uploads) != 1 {
				t.Errorf("%s: the folders of the uploads are %q", test.why, uploads)
				return
			}
			var err error
			if done, err = test.does(u.folder + uploads[0]); err != nil {
				t.Errorf("%s: %v", test.why, err)
			}
		}
		code, answer := u.upload(test.names...)
		if !done {
			t.Logf("%s: it can be written all the same here", test.why)
			u.before = u.has("@")
			continue
		}
		last := test.names[len(test.names)-1]
		if code != 500 || answer != "Error writing "+last+"; nothing was changed" {
			t.Errorf("%s: %d %q; expected 500, with the name %s", test.why, code, answer, last)
		}
		if said := r255Lines(u.logs, "level=ERROR", "can't write the file", "file="+last+" "); len(said) == 0 {
			t.Errorf("%s: the log says %q; expected a line with why", test.why, u.logs.String())
		}
		u.same(test.why, "@", u.has("@"), u.before)
	}
}

// r255NoNewFiles makes a folder in which no file can be made. Who has every permission (root) makes them all the same: it
// isn't done.
func r255NoNewFiles(folder string) (done bool, err error) {
	if err := os.Mkdir(folder, 0755); err != nil {
		return false, err
	}
	if runtime.GOOS != "windows" {
		err = os.Chmod(folder, 0555)
	} else if output, denied := exec.Command("icacls", filepath.FromSlash(folder), "/deny", "*S-1-1-0:(WD)").CombinedOutput(); denied != nil { // Everyone
		err = fmt.Errorf("icacls: %w %s", denied, output)
	}
	if err != nil || os.WriteFile(folder+"/probe", nil, 0644) != nil {
		return err == nil, err
	}
	return false, os.Remove(folder + "/probe")
}

// B16: what an upload left out stays on the page until it is closed, however long it is. It went after 8 seconds, as any
// other message: an upload may take minutes, and who was looking at something else wasn't told that a file isn't there.
func TestR255_B16_ThePageKeepsWhatWasDiscarded(t *testing.T) {
	page, err := fs.ReadFile(embeddedGUI, "turbo.dev/inside/#.html")
	if err != nil {
		t.Fatal(err)
	}
	stays := regexp.MustCompile(`if\(/([^/]+)/\.test\(a\.dataset\.ok\)\)\{ return; \}\s+statusMessageEl\.T = setTimeout\(`).FindSubmatch(page)
	if stays == nil {
		t.Fatal("the page takes every message away")
	}
	u, these := r255UploadsSite(t), regexp.MustCompile(string(stays[1]))
	for _, names := range [][]string{{"site/a.txt", "site/a.txt"}, {"site/a.txt", "site/CON.txt"}, {"site/a.txt", "site/b.txt"}} {
		if code, answer := u.uploadNamed(names...); code != 200 || these.MatchString(answer) != (answer != "Data uploaded") {
			t.Errorf("%q: %d %q, and the page keeps those with %q", names, code, answer, these)
		}
	}
	if !bytes.Contains(page, []byte("statusMessageEl.onclick(); // That of the upload before")) {
		t.Error("the message of an upload is still there while the next one is sent")
	}
	if !regexp.MustCompile(`\[data-large-ok\], \[data-large-error\] \{[^}]*max-height: 100%;[^}]*overflow-y: auto;`).Match(page) {
		t.Error("the end of a message larger than the window can't be read")
	}
}
