package server

// The tests of B13 of the review of v2.5.5, an upload that couldn't take the place of @ and couldn't be undone either:
// the site was left without its files, and the answer said that nothing had changed.

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// r255Uploads is the site localhost, whose @ has files, and a session of the panel to upload others.
type r255Uploads struct {
	t           *testing.T
	folder      string // That of the site, with @ in it
	base, token string
	logs        *syncBuffer
	before      map[string]string // What @ had
}

func r255UploadsSite(t *testing.T) *r255Uploads {
	t.Helper()
	dir := initForTest(t)
	u := &r255Uploads{t: t, folder: dir + "localhost/"}
	for _, name := range []string{"css/a.css", "cache/page.html", "cache/deep/one.html", "uploads/photo.jpg"} {
		u.write("@/"+name, "the previous "+name)
	}
	u.before = u.has("@")
	u.base = startServer(t)
	u.token = login(t, u.base)
	u.logs = captureLog(t)
	return u
}

// write makes a file next to @, or in it, with its folders.
func (u *r255Uploads) write(name, content string) {
	u.t.Helper()
	if err := os.MkdirAll(u.folder+name[:strings.LastIndex(name, "/")], 0755); err != nil {
		u.t.Fatal(err)
	}
	if err := os.WriteFile(u.folder+name, []byte(content), 0644); err != nil {
		u.t.Fatal(err)
	}
}

// makes is what a script does while @ isn't there: a folder ("cache/"), or a file with its folders.
func (u *r255Uploads) makes(name string) {
	u.t.Helper()
	if file := strings.TrimSuffix(name, "/"); file != name || name == "" {
		if err := os.MkdirAll(u.folder+"@/"+file, 0755); err != nil {
			u.t.Fatal(err)
		}
		return
	}
	u.write("@/"+name, "the script's "+name)
}

// has lists what a folder next to @, or @, has.
func (u *r255Uploads) has(name string) map[string]string {
	return treeContents(filepath.ToSlash(u.folder+name), "", false)
}

// upload uploads files to the site.
func (u *r255Uploads) upload(names ...string) (int, string) {
	u.t.Helper()
	var files [][2]string
	for _, name := range names {
		files = append(files, [2]string{"site/" + name, "the uploaded " + name})
	}
	return hardUploadFiles(u.t, u.base, u.token, files)
}

// aside lists the folders of an upload that are left next to @, by the marks of their names.
func (u *r255Uploads) aside() (uploads, previous []string) {
	for _, name := range siteEntries(strings.TrimSuffix(u.folder, "localhost/")) {
		switch {
		case strings.HasPrefix(name, "@.upload-"):
			uploads = append(uploads, name)
		case strings.HasPrefix(name, "@.previous-"):
			previous = append(previous, name)
		}
	}
	return uploads, previous
}

// renames puts in the place of each rename what rename does of it, while the test lasts: from and to are relative to the
// folder of the site, with the random part of their names left out ("@.previous", "@.upload/css").
func (u *r255Uploads) renames(rename func(from, to string, do func() error) error) {
	u.t.Helper()
	previous := renameFile
	u.t.Cleanup(func() { renameFile = previous })
	short := func(path string) string {
		path = strings.TrimPrefix(filepath.ToSlash(path), u.folder)
		for _, mark := range []string{uploadFolderMark, previousFolderMark} {
			if name, rest, marked := strings.Cut(path, mark); marked {
				_, inside, _ := strings.Cut(rest, "/")
				path = strings.TrimSuffix(name+strings.TrimSuffix(mark, "-")+"/"+inside, "/")
			}
		}
		return path
	}
	renameFile = func(from, to string) error {
		return rename(short(from), short(to), func() error { return previous(from, to) })
	}
}

var errR255Held = errors.New("held by another process")

// insists changes for how long an upload insists, while the test lasts.
func (u *r255Uploads) insists(patience time.Duration) {
	previous := publicDirPatience
	u.t.Cleanup(func() { publicDirPatience = previous })
	publicDirPatience = patience
}

// same reports the differences between what a folder has and what it should have.
func (u *r255Uploads) same(when, what string, got, wanted map[string]string) {
	u.t.Helper()
	for name, content := range wanted {
		if found, there := got[name]; !there || found != content {
			u.t.Errorf("%s, %s: %s is %q (there: %v); expected %q", when, what, name, found, there, content)
		}
	}
	for name, content := range got {
		if _, expected := wanted[name]; !expected {
			u.t.Errorf("%s, %s: it also has %s, %q", when, what, name, content)
		}
	}
}

// r255Tree is what a folder with those files has, each with the content that content gives, and their folders.
func r255Tree(content func(name string) string, names ...string) map[string]string {
	tree := map[string]string{}
	for _, name := range names {
		for i, c := range name {
			if c == '/' {
				tree[name[:i]] = folderMark
			}
		}
		if !strings.HasSuffix(name, "/") {
			tree[name] = content(name)
		}
	}
	return tree
}

// B13: between the two renames with which an upload takes the place of @ there is no @, and a script that is running can
// make it again, to have its folder there. Then nothing could have that name: neither the upload nor the @ of before,
// which was left aside, the site without its files and the administrator with the answer that nothing had changed. What
// was uploaded goes into the @ that the script made.
func TestR255_B13_AScriptMakesThePublicFolderAgain(t *testing.T) {
	uploaded := func(name string) string { return "the uploaded " + name }
	for _, made := range []string{"", "cache/", "cache/page.html", "cache/deep/two.html"} {
		for _, files := range [][]string{{"index.html", "css/b.css", "img/logo.svg"}, {"index.html", "css/b.css", "cache/page.html", "cache/deep/two.html", "cache/deep/three.html"}} {
			t.Run(fmt.Sprintf("%q,%d", made, len(files)), func(t *testing.T) {
				u := r255UploadsSite(t)
				if runtime.GOOS != "windows" {
					if err := os.Chmod(u.folder+"@", 0750); err != nil {
						t.Fatal(err)
					}
				}
				u.renames(func(from, to string, do func() error) error {
					err := do()
					if from == "@" && err == nil {
						u.makes(made)
					}
					return err
				})
				code, body := u.upload(files...)
				if code != 200 || body != "Data uploaded" {
					t.Errorf("%d %q; expected 200 \"Data uploaded\"", code, body)
				}
				expected := r255Tree(uploaded, files...)
				if made != "" { // What the script made and the upload doesn't have stays
					for name, content := range r255Tree(func(name string) string { return "the script's " + name }, made) {
						if _, there := expected[name]; !there {
							expected[name] = content
						}
					}
				}
				u.same("after the upload", "@", u.has("@"), expected)
				if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
					t.Errorf("left next to @: %v %v", uploads, previous)
				}
				if info, err := os.Stat(u.folder + "@"); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0750 {
					t.Errorf("the permissions of @: %v %v; expected those that it had, 0750", info.Mode(), err)
				}
				if said := u.logs.String(); strings.Contains(said, "hardUpload") {
					t.Errorf("the log speaks of an upload that went well:\n%s", said)
				}
			})
		}
	}
}

// B13: on Windows a folder, or a file, can't be moved while another process has it open, as an antivirus does with what
// was just written. The upload waits for it a little, whether or not a script made @ meanwhile.
func TestR255_B13_HeldForAnInstant(t *testing.T) {
	for _, c := range []struct{ name, held, made string }{
		{"the upload", "@.upload", "none"},
		{"the upload, with an @ made meanwhile", "@.upload", "cache/"},
		{"a file of the @ made meanwhile", "@.upload/cache/page.html", "cache/page.html"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(5 * time.Second) // More than it takes, also with a busy processor
			var until time.Time
			u.renames(func(from, to string, do func() error) error {
				if (from == c.held || strings.HasPrefix(from, c.held+"/")) && time.Now().Before(until) {
					return errR255Held
				}
				err := do()
				if from == "@" && err == nil {
					until = time.Now().Add(50 * time.Millisecond)
					if c.made != "none" {
						u.makes(c.made)
					}
				}
				return err
			})
			code, body := u.upload("index.html", "cache/page.html")
			if code != 200 {
				t.Errorf("%d %q; expected 200", code, body)
			}
			u.same("after the upload", "@", u.has("@"), r255Tree(func(name string) string { return "the uploaded " + name }, "index.html", "cache/page.html"))
			if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
				t.Errorf("left next to @: %v %v", uploads, previous)
			}
		})
	}
}

// B13: an upload that can't be put at @, wholly or in part, is undone, and only then the answer says that nothing was
// changed. What a script made at @ meanwhile, and what of the upload was already with it, is left aside, and the log says
// where.
func TestR255_B13_AnUploadThatCantBeInPlace(t *testing.T) {
	for _, c := range []struct {
		name  string
		held  string // What can't be moved
		made  string // What the script makes while there is no @
		again bool   // It makes it again when that goes aside
		aside []string
	}{
		{"nothing made", "@.upload", "none", false, nil},
		{"a folder made", "@.upload", "cache/", false, []string{"cache/"}},
		{"a file made", "@.upload", "cache/page.html", false, []string{"cache/page.html"}},
		{"in part", "@.upload/css", "cache/page.html", false, []string{"cache/page.html", "index.html", "img/logo.svg"}},
		{"made twice", "@.upload", "cache/page.html", true, []string{"cache/page.html"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(100 * time.Millisecond)
			u.renames(func(from, to string, do func() error) error {
				if from == c.held || strings.HasPrefix(from, c.held+"/") || from == "@.upload" { // A folder can't be moved either if a part of it can't
					return errR255Held
				}
				err := do()
				if from == "@" && err == nil && c.made != "none" && (to == "@.previous" || c.again) {
					u.makes(c.made)
				}
				return err
			})
			code, body := u.upload("index.html", "css/b.css", "img/logo.svg")
			if code != 400 || body != "The public directory could not be replaced (open files?); nothing was changed" {
				t.Errorf("%d %q; expected 400, with nothing changed", code, body)
			}
			u.same("after the upload", "@", u.has("@"), u.before)
			uploads, previous := u.aside()
			if len(previous) > 0 {
				t.Errorf("the @ that was put back is also aside: %v", previous)
			}
			said := r255Lines(u.logs, "level=WARN", "left aside")
			if c.aside == nil {
				if len(uploads) > 0 || len(said) > 0 {
					t.Errorf("left next to @: %v, and the log says %q; expected nothing", uploads, said)
				}
				return
			}
			if len(uploads) != 1 || len(said) != 1 || !strings.Contains(said[0], uploads[0]) {
				t.Fatalf("left next to @: %v, and the log says %q; expected one folder, and its name", uploads, said)
			}
			u.same("after the upload", "what is aside", u.has(uploads[0]), r255Tree(func(name string) string {
				if strings.HasPrefix(name, "cache/") {
					return "the script's " + name
				}
				return "the uploaded " + name
			}, c.aside...))
		})
	}
}

// B13: when neither the upload can be put at @ nor the one that was there can go back, whole, the answer is a 500 with
// the folder that has what the site is missing, and the log has the reasons of both. It was the 400 that says that nothing
// was changed. The next start puts it back if there is no @, and only speaks of it if there is one.
func TestR255_B13_WhatCantBePutBackIsSaid(t *testing.T) {
	for _, c := range []struct {
		name    string
		held    func(from, to string) bool
		away    bool // The disk goes away after the first rename, and is back after the answer
		made    string
		missing []string // What stays aside; nil for everything
		reasons []string
	}{
		{"everything", func(from, to string) bool { return to == "@" }, false, "none", nil, []string{"reason of @.upload", "reason of @.previous"}},
		{"a part", func(from, to string) bool {
			return strings.HasPrefix(from, "@.upload") || to == "@/uploads" || strings.HasPrefix(to, "@/uploads/")
		}, false, "cache/", []string{"uploads/photo.jpg"}, []string{"reason of @.upload", "reason of @.previous/uploads"}},
		{"the disk", func(from, to string) bool { return false }, true, "none", nil, []string{" error=", " backError="}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(100 * time.Millisecond)
			away := strings.TrimSuffix(u.folder, "/") + ".away"
			move := func(from, to string) {
				err := os.Rename(from, to)
				for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); err = os.Rename(from, to) {
					time.Sleep(10 * time.Millisecond) // On Windows, while an antivirus looks at what was just written
				}
				if err != nil {
					t.Error(err)
				}
			}
			u.renames(func(from, to string, do func() error) error {
				if c.held(from, to) {
					return fmt.Errorf("reason of %s", from)
				}
				err := do()
				if from == "@" && err == nil && c.made != "none" {
					u.makes(c.made)
				}
				if from == "@" && err == nil && c.away {
					move(u.folder, away)
				}
				return err
			})
			code, body := u.upload("index.html", "css/b.css")
			if c.away {
				move(away, u.folder)
			}
			_, previous := u.aside()
			if len(previous) != 1 {
				t.Fatalf("%d %q, and aside %v; expected the @ that was there, or what is left of it", code, body, previous)
			}
			if code != 500 || !strings.Contains(body, u.folder+previous[0]) || strings.Contains(body, "nothing was changed") {
				t.Errorf("%d %q; expected 500 with the folder %s", code, body, u.folder+previous[0])
			}
			said := r255Lines(u.logs, append(c.reasons, "level=ERROR", "hardUpload", previous[0])...)
			if len(said) != 1 {
				t.Errorf("the log says %q; expected a line with the folder and both reasons\n%s", said, u.logs.String())
			}
			content := func(name string) string { return "the previous " + name }
			missing := u.before
			if c.missing != nil {
				missing = r255Tree(content, c.missing...)
				stays := map[string]string{}
				for name, content := range u.before {
					if _, gone := missing[name]; !gone {
						stays[name] = content
					}
				}
				u.same("after the upload", "@", u.has("@"), stays)
			} else if _, err := os.Lstat(u.folder + "@"); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("@ is there: %v", err)
			}
			u.same("after the upload", "what the answer names", u.has(previous[0]), missing)

			// The next start
			logged := len(u.logs.String())
			dir := strings.TrimSuffix(u.folder, "localhost/")
			restored := cleanInterruptedWork(dir, dir)
			_, previous = u.aside()
			if c.missing == nil {
				if !restored || len(previous) > 0 {
					t.Errorf("the next start: put back %v, aside %v; expected everything back", restored, previous)
				}
				u.same("after the next start", "@", u.has("@"), u.before)
				return
			}
			if text := u.logs.String()[logged:]; restored || len(previous) != 1 || !strings.Contains(text, previous[0]) || !strings.Contains(text, "isn't missing any of it") {
				t.Errorf("the next start: put back %v, aside %v, and the log says %q; expected it where it was, and to be told to look at it", restored, previous, text)
			}
		})
	}
}

// B13: an @ that can't be moved stays where it is, and nothing else is tried: the answer was already right. If it was
// moved although the error said that it wasn't (a share that lost the answer), it goes back.
func TestR255_B13_APublicFolderThatCantBeMoved(t *testing.T) {
	for _, moved := range []bool{false, true} {
		t.Run(fmt.Sprintf("moved %v", moved), func(t *testing.T) {
			u := r255UploadsSite(t)
			var tried []string
			u.renames(func(from, to string, do func() error) error {
				tried = append(tried, from+" to "+to)
				if from == "@" && to == "@.previous" {
					if moved {
						if err := do(); err != nil {
							t.Error(err)
						}
					}
					return errR255Held
				}
				return do()
			})
			code, body := u.upload("index.html")
			if code != 400 || body != "The public directory could not be replaced (open files?); nothing was changed" {
				t.Errorf("%d %q; expected 400, with nothing changed", code, body)
			}
			u.same("after the upload", "@", u.has("@"), u.before)
			if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
				t.Errorf("left next to @: %v %v", uploads, previous)
			}
			if !moved && len(tried) != 1 {
				t.Errorf("renames tried: %q; expected only the one that failed", tried)
			}
		})
	}
}

// B13: an @ that is a link to the folder of a release goes back as it was, a link, and what it leads to is never moved to
// another one: a script that insists on having its own @ leaves the link aside, and the answer says so.
func TestR255_B13_ALinkKeepsItsFolder(t *testing.T) {
	for _, insists := range []bool{false, true} {
		t.Run(fmt.Sprintf("insists %v", insists), func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(100 * time.Millisecond)
			release := filepath.ToSlash(t.TempDir()) + "/release"
			r255Move(t, u.folder+"@", release)
			r255Link(t, release, u.folder+"@")
			u.renames(func(from, to string, do func() error) error {
				if strings.HasPrefix(from, "@.upload") {
					return errR255Held
				}
				err := do()
				if from == "@" && err == nil && (to == "@.previous" || insists) {
					u.makes("cache/")
				}
				return err
			})
			code, body := u.upload("index.html")
			u.same("after the upload", "the release", treeContents(release, "", false), u.before)
			_, previous := u.aside()
			if insists {
				if code != 500 || len(previous) != 1 || !strings.Contains(body, previous[0]) {
					t.Fatalf("%d %q, aside %v; expected 500 with the link that is aside", code, body, previous)
				}
				if info, err := os.Lstat(u.folder + previous[0]); err != nil || info.IsDir() {
					t.Errorf("what is aside isn't the link: %v %v", info, err)
				}
				return
			}
			if info, err := os.Lstat(u.folder + "@"); code != 400 || err != nil || info.IsDir() || len(previous) > 0 {
				t.Errorf("%d %q, @ is %v %v, aside %v; expected 400 and the link at @", code, body, info, err, previous)
			}
		})
	}
}

// B13: with nothing simulated, a script that makes "@/cache" as soon as it isn't there, without stopping. On Windows, where
// @ isn't there for some 3 ms, it had time to in every upload, and each left the site without its files. An upload can
// still be refused, if the script has something of @ open when it is moved: the site goes on as it was, as the answer says.
func TestR255_B13_WhileAScriptInsists(t *testing.T) {
	u := r255UploadsSite(t)
	stop, stopped := make(chan struct{}), make(chan int)
	go func() {
		made := 0
		for {
			select {
			case <-stop:
				stopped <- made
				return
			default:
				if os.Mkdir(u.folder+"@", 0755) == nil {
					made++
				}
				os.Mkdir(u.folder+"@/cache", 0755)
			}
		}
	}()
	defer func() {
		close(stop)
		t.Logf("the script made @ again %d times", <-stopped)
	}()
	inPlace, done := "css/a.css", 0
	for n := 0; n < 20; n++ {
		name := fmt.Sprintf("page%d.txt", n)
		code, body := u.upload(name, "css/b.css")
		switch code {
		case 200:
			inPlace = name
			done++
		case 400:
		default:
			t.Errorf("upload %d: %d %q; expected 200, or 400 with nothing changed", n, code, body)
		}
		request, _ := http.NewRequest("GET", u.base+"/"+inPlace, nil)
		request.Host = "localhost"
		response, err := (&http.Client{Timeout: clientTimeout()}).Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatalf("upload %d: %d %q, and %s gives %d; expected it in place", n, code, body, inPlace, response.StatusCode)
		}
	}
	if done < 10 {
		t.Errorf("%d uploads of 20 were done", done)
	}
}
