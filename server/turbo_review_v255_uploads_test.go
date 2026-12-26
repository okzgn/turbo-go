package server

// The tests of B13 of the review of v2.5.5, an upload that couldn't take the place of @ and couldn't be undone either:
// the site was left without its files, and the answer said that nothing had changed. And those of B31, an upload that
// Windows didn't let take the place of an @ in use: it was refused at the first try, and in a site with visits it could
// be any.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// r255Open is the error with which Windows refuses to move an @ that has something open: ERROR_ACCESS_DENIED (5), or
// ERROR_SHARING_VIOLATION (32) if it is @ itself, as that of a process that works in it.
func r255Open(code syscall.Errno) error {
	return &os.LinkError{Op: "rename", Old: "@", New: "@.previous", Err: code}
}

// waits changes for how long an upload waits for what is open in @, while the test lasts.
func (u *r255Uploads) waits(wait time.Duration) {
	previous := publicDirWait
	u.t.Cleanup(func() { publicDirWait = previous })
	publicDirWait = wait
}

// r255Uploaded is the answer to an upload that goes on while the test does something else.
type r255Uploaded struct {
	code   int
	body   string
	header http.Header
	err    error
}

// uploading starts an upload of files to the site, through server, whose client leaves when ctx ends.
func (u *r255Uploads) uploading(ctx context.Context, server r255Server, names ...string) <-chan r255Uploaded {
	u.t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	_ = form.WriteField("b", "Admin")
	for _, name := range names {
		part, err := form.CreatePart(textproto.MIMEHeader{"Content-Disposition": {fmt.Sprintf(`form-data; name="f"; filename="site/%s"`, name)}})
		if err != nil {
			u.t.Fatal(err)
		}
		fmt.Fprintf(part, "the uploaded %s", name)
	}
	form.Close()
	request, err := http.NewRequestWithContext(ctx, "POST", server.base+"/admin:inside:hardUpload?s=localhost&d=", &body)
	if err != nil {
		u.t.Fatal(err)
	}
	request.Host = "localhost"
	request.Header.Set("Content-Type", form.FormDataContentType())
	request.Header.Set("ok", u.token)
	answers := make(chan r255Uploaded, 1)
	go func() {
		response, err := server.client.Do(request)
		if err != nil {
			answers <- r255Uploaded{err: err}
			return
		}
		defer response.Body.Close()
		text, err := io.ReadAll(response.Body)
		answers <- r255Uploaded{response.StatusCode, string(text), response.Header, err}
	}()
	return answers
}

// r255Refused is the answer to an upload that can't take the place of @, which stays as it was.
const r255Refused = "The public directory could not be replaced (open files?); nothing was changed"

// B31: what is open in @, for an instant or for longer than the upload insists with every request stopped, is waited for,
// on Windows, the only system that doesn't move it. Any other error is final, as it was, and is so at the first try.
func TestR255_B31_WhatIsOpenIsWaitedFor(t *testing.T) {
	const insists = 200 * time.Millisecond
	for _, c := range []struct {
		code syscall.Errno
		open time.Duration // For how long, since the first try
		wait bool
	}{
		{5, insists / 4, true}, {32, insists / 4, true}, {5, 3 * insists, true}, {32, 3 * insists, true},
		{2, insists / 4, false}, {3, insists / 4, false}, {33, insists / 4, false}, {145, insists / 4, false},
	} {
		t.Run(fmt.Sprintf("error %d for %v", c.code, c.open), func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(insists)
			tries := 0
			var until time.Time
			u.renames(func(from, to string, do func() error) error {
				if from != "@" || to != "@.previous" {
					return do()
				}
				if tries++; tries == 1 {
					until = time.Now().Add(c.open)
				}
				if time.Now().Before(until) {
					return r255Open(c.code)
				}
				return do()
			})
			code, body := u.upload("index.html", "css/b.css")
			uploads, previous := u.aside()
			if len(uploads)+len(previous) > 0 {
				t.Errorf("left next to @: %v %v", uploads, previous)
			}
			if c.wait && runtime.GOOS == "windows" {
				if code != 200 || body != "Data uploaded" || strings.Contains(u.logs.String(), "hardUpload") {
					t.Errorf("%d %q, and the log says %q; expected 200, and nothing in the log", code, body, u.logs.String())
				}
				u.same("after the upload", "@", u.has("@"), r255Tree(func(name string) string { return "the uploaded " + name }, "index.html", "css/b.css"))
				return
			}
			if code != 400 || body != r255Refused || tries != 1 {
				t.Errorf("%d %q after %d tries; expected 400 after one", code, body, tries)
			}
			u.same("after the upload", "@", u.has("@"), u.before)
		})
	}
}

// r255OnWindows skips a test of an upload that waits: the other systems move what is open.
func r255OnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("only Windows doesn't move a folder while something of it is open")
	}
}

// r255Visits has the global lock taken without stopping, as many visitors do, until the function that it returns is called:
// visit is what each one does with it.
func r255Visits(visit func()) (stop func()) {
	ending, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-ending:
				return
			default:
				withGlobalLock(visit)
			}
		}
	}()
	return func() { close(ending); <-ended }
}

// B31: an @ that is open all the time is given up once the wait is over, with the answer that it had, and it was left as it
// was. Meanwhile it is tried now and then, not without stopping, and the lock is let go after each try.
func TestR255_B31_WhatStaysOpen(t *testing.T) {
	r255OnWindows(t)
	const insists, waits = 100 * time.Millisecond, 600 * time.Millisecond
	u := r255UploadsSite(t)
	u.insists(insists)
	u.waits(waits)
	visits, triesAfter := 0, map[int]int{} // How many tries there are between two visits; the global lock guards them
	stop := r255Visits(func() { visits++ })
	tries := 0
	var first, last time.Time
	u.renames(func(from, to string, do func() error) error {
		if last = time.Now(); tries == 0 {
			first = last
		}
		tries++
		triesAfter[visits]++
		return r255Open(5)
	})
	code, body := u.upload("index.html")
	stop()
	if code != 400 || body != r255Refused {
		t.Errorf("%d %q; expected 400, with nothing changed", code, body)
	}
	if most := 2*int(insists/(5*time.Millisecond)+1) + int(waits/publicDirPause) + 1; tries > most || last.Sub(first) < waits {
		t.Errorf("%d tries in %v; expected %d at most, for %v at least", tries, last.Sub(first), most, waits)
	}
	insisted := 0
	for _, n := range triesAfter {
		if n > 1 {
			insisted++
		}
	}
	if insisted >= len(triesAfter)-insisted {
		t.Errorf("of the %d times that it had the lock, it insisted %d; expected the first and the last", len(triesAfter), insisted)
	}
	u.same("after the upload", "@", u.has("@"), u.before)
	if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
		t.Errorf("left next to @: %v %v", uploads, previous)
	}
	if said := r255Lines(u.logs, "level=ERROR", "hardUpload", "rename @ @.previous"); len(said) != 1 {
		t.Errorf("the log says %q; expected a line with the reason", u.logs.String())
	}
}

// B31: what has something of @ open may need Turbo to let it go: a script that asks it for a page. While an upload waits,
// every request is served.
func TestR255_B31_TheOthersAreServedMeanwhile(t *testing.T) {
	r255OnWindows(t)
	u := r255UploadsSite(t)
	u.insists(50 * time.Millisecond)
	u.waits(4 * time.Second) // Less than the client of the upload waits for its answer
	var served atomic.Bool
	tried, first := make(chan struct{}), sync.Once{}
	u.renames(func(from, to string, do func() error) error {
		if !served.Load() {
			first.Do(func() { close(tried) })
			return r255Open(5)
		}
		return do()
	})
	go func() {
		<-tried
		for range 5 {
			if code, body, err := get(u.base, "/css/a.css", nil); err != nil || code != 200 || body != "the previous css/a.css" {
				t.Errorf("a page while the upload waits: %d %q, %v; expected it as it was", code, body, err)
				return
			}
		}
		served.Store(true)
	}()
	if code, body := u.upload("index.html"); code != 200 {
		t.Errorf("%d %q; expected 200 once the script has its pages", code, body)
	}
}

// B31: on a slow disk a try takes long, and every request waits for it: the tries leave the others most of the time.
func TestR255_B31_ASlowDiskIsTriedLess(t *testing.T) {
	r255OnWindows(t)
	const slow, waits = 60 * time.Millisecond, 1200 * time.Millisecond
	u := r255UploadsSite(t)
	u.insists(0)
	u.waits(waits)
	tries := 0
	u.renames(func(from, to string, do func() error) error {
		tries++
		time.Sleep(slow)
		return r255Open(5)
	})
	code, body := u.upload("index.html")
	if most := int(waits/(4*slow)) + 2; code != 400 || tries < 2 || tries > most {
		t.Errorf("%d %q after %d tries of %v in %v; expected 400 after %d at most", code, body, tries, slow, waits, most)
	}
}

// B31: with visitors who read without stopping, something of @ is open each time that the lock is free. While a try that
// insists has it, no request starts, and what they were reading ends. The first one does, and most uploads need no more;
// and so does the last one, for when something else was open at the first.
func TestR255_B31_WithVisitorsAllTheTime(t *testing.T) {
	r255OnWindows(t)
	for _, c := range []struct {
		name     string
		download bool // Someone was downloading something at the first try, and no longer is at the next one
		waits    time.Duration
	}{{"the first try", false, 4 * time.Second}, {"the last try", true, 200 * time.Millisecond}} {
		t.Run(c.name, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(500 * time.Millisecond)
			u.waits(c.waits)
			tried, download := false, c.download
			var open time.Time // Until when the last visitor has a file open. The global lock guards the three
			u.renames(func(from, to string, do func() error) error {
				if from == "@" && to == "@.previous" {
					if tried = true; download || time.Now().Before(open) {
						return r255Open(5)
					}
				}
				return do()
			})
			stop := r255Visits(func() { open, download = time.Now().Add(50*time.Millisecond), download && !tried })
			began := time.Now()
			code, body := u.upload("index.html")
			took := time.Since(began)
			stop()
			if code != 200 || !c.download && took > c.waits {
				t.Errorf("%d %q in %v; expected 200", code, body, took)
			}
		})
	}
}

// B31: the time of a request (RT) is for it to arrive, and that of its answer (WT) counts from when there is one: neither
// ends an upload that waits, nor is taken for a client that left.
func TestR255_B31_TheWaitHasATimeOfItsOwn(t *testing.T) {
	r255OnWindows(t)
	r255QuickPasswords(t) // The check of the current one is in RT
	for _, protocol := range []string{"HTTP/1", "HTTP/2"} {
		t.Run(protocol, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(50 * time.Millisecond)
			const read, write, open = time.Second, 400 * time.Millisecond, 1600 * time.Millisecond
			r255Limits(read, write)
			servers := r255Servers(t)
			var until time.Time
			u.renames(func(from, to string, do func() error) error {
				if until.IsZero() {
					until = time.Now().Add(open)
				}
				if time.Now().Before(until) {
					return r255Open(5)
				}
				return do()
			})
			if answer := <-u.uploading(context.Background(), servers[protocol], "index.html"); answer.err != nil || answer.code != 200 {
				t.Errorf("%+v; expected 200 after %v, with %v to arrive and %v to be answered", answer, open, read, write)
			}
		})
	}
}

// B31: what can change before an upload takes the place of @ is looked at each time that it is tried: its session, its
// site, the directory of the sites. So is its client, who may have left (what is cancelled can't be in place seconds
// later), and @: another upload that came later may be there already, and this one would undo it.
func TestR255_B31_WhatChangesWhileItWaits(t *testing.T) {
	r255OnWindows(t)
	const session, client, later = "its session is closed", "its client leaves", "another one comes later"
	for _, c := range []struct {
		name, protocol string
		code           int // 0: no answer comes
		body           string
	}{
		{session, "HTTP/1", 0, ""},
		{"its site is deleted", "HTTP/1", 400, "Site not found"},
		{"the directory of the sites is another", "HTTP/1", 400, "The sites directory changed during the upload: nothing was replaced"},
		{client, "HTTP/1", 0, ""},
		{client, "HTTP/2", 0, ""},
		{later, "HTTP/1", 400, r255Refused},
	} {
		t.Run(c.name+" over "+c.protocol, func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(50 * time.Millisecond)
			u.waits(time.Minute)
			servers := r255Servers(t)
			var open atomic.Bool
			open.Store(true)
			tried, own := make(chan struct{}), "" // Where the first upload moves @; the global lock guards it
			previous := renameFile
			t.Cleanup(func() { renameFile = previous })
			renameFile = func(from, to string) error {
				if strings.Contains(to, publicDirName+previousFolderMark) {
					if own == "" {
						own = to
						close(tried)
					}
					if to == own && open.Load() {
						return r255Open(5)
					}
				}
				return previous(from, to)
			}
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			answers := u.uploading(ctx, servers[c.protocol], "index.html")
			<-tried
			withGlobalLock(func() {}) // The first try is over
			expected := u.before
			switch c.name {
			case session:
				withGlobalLock(closeSessionsLocked)
			case "its site is deleted":
				deleteSite("localhost", "")
			case "the directory of the sites is another":
				dir := sitesDir.Get()
				withGlobalLock(func() { sitesDir.Set(filepath.ToSlash(t.TempDir()) + "/") })
				defer withGlobalLock(func() { sitesDir.Set(dir) })
			case client:
				leave()
			case later:
				if answer := <-u.uploading(context.Background(), servers["HTTP/1"], "later.html"); answer.code != 200 {
					t.Fatalf("the later one: %+v; expected 200", answer)
				}
				expected = r255Tree(func(name string) string { return "the uploaded " + name }, "later.html")
			}
			// It gives up at once, with @ still open
			if !eventually(20*time.Second, func() bool { uploads, _ := u.aside(); return len(uploads) == 0 }) {
				t.Error("the upload goes on waiting")
			}
			open.Store(false)
			if !eventually(20*time.Second, func() bool { uploads, _ := u.aside(); return len(uploads) == 0 }) {
				t.Fatal("the upload doesn't end")
			}
			u.same("after the upload", "@", u.has("@"), expected)
			answer := <-answers
			switch c.name {
			case session:
				if answer.err != nil || answer.header.Get("X-Turbo-Login") != "required" {
					t.Errorf("%+v; expected to sign in again", answer)
				}
			case client:
				if !errors.Is(answer.err, context.Canceled) {
					t.Errorf("%+v; expected none", answer)
				}
			default:
				if answer.err != nil || answer.code != c.code || answer.body != c.body {
					t.Errorf("%+v; expected %d %q", answer, c.code, c.body)
				}
			}
		})
	}
}

// B31: an @ that was moved although the error says that it is open (a share that lost the answer) isn't tried again: there
// is none any more. It goes back, as with any other error.
func TestR255_B31_MovedThoughItSaysThatItIsOpen(t *testing.T) {
	u := r255UploadsSite(t)
	tries := 0
	u.renames(func(from, to string, do func() error) error {
		err := do()
		if from == "@" && to == "@.previous" {
			if tries++; err == nil {
				return r255Open(5)
			}
		}
		return err
	})
	code, body := u.upload("index.html")
	if code != 400 || body != r255Refused || tries != 1 {
		t.Errorf("%d %q after %d tries; expected 400 after one", code, body, tries)
	}
	u.same("after the upload", "@", u.has("@"), u.before)
	if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
		t.Errorf("left next to @: %v %v", uploads, previous)
	}
}

// B31, with nothing simulated: a visitor takes a large file of @, slowly. If the download ends while the upload waits, the
// upload is made; if it goes on, the upload is refused, on Windows, and the site is as it was. The download is whole in
// both cases.
func TestR255_B31_WhileAFileIsDownloaded(t *testing.T) {
	const size = 64 << 20 // More than what goes out to a client that doesn't read
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("ends %v", ends), func(t *testing.T) {
			u := r255UploadsSite(t)
			u.insists(50 * time.Millisecond)
			if !ends {
				u.waits(300 * time.Millisecond)
			}
			u.write("@/large.bin", "")
			if err := os.Truncate(u.folder+"@/large.bin", size); err != nil {
				t.Fatal(err)
			}
			connection := r255AskUnread(t, u.base, "/large.bin")
			response, err := http.ReadResponse(bufio.NewReader(connection), nil) // It is on its way
			if err != nil {
				t.Fatal(err)
			}
			rest := func() {
				t.Helper()
				_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
				if n, err := io.Copy(io.Discard, response.Body); n != size || err != nil {
					t.Errorf("the download: %d bytes, %v; expected it whole", n, err)
				}
			}
			tried, first := make(chan struct{}), sync.Once{}
			u.renames(func(from, to string, do func() error) error {
				err := do()
				first.Do(func() { close(tried) })
				return err
			})
			answers := u.uploading(context.Background(), r255Server{u.base, &http.Client{Timeout: time.Minute}}, "index.html")
			<-tried
			if ends {
				rest()
			}
			answer := <-answers
			page, _ := os.ReadFile(u.folder + "@/index.html")
			style, _ := os.ReadFile(u.folder + "@/css/a.css")
			if !ends && runtime.GOOS == "windows" {
				if answer.code != 400 || answer.body != r255Refused || string(style) != "the previous css/a.css" || string(page) != "hello" {
					t.Errorf("%+v, css/a.css %q, index.html %q; expected 400 and the site as it was", answer, style, page)
				}
			} else if answer.code != 200 || string(page) != "the uploaded index.html" || len(style) != 0 {
				t.Errorf("%+v, index.html %q, css/a.css %q; expected 200 and the upload in place", answer, page, style)
			}
			if !ends {
				rest()
			}
			if uploads, previous := u.aside(); len(uploads)+len(previous) > 0 {
				t.Errorf("left next to @: %v %v", uploads, previous)
			}
		})
	}
}

// r255OpenAt lists what this process has open of a folder, itself included. Only Linux says it.
func r255OpenAt(folder string) (open []string) {
	entries, _ := os.ReadDir("/proc/self/fd")
	for _, entry := range entries {
		if path, err := os.Readlink("/proc/self/fd/" + entry.Name()); err == nil && (path == folder || strings.HasPrefix(path, folder+"/")) {
			open = append(open, path)
		}
	}
	return open
}

// B31, with nothing simulated: Turbo itself had @ open for as long as one of its scripts took to have its body, to run and
// to have its answer read, whether the script had something of @ open or not. On Windows, a site with a script in use all
// the time couldn't be uploaded, nor deleted. The script goes on, and its answer is whole.
func TestR255_B31_AScriptDoesNotHoldThePublicFolder(t *testing.T) {
	dir, servers := r255ScriptsSite(t)
	u := &r255Uploads{t: t, folder: dir + "localhost/", base: servers["HTTP/1"].base}
	u.token = login(t, u.base)
	u.waits(2 * time.Second) // Enough for an antivirus that looks at what was just uploaded, and not for the scripts
	folder, err := filepath.EvalSymlinks(u.folder + "@")
	if err != nil {
		t.Fatal(err)
	}
	runs := func(mode string) (stop func()) {
		t.Helper()
		ctx, leave := context.WithCancel(context.Background())
		path := map[string]string{"cgi": "/x.cgi?early=1&sleep=60000", "dx": "/x.dx?chunks=1&size=10&hold=60000"}[mode]
		request, _ := http.NewRequestWithContext(ctx, "GET", u.base+path, nil)
		request.Host = "localhost"
		response, err := servers["HTTP/1"].client.Do(request) // Its headers have come
		if err != nil || response.StatusCode != 200 {
			t.Fatalf("%s: %v, %v", mode, response, err)
		}
		return func() { leave(); response.Body.Close() }
	}
	for _, mode := range []string{"cgi", "dx"} {
		check := func(when string) {
			t.Helper()
			if open := r255OpenAt(folder); len(open) > 0 {
				t.Errorf("%s, %s: Turbo has %q open", mode, when, open)
			}
			if code, body := u.upload("x.cgi", "x.dx"); code != 200 {
				t.Errorf("%s, %s: the upload gets %d %q; expected 200", mode, when, code, body)
			}
		}
		ended := func(when string) {
			t.Helper()
			if !eventually(10*time.Second, func() bool { running, outputs := r250CGIState(); return running == 0 && outputs == 0 }) {
				t.Fatalf("%s, %s: the script goes on", mode, when)
			}
		}

		stop := runs(mode)
		check("while it runs")
		stop()
		ended("once its client left")

		const size = 256 << 10
		connection := r250HoldBody(t, u.base, "/x."+mode, 0)
		connection.Close()
		ended("without a body")
		body, send := io.Pipe()
		request, _ := http.NewRequest("POST", u.base+"/x."+mode, body)
		request.Host, request.ContentLength = "localhost", size
		answers := make(chan r255Uploaded, 1)
		go func() {
			response, err := servers["HTTP/1"].client.Do(request)
			if err != nil {
				answers <- r255Uploaded{err: err}
				return
			}
			defer response.Body.Close()
			text, err := io.ReadAll(response.Body)
			answers <- r255Uploaded{response.StatusCode, string(text), response.Header, err}
		}()
		_, _ = send.Write(make([]byte, size/2))
		if !eventually(10*time.Second, func() bool { return cgiBodyInUse.Load() > 0 }) {
			t.Fatalf("%s: its body doesn't come", mode)
		}
		check("while its body comes")
		_, _ = send.Write(make([]byte, size/2))
		send.Close()
		if answer := <-answers; answer.err != nil || answer.code != 200 || !strings.Contains(answer.body, fmt.Sprint(size)) {
			t.Errorf("%s: %+v; expected its answer, with the %d bytes that it got", mode, answer, size)
		}
		ended("once it answered")

		unread := r255AskUnread(t, u.base, r255Large(mode))
		if !eventually(20*time.Second, func() bool { running, outputs := r250CGIState(); return running == 0 && outputs == 1 }) {
			t.Fatalf("%s: the script doesn't end", mode)
		}
		check("while its client reads its answer")
		if n, err := unread.rest(); n != 16<<20 || err != nil {
			t.Errorf("%s: its answer has %d bytes, %v; expected it whole", mode, n, err)
		}
		unread.Close()
		ended("once its answer was read")
	}
	defer runs("cgi")()
	if deleted, message, _ := deleteSiteFromPanel("localhost", ""); !deleted {
		t.Errorf("deleting the site while its script runs: %q; expected it deleted", message)
	}
}
