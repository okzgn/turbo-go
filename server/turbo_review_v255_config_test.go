package server

// The tests of the findings about turbo.config of the review of v2.5.5: each failed before its fix.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// r255EditConfig writes turbo.config as a hand edit that the next reload sees.
func r255EditConfig(t *testing.T, dir, config string) {
	t.Helper()
	if err := os.WriteFile(dir+configFileName, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	withGlobalLock(func() { configFileStamp = configStamp{} })
}

// M7: a key of turbo.config that the same object already has makes the file invalid, at any level and also when it is
// written with escapes; the message says where both are, and shows no password. The decoder kept the last one, whole.
func TestR255_M7_ARepeatedKeyMakesTheFileInvalid(t *testing.T) {
	path := filepath.ToSlash(t.TempDir()) + "/" + configFileName
	for _, c := range []struct{ what, config, position, where, first, marked string }{
		{"a site", "{\n  \"^\": {\"v\": \"2\"},\n  \"localhost\": {\"\": {\"?\": {\"php\": \"x\"}}},\n  \".\": {},\n  \"localhost\": {}\n}",
			"Line 5, column 3", `"localhost"`, "line 3, column 3", `"localhost": {}`},
		{"a site, with an escape", "{\"localhost\": {},\n \"localh\\u006fst\": {}}",
			"Line 2, column 2", `"localhost"`, "line 1, column 2", `"localh\u006fst"`},
		{"the section of a site", "{\"localhost\": {\n\"\": {},\n\"www\": {},\n\"\": {}}}",
			"Line 4, column 1", `"localhost" > ""`, "line 2, column 1", `"": {}}}`},
		{"a subdomain", "{\"localhost\": {\n\"www\": {},\n\"\": {},\n\"www\": {}}}",
			"Line 4, column 1", `"localhost" > "www"`, "line 2, column 1", `"www": {}}}`},
		{"a list of a site", "{\"localhost\": {\"\": {\n\"?\": {\"php\": \"x\"},\n\"-\": {},\n\"?\": {\"lua\": \"y\"}}}}",
			"Line 4, column 1", `"localhost" > "" > "?"`, "line 2, column 1", `"?": {"lua"`},
		{"an entry of a list", "{\"localhost\": {\"\": {\"?\": {\"php\": \"x\",\n\"lua\": \"y\", \"php\": \"z\"}}}}",
			"Line 2, column 13", `"localhost" > "" > "?" > "php"`, "line 1, column 27", `"php": "z"`},
		{"the settings", "{\n\".\": {\"PA\": \"localhost\"},\n\".\": {\"MBB\": 1}}",
			"Line 3, column 1", `"."`, "line 2, column 1", `".": {"MBB"`},
		{"a setting", "{\".\": {\"PA\": \"localhost\",\n\"MBB\": 1,\n\"PA\": \"\"}}",
			"Line 3, column 1", `"." > "PA"`, "line 1, column 8", `"PA": ""`},
		{"a setting, the last one of another type", "{\".\": {\"PA\": \"localhost\",\n\"PA\": 5}}",
			"Line 2, column 1", `"." > "PA"`, "line 1, column 8", `"PA": 5`},
		{"a setting, first with an escape", "{\".\": {\"\\u0050A\": \"localhost\",\n\"PA\": \"\"}}",
			"Line 2, column 1", `"." > "PA"`, "line 1, column 8", `"PA": ""`},
		{"a denied IP, in lines of Windows", "{\r\n\"@\": {\"192.0.2.1\": \"0\",\r\n\"192.0.2.2\": \"0\",\r\n\"192.0.2.1\": \"1\"}}",
			"Line 4, column 1", `"@" > "192.0.2.1"`, "line 2, column 7", `"192.0.2.1": "1"`},
		{"the schema", "{\"^\": {\"v\": \"2\"}, \"^\": {}}",
			"Line 1, column 19", `"^"`, "line 1, column 2", `"^": {}`},
		{"three times: the second", "{\"@\": {},\n\"@\": {},\n\"@\": {}}",
			"Line 2, column 1", `"@"`, "line 1, column 2", `"@": {},`},
		{"what isn't UTF-8, which is read as the same", "{\"_\": {\"a\xff\": \"1\",\n\"a\xfe\": \"2\"}}",
			"Line 2, column 1", `"_" > "a` + "\ufffd" + `"`, "line 1, column 8", `"a\xfe": "2"`},
		{"in an array", "{\".\": {\"MBB\": [{\"x\": 1},\n{\"x\": 1, \"x\": 2}]}}",
			"Line 2, column 10", `"." > "MBB" > "1" > "x"`, "line 2, column 2", `"x": 2`},
		{"the password hash", "{\".\": {\"PH\": \"secret-1\",\n\"PH\": \"secret-2\"}}",
			"Line 2, column 1", `"." > "PH"`, "line 1, column 8", `"PH": "********"`},
		{"in a password that is an object", "{\".\": {\"P\": {\"secret-1\": 1,\n\"secret-1\": 2}}}",
			"Line 2, column 1", `"." > "P" > "…"`, "line 1, column 14", "**************}}"},
	} {
		if err := os.WriteFile(path, []byte(c.config), 0600); err != nil {
			t.Fatal(err)
		}
		config, err := parseSiteConfig(path)
		if !errors.As(err, &configRepeatedKeyError{}) || config.raw != nil {
			t.Errorf("%s: read as %v, %v; expected it refused for its repeated key", c.what, config.raw, err)
			continue
		}
		message := configErrorMessage(err, true)
		lines := strings.Split(message, "\n")
		if lines[0] != "turbo.config has a repeated key and Turbo does not start, so as not to lose the configuration." || lines[1] != "  File: "+path {
			t.Errorf("%s: the message starts with\n%s\n%s", c.what, lines[0], lines[1])
		}
		if expected := "  " + c.position + ": " + c.where + " is repeated: the same object already has it, in " + c.first + ". "; !strings.HasPrefix(lines[2], expected) {
			t.Errorf("%s: the message says\n%s\nexpected\n%s", c.what, lines[2], expected)
		}
		if mark := strings.Index(lines[4], "^"); mark == -1 || !strings.HasPrefix(string([]rune(lines[3])[mark:]), c.marked) {
			t.Errorf("%s: the mark isn't under %s:\n%s\n%s", c.what, c.marked, lines[3], lines[4])
		}
		if strings.Contains(message, "secret") {
			t.Errorf("%s: the message shows what it shouldn't:\n%s", c.what, message)
		}
	}

	// The same key in different objects, and keys that are only alike, are no repeated keys
	if err := os.WriteFile(path, []byte(`{"localhost": {"": {"?": {"php": "x", "PHP": "y"}}, "www": {"?": {"php": "x"}, "=": {"/?": "/", "?": ""}}}, "a.test": {"": {"?": {"php": "x"}}}, ".": {"P": "secret", "p": "", "PA": "", "pa": ""}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseSiteConfig(path); err != nil {
		t.Errorf("a file without repeated keys: %v", err)
	}
}

// M7: with a repeated key, a reload keeps the configuration in use, whole, Turbo doesn't start, and a save first keeps a
// copy of what was written by hand. What the file said went into use without the settings of the first of the two (the
// scripts of the site were served as text, the panel answered on any host) and the next save lost them for good.
func TestR255_M7_TheConfigurationInUseStays(t *testing.T) {
	dir, base, _ := r255ScriptSites(t)
	withGlobalLock(func() { defaultSettingValidators["."]["PA"]("localhost", internalAuth) })
	if !saveDefaultConfig() {
		t.Fatal("saving failed")
	}
	saved, err := os.ReadFile(dir + configFileName)
	if err != nil {
		t.Fatal(err)
	}
	inUse := func(when string) {
		t.Helper()
		r255ScriptsRun(t, base, when, "localhost", "www.localhost")
		if access := panelAccess.Load().setting; access != "localhost" {
			t.Errorf("%s: the panel answers on %q; expected it only on localhost", when, access)
		}
	}
	logs := captureLog(t)
	var edited string
	for _, edit := range []struct{ what, old, new string }{
		{"a second block of the site", `{"^":{"v":"2"},`, `{"^":{"v":"2"},"localhost":{"":{"?":{"lua":"lua"}}},`},
		{"a block of the site at the end", `"}}`, `"},"localhost":{"":{}}}`},
		{"a second list", `"":{`, `"":{"?":{"cgi":"none"},`},
		{"PA above the one that was there", `".":{"M"`, `".":{"PA":"panel.test","M"`},
	} {
		edited = string(saved)
		if at := strings.LastIndex(edited, edit.old); at != -1 {
			edited = edited[:at] + edit.new + edited[at+len(edit.old):]
		}
		if edited == string(saved) {
			t.Fatalf("%s: turbo.config has no %s: the test proves nothing", edit.what, edit.old)
		}
		r255EditConfig(t, dir, edited)
		if err := updateSettings(true); !errors.As(err, &configRepeatedKeyError{}) {
			t.Errorf("%s: the reload gives %v; expected the file refused for its repeated key", edit.what, err)
		}
		inUse("after reading " + edit.what)
		if err := updateSettings(true); err != nil {
			t.Errorf("%s: it is read again without having changed: %v", edit.what, err)
		}
	}
	if strings.Contains(logs.String(), "read and applied") {
		t.Errorf("a turbo.config with a repeated key was applied:\n%s", logs.String())
	}

	if !saveDefaultConfig() {
		t.Fatal("saving over the edited file failed")
	}
	copies, _ := filepath.Glob(dir + configFileName + ".*.bak")
	if len(copies) != 1 {
		t.Fatalf("copies of the edited turbo.config: %q; expected one", copies)
	}
	if kept, _ := os.ReadFile(copies[0]); string(kept) != edited {
		t.Errorf("the copy isn't the file that was edited:\n%s", kept)
	}
	r255EditConfig(t, dir, strings.Replace(string(saved), `"PA":"localhost"`, `"PA":"localhost,127.0.0.0/8"`, 1))
	if err := updateSettings(true); err != nil || panelAccess.Load().setting != "localhost,127.0.0.0/8" {
		t.Errorf("without a repeated key, the file isn't applied: %v, PA %q", err, panelAccess.Load().setting)
	}

	r255EditConfig(t, dir, edited)
	resetTestState(dir) // As a start
	if err := updateSettings(false); !errors.As(err, &configRepeatedKeyError{}) {
		t.Errorf("the start with a repeated key gives %v; expected the file refused", err)
	}
}

// M7: setM refuses a directory whose turbo.config has a repeated key, and one whose "M" leads there: also at the start,
// the message says what is wrong in that other file, which any JSON tool gives as valid. And a save doesn't take one for
// a file that only points to another directory, which it replaces without a copy.
func TestR255_M7_TheOtherDirectories(t *testing.T) {
	dir := initForTest(t)
	other := filepath.ToSlash(t.TempDir()) + "/"
	r255EditConfig(t, other, "{\"^\":{\"v\":\"2\"},\n\".\":{\"PA\":\"localhost\"},\n\".\":{}}")
	itsProblem := "  File: " + other + configFileName + "\n  Line 3, column 1: \".\" is repeated"
	if ok, message := setSitesDir(other, ""); ok || !strings.Contains(message, "turbo.config has a repeated key: the configuration in use is kept") || !strings.Contains(message, itsProblem) {
		t.Errorf("setM to a directory whose turbo.config has a repeated key: %v %q", ok, message)
	}
	third := filepath.ToSlash(t.TempDir()) + "/"
	for _, settings := range []string{``, `"PA":"localhost",`} { // Only the way to the other, and a whole one
		way := `{"^":{"v":"2"},".":{` + settings + `"M":` + jsonString(other) + `}}`
		r255EditConfig(t, third, way)
		if ok, message := setSitesDir(third, ""); ok || !strings.Contains(message, "Why the turbo.config there can't be used:\n"+itsProblem) {
			t.Errorf("setM to a directory whose turbo.config, %s, leads to it: %v %q", way, ok, message)
		}
		r255EditConfig(t, dir, way)
		if err := updateSettings(false); err == nil || !strings.Contains(configErrorMessage(err, true), "Why the turbo.config there can't be used:\n"+itsProblem) {
			t.Errorf("the start with %s, which leads to it: %v", way, err)
		}
	}
	if sitesDir.Get() != dir {
		t.Fatalf("the sites directory in use is %s; expected %s", sitesDir.Get(), dir)
	}
	if err := os.Remove(dir + configFileName); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(other + configFileName); err != nil {
		t.Fatal(err)
	}
	if ok, message := setSitesDir(other, ""); !ok {
		t.Fatal(message)
	}
	if !saveDefaultConfig() {
		t.Fatal("saving failed")
	}
	pointer, err := os.ReadFile(dir + configFileName)
	if err != nil || !isSitesDirPointer(pointer) {
		t.Fatalf("the start directory has %q (%v); expected only the way to the other", pointer, err)
	}
	edited := strings.Replace(string(pointer), `".":{`, `".":{"PA":"localhost"},".":{`, 1)
	r255EditConfig(t, dir, edited)
	if !saveDefaultConfig() {
		t.Fatal("saving over the edited file failed")
	}
	copies, _ := filepath.Glob(dir + configFileName + ".*.bak")
	if len(copies) != 1 {
		t.Fatalf("copies of the turbo.config of the start directory: %q; expected one", copies)
	}
	if kept, _ := os.ReadFile(copies[0]); string(kept) != edited {
		t.Errorf("the copy isn't the file that was edited:\n%s", kept)
	}
}

// M8: a turbo.config that can't be read, for its permissions or because another program has it open, is read again by every
// reload until it can be: what keeps it from being read goes without changing its date nor its size. It was noted as read,
// and what was written in it (a PA that closes the panel) never applied, though the log asked for just that. The log says it
// once, and not at every reload. One that isn't valid still waits for a change.
func TestR255_M8_AFileThatCantBeReadIsReadAgain(t *testing.T) {
	dir := initForTest(t)
	path := dir + configFileName
	loadConfig(t, dir, `{"^":{"v":"2"},".":{"PA":"first.test"},"_":{}}`)
	logs := captureLog(t)
	t.Cleanup(func() { logConfigError(nil) })
	reload := func() error { // As the periodic one
		err := updateSettings(true)
		logConfigError(err)
		return err
	}
	inUse := "first.test"
	for round, access := range []string{"second.test", "third.test"} {
		if err := os.WriteFile(path, []byte(`{"^":{"v":"2"},".":{"PA":"`+access+`"},"_":{}}`), 0600); err != nil {
			t.Fatal(err)
		}
		written := configStampOf(path)
		release := r255HoldConfig(t, path)
		for n := 1; n <= 3; n++ {
			if err := reload(); !configUnread(err) {
				t.Errorf("%s, reload %d: %v; expected the error of a file that can't be read", access, n, err)
			}
		}
		if now := panelAccess.Load().setting; now != inUse {
			t.Errorf("%s: PA is %q while turbo.config can't be read; expected %q, the one in use", access, now, inUse)
		}
		release()
		if now := configStampOf(path); now != written {
			t.Fatalf("%s: turbo.config was %+v and is %+v: the test proves nothing", access, written, now)
		}
		if err := reload(); err != nil || panelAccess.Load().setting != access {
			t.Errorf("%s: once turbo.config can be read, the reload gives %v and PA is %q", access, err, panelAccess.Load().setting)
		}
		inUse = access
		unread := strings.Count(logs.String(), "Can't read turbo.config: the configuration in use is kept until it can be read.")
		if applied := strings.Count(logs.String(), "turbo.config read and applied"); unread != round+1 || applied != round+1 {
			t.Errorf("%s: the log says %d times that turbo.config can't be read, and %d that it is applied; expected %d of each:\n%s", access, unread, applied, round+1, logs.String())
		}
	}

	if err := os.WriteFile(path, []byte(`{"^":`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reload(); err == nil || configUnread(err) {
		t.Errorf("a turbo.config that isn't valid gives %v", err)
	}
	if err := reload(); err != nil {
		t.Errorf("a turbo.config that isn't valid is read again without having changed: %v", err)
	}
}

// M8: a turbo.config that could never be read was there all the same: once it is gone, with the folder of a site, their
// disk may be away, and the site isn't deleted (M6).
func TestR255_M8_AFileThatCantBeReadWasThere(t *testing.T) {
	dir, base, token := r255ScriptSites(t) // Without a turbo.config
	if err := os.WriteFile(dir+configFileName, []byte(`{"^":{"v":"2"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	release := r255HoldConfig(t, dir+configFileName)
	if err := updateSettings(true); !configUnread(err) {
		t.Fatalf("the reload gives %v; expected the error of a file that can't be read", err)
	}
	release()
	for _, gone := range []string{configFileName, "localhost"} {
		if err := os.RemoveAll(dir + gone); err != nil {
			t.Fatal(err)
		}
	}
	r255DeleteSite(t, base, token, "without its folder nor turbo.config", "localhost", "", 400, "neither the folder of localhost nor its own turbo.config")
}

// I12: a turbo.config that goes between the look at it and its reading, as while another program replaces it, isn't taken
// for a new installation, whose defaults open the panel to any host and, at the start, to the default user and password.
// Neither is that of the directory that "M" leads to, nor that directory, if it goes once it has been checked. Nothing
// changes until it is back, and Turbo doesn't start.
func TestR255_I12_AFileThatGoesWhileItIsReadLeavesNoDefaults(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	path, target := dir+configFileName, chainDir(t, "b.test", "")
	away := strings.TrimSuffix(target, "/") + "-away"
	reading, following := beforeConfigRead, beforeFollowing
	restore := func() { beforeConfigRead, beforeFollowing = reading, following }
	t.Cleanup(restore)
	remove := func(file string) {
		if err := os.Remove(file); err != nil {
			t.Error(err)
		}
	}
	write := func(file, settings string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(`{"^":{"v":"2"},".":{`+settings+`},"_":{}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// edited has a configuration in use, and turbo.config changed since: read by the reload or, starting, by the start.
	edited := func(settings string, starting bool) {
		t.Helper()
		resetTestState(dir)
		write(path, `"PA":"in-use.test"`)
		if err := updateSettings(false); err != nil {
			t.Fatal(err)
		}
		write(path, settings)
		withGlobalLock(func() { configFileStamp = configStamp{kind: stampFile, modTime: 3} }) // Whatever its date and its size
		if starting {
			resetTestState(dir)
		}
	}
	unchanged := func(what string, err error, starting bool, says string) {
		t.Helper()
		message := ""
		if err != nil {
			message = configErrorMessage(err, starting)
		}
		if !strings.Contains(message, says) || strings.Contains(message, "permission to read the file") || starting && !strings.Contains(message, "does not start") {
			t.Errorf("%s: the error is %q; expected it to say %q", what, message, says)
		}
		if access := panelAccess.Load().setting; !starting && (access != "in-use.test" || sitesDir.Get() != dir) {
			t.Errorf("%s: PA is %q, and the sites directory %s; expected what was in use", what, access, sitesDir.Get())
		}
	}
	const gone = "it was there a moment ago, and it isn't now"

	for _, starting := range []bool{false, true} {
		what := fmt.Sprintf("its own turbo.config, starting %v", starting)
		edited(`"PA":"edited.test"`, starting)
		beforeConfigRead = remove
		err := updateSettings(!starting)
		restore()
		unchanged(what, err, starting, gone)
		if starting {
			continue
		}
		if err := updateSettings(true); err != nil || panelAccess.Load().setting != "in-use.test" {
			t.Errorf("%s: without the file, the reload gives %v and PA is %q", what, err, panelAccess.Load().setting)
		}
		write(path, `"PA":"edited.test"`)
		if err := updateSettings(true); err != nil || panelAccess.Load().setting != "edited.test" {
			t.Errorf("%s: with the file back, the reload gives %v and PA is %q", what, err, panelAccess.Load().setting)
		}
	}

	for _, moment := range []struct {
		what, says string
		set        func()
		whole      string // The PA in use then if what leads there is a whole turbo.config; "" if nothing changes
	}{
		{"its turbo.config goes as it is read", gone, func() {
			beforeConfigRead = func(file string) {
				if file != path {
					remove(file)
				}
			}
		}, ""},
		{"its turbo.config goes once checked", gone, func() { beforeFollowing = func(string) { remove(target + configFileName) } }, "whole.test"},
		{"it goes once checked", "Can't read the sites directory " + target, func() {
			beforeFollowing = func(string) { r255Move(t, strings.TrimSuffix(target, "/"), away) }
		}, ""},
	} {
		for _, settings := range []string{``, `"PA":"whole.test",`} { // Only the way there, and a whole one
			for _, starting := range []bool{false, true} {
				what := fmt.Sprintf(`"M" with %q leads to a directory, starting %v: %s`, settings, starting, moment.what)
				write(target+configFileName, `"PA":"there.test"`)
				if settings == "" { // Without "_": nothing but "M"
					edited("", starting)
					if err := os.WriteFile(path, []byte(`{"^":{"v":"2"},".":{"M":`+jsonString(target)+`}}`), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					edited(settings+`"M":`+jsonString(target), starting)
				}
				moment.set()
				err := updateSettings(!starting)
				restore()
				if settings != "" && moment.whole != "" { // It applies there, as where there is no turbo.config
					if access := panelAccess.Load().setting; err != nil || access != moment.whole || sitesDir.Get() != target {
						t.Errorf("%s: %v, PA %q and the sites directory %s; expected the whole one to apply there", what, err, access, sitesDir.Get())
					}
					continue
				}
				unchanged(what, err, starting, moment.says)
				if dirExists(away) {
					r255Move(t, away, strings.TrimSuffix(target, "/"))
				}
				if starting {
					continue
				}
				write(target+configFileName, `"PA":"there.test"`)
				if err := updateSettings(true); err != nil || panelAccess.Load().setting != "there.test" || sitesDir.Get() != target {
					t.Errorf("%s: with it back, the reload gives %v, PA is %q and the sites directory %s; expected it followed", what, err, panelAccess.Load().setting, sitesDir.Get())
				}
			}
		}
	}

	edited(`"PA":"in-use.test"`, false)
	write(target+configFileName, `"PA":"there.test"`)
	beforeConfigRead = remove
	ok, message := setSitesDir(target, "")
	restore()
	if ok || !strings.Contains(message, gone) || panelAccess.Load().setting != "in-use.test" || sitesDir.Get() != dir {
		t.Errorf("setM to a directory whose turbo.config goes as it is read: %v %q, PA %q and the sites directory %s", ok, message, panelAccess.Load().setting, sitesDir.Get())
	}
}

// r255SavedDir is a sites directory with the site name (its index.html says so), and the whole turbo.config that a save
// leaves there, with "M" written as m.
func r255SavedDir(t *testing.T, name string, m string) string {
	t.Helper()
	return chainDir(t, name, `{"^":{"v":"2"},"`+name+`":{"":{"-":{"index.html":"1"},".":{"X-Site":"`+name+`"}}},".":{"M":`+jsonString(m)+`,"CII":"55"},"_":{}}`)
}

// r255PageAt is what the server at base answers to / of the site name: its page and its header X-Site, or the code.
func r255PageAt(t *testing.T, base string, name string) string {
	t.Helper()
	request, err := http.NewRequest("GET", base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = name
	response, err := (&http.Client{Timeout: clientTimeout()}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 {
		return response.Status
	}
	return string(body) + " " + response.Header.Get("X-Site")
}

// r255CurrentDirs are the ways of writing the working directory itself in "M": the first is what a save writes when Turbo
// is started from its sites folder, and "." what it writes when it was with TURBO_DIR=.
func r255CurrentDirs() []string {
	values := []string{"{TURBO_CURRENT_DIR}", ".", "{TURBO_CURRENT_DIR}/", "{TURBO_CURRENT_DIR}/.", "./"}
	if runtime.GOOS == "windows" {
		values = append(values, `{TURBO_CURRENT_DIR}\`, `.\`)
	}
	return values
}

// B19: "{TURBO_CURRENT_DIR}" is what a save writes in "M" when Turbo was started from its sites folder. In a directory that
// setM led to, it was the working directory of the Turbo that read it, where no site has its folder: setM answered "Sites
// directory set", every site answered 404, and saving wrote the configuration in the working directory. It is the directory
// of that file now, as it was already for that of TURBO_DIR.
func TestR255_B19_SetMToAFolderSavedByATurboStartedThere(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	base := startServer(t)
	working := filepath.ToSlash(t.TempDir()) + "/"
	t.Chdir(working)
	for _, m := range r255CurrentDirs() {
		start, saved := chainDir(t, "a.test", `{"^":{"v":"2"},"a.test":{"":{"-":{"index.html":"1"}}}}`), r255SavedDir(t, "b.test", m)
		r255Start(t, start) // As TURBO_DIR sets it
		if served := r255PageAt(t, base, "a.test"); served != "a.test " {
			t.Fatalf("before: a.test answers %q", served)
		}
		inUse := func(when string, limit int64) {
			t.Helper()
			if served := r255PageAt(t, base, "b.test"); !sameDir(sitesDir.Get(), saved) || served != "b.test b.test" || serverRequestLimits.CII.Load() != limit {
				t.Errorf("%q, %s: the sites directory is %s, b.test answers %q, and CII is %d; expected %s with its site and its turbo.config (%d)", m, when, sitesDir.Get(), served, serverRequestLimits.CII.Load(), saved, limit)
			}
		}
		logs := captureLog(t)
		if ok, message := setSitesDir(saved, ""); !ok || message != "Sites directory set" {
			t.Errorf("%q: setM answers %v, %q", m, ok, message)
		}
		inUse("after setM", 55)
		if warned := strings.Count(logs.String(), "it is taken for the directory of that file"); warned != 1 {
			t.Errorf("%q: %d lines in the log about that \"M\"; expected one: %s", m, warned, logs.String())
		}
		config, _ := os.ReadFile(saved + configFileName)
		r255EditConfig(t, saved, strings.Replace(string(config), `"CII":"55"`, `"CII":"56"`, 1)) // By hand, and the reload finds it
		if err := updateSettings(true); err != nil {
			t.Errorf("%q: the reload: %v", m, err)
		}
		inUse("after an edit of its turbo.config", 56)
		if !saveDefaultConfig() {
			t.Errorf("%q: the configuration isn't saved: %s", m, logs.String())
		}
		if _, err := os.Lstat(working + configFileName); !os.IsNotExist(err) {
			t.Errorf("%q: saving wrote a turbo.config in the working directory", m)
		}
		for _, dir := range []string{start, saved} { // From then on it is written with its path
			if config, _ := os.ReadFile(dir + configFileName); !strings.Contains(string(config), `"M":`+jsonString(saved)) {
				t.Errorf("%q: after saving, the turbo.config of %s is %s; expected %s in its \"M\"", m, dir, config, saved)
			}
		}
		r255Start(t, start)
		inUse("at the next start", 56)
	}
}

// B19: and so it is at a start, or in a reload, that gets there through the "M" of others: one that only points there, a
// whole one, and two in a row, as many as Turbo follows. It ended in the working directory, without a word. With "." it did
// also in the directory of TURBO_DIR.
func TestR255_B19_TheMOfAnotherLeadsToSuchAFolder(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	base := startServer(t)
	t.Chdir(t.TempDir())
	for _, m := range r255CurrentDirs() {
		saved := r255SavedDir(t, "b.test", m)
		logs := captureLog(t)
		r255Start(t, saved)
		served, warned := r255PageAt(t, base, "b.test"), strings.Count(logs.String(), "it is taken for the directory of that file")
		if !sameDir(sitesDir.Get(), saved) || served != "b.test b.test" || warned != 1 {
			t.Errorf("TURBO_DIR with %q: the sites directory is %s, b.test answers %q, and the log says it %d times; expected %s with its site, and once", m, sitesDir.Get(), served, warned, saved)
		}
		pointer := func(to string) string { return `{"^":{"v":"2"},".":{"M":` + jsonString(to) + `}}` }
		for what, config := range map[string]string{
			"a pointer":             pointer(saved),
			"a whole turbo.config":  `{"^":{"v":"2"},"a.test":{"":{}},".":{"M":` + jsonString(saved) + `,"CII":"44","U":"admin"}}`,
			"a pointer to a second": pointer(chainDir(t, "c.test", pointer(saved))),
		} {
			start := chainDir(t, "a.test", "")
			for _, when := range []string{"at the start", "in a reload"} {
				logs := captureLog(t)
				if when == "at the start" {
					os.WriteFile(start+configFileName, []byte(config), 0600)
					r255Start(t, start)
				} else {
					os.Remove(start + configFileName)
					r255Start(t, start)
					r255EditConfig(t, start, config)
					if err := updateSettings(true); err != nil {
						t.Errorf("%s to a folder with %q, %s: %v", what, m, when, err)
					}
				}
				if served := r255PageAt(t, base, "b.test"); !sameDir(sitesDir.Get(), saved) || served != "b.test b.test" || serverRequestLimits.CII.Load() != 55 {
					t.Errorf("%s to a folder with %q, %s: the sites directory is %s, b.test answers %q, and CII is %d; expected %s with its site and its turbo.config", what, m, when, sitesDir.Get(), served, serverRequestLimits.CII.Load(), saved)
				}
				if warned := strings.Count(logs.String(), "it is taken for the directory of that file"); warned != 1 {
					t.Errorf("%s to a folder with %q, %s: %d lines in the log about that \"M\"; expected one", what, m, when, warned)
				}
			}
		}
	}
}

// B19: it needed no TURBO_DIR. With Turbo started from its sites folder, setM to a copy of it was refused, as one that leads
// back to the one in use; and with another one in use, it went back to the folder that had been copied and answered "Sites
// directory set". The copy is set now.
func TestR255_B19_SetMToACopyWithAnotherInUse(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	base := startServer(t)
	original := r255SavedDir(t, "b.test", "{TURBO_CURRENT_DIR}")
	t.Chdir(original)
	config, _ := os.ReadFile(original + configFileName)
	for _, first := range []string{"", chainDir(t, "d.test", `{"^":{"v":"2"},"d.test":{"":{"-":{"index.html":"1"}}}}`)} {
		folder := chainDir(t, "b.test", strings.Replace(string(config), `"CII":"55"`, `"CII":"57"`, 1))
		logs := captureLog(t)
		r255Start(t, original)
		sitesDirValue.Set("{TURBO_CURRENT_DIR}") // As it is without TURBO_DIR
		if strings.Contains(logs.String(), "it is taken for the directory of that file") {
			t.Errorf("started from the directory of that file, the log says that it isn't: %s", logs.String())
		}
		if first != "" {
			if ok, message := setSitesDir(first, ""); !ok || !sameDir(sitesDir.Get(), first) {
				t.Fatalf("setM to another directory: %v, %q", ok, message)
			}
		}
		ok, message := setSitesDir(folder, "")
		if served := r255PageAt(t, base, "b.test"); !ok || message != "Sites directory set" || !sameDir(sitesDir.Get(), folder) || served != "b.test b.test" || serverRequestLimits.CII.Load() != 57 {
			t.Errorf("with %q set before, setM to a copy: %v, %q, the sites directory is %s, b.test answers %q, and CII is %d; expected the copy in use", first, ok, message, sitesDir.Get(), served, serverRequestLimits.CII.Load())
		}
	}
}

// B19: when the turbo.config of the directory asked for does lead to another one, setM names the one in use: it answered
// only "Sites directory set".
func TestR255_B19_SetMNamesTheDirectoryItLedTo(t *testing.T) {
	r255QuickPasswords(t)
	initForTest(t)
	t.Chdir(t.TempDir())
	os.Mkdir("sub", 0755)
	working, _ := resolveSitesDir(".") // As Turbo writes it
	other := chainDir(t, "d.test", `{"^":{"v":"2"},".":{"CII":"50"},"d.test":{"":{}}}`)
	restricted := chainDir(t, "d.test", `{"^":{"v":"2"},".":{"PA":"panel.example.com"},"d.test":{"":{}}}`)
	empty := chainDir(t, "d.test", "")
	led := func(from, to string) string {
		return "Sites directory set: " + to + ", where the \"M\" of the turbo.config of " + from + " leads"
	}
	const itself = "" // The directory asked for
	for _, c := range []struct{ what, m, pointer, end string }{
		{"its own path", "{itself}", "", itself},
		{"another directory", other, "", other},
		{"another directory, from a pointer", other, "pointer", other},
		{"one that changes PA", restricted, "pointer", restricted},
		{"one without turbo.config", empty, "", empty},
		{"the path of the working directory", working, "", working},
		{"a folder of the working directory", "{TURBO_CURRENT_DIR}/sub", "", working + "sub/"},
		{"the working directory, from a pointer", "{TURBO_CURRENT_DIR}", "pointer", working},
		{"the working directory, from a pointer, as .", ".", "pointer", working},
	} {
		r255Start(t, chainDir(t, "a.test", ""))
		asked := r255SavedDir(t, "b.test", c.m)
		if c.pointer != "" {
			os.WriteFile(asked+configFileName, []byte(`{"^":{"v":"2"},".":{"M":`+jsonString(c.m)+`}}`), 0600)
		} else if c.m == "{itself}" {
			config, _ := os.ReadFile(asked + configFileName)
			os.WriteFile(asked+configFileName, []byte(strings.Replace(string(config), "{itself}", asked, 1)), 0600)
		}
		end, expected := asked, "Sites directory set"
		if c.end != itself {
			end, expected = c.end, led(asked, c.end)
		}
		if end == restricted {
			expected += `. Its turbo.config changes where the panel answers (PA): "any host and network" → "panel.example.com"`
		}
		if ok, message := setSitesDir(asked, ""); !ok || message != expected || !sameDir(sitesDir.Get(), end) {
			t.Errorf("\"M\" is %s: setM answers %v, %q, and the sites directory is %s; expected %q, and %s", c.what, ok, message, sitesDir.Get(), expected, end)
		}
	}
}

// B19: what counts as the working directory itself is what resolveSitesDir takes for it, however it is written; not its
// path, nor another folder.
func TestR255_B19_WhatNamesTheWorkingDirectory(t *testing.T) {
	dir := filepath.ToSlash(t.TempDir()) + "/named/"
	os.Mkdir(dir, 0755)
	t.Chdir(dir)
	working, _ := resolveSitesDir(".") // As Turbo writes it
	for _, value := range append(r255CurrentDirs(), "sub/..", "{TURBO_CURRENT_DIR}sub/..") {
		if resolved, err := resolveSitesDir(value); !namesWorkingDir(value) || err != nil || resolved != working || !sameDir(resolved, dir) {
			t.Errorf("%q: %v, and it is %s (%v); expected the working directory", value, namesWorkingDir(value), resolved, err)
		}
	}
	for _, value := range []string{"", "/", working, strings.TrimSuffix(working, "/"), "..", "../named", "sub", "{TURBO_CURRENT_DIR}/sub", "{TURBO_CURRENT_DIR}/..", "{TURBO_CURRENT_DIR}{TURBO_CURRENT_DIR}", "...", " ", "{turbo_current_dir}"} {
		if namesWorkingDir(value) {
			t.Errorf("%q is taken for the working directory itself", value)
		}
	}
	// Every value of up to five of these pieces: the two agree (without names of only dots, which Windows takes for ".")
	pieces, total, named := []string{"{TURBO_CURRENT_DIR}", ".", "/", "..", "sub", `\`}, 0, 0
	var check func(value string, left int)
	check = func(value string, left int) {
		if value != "" && !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, `\`) && strings.LastIndex(value, "{") <= 0 && !strings.Contains(value, "...") {
			total++
			resolved, err := resolveSitesDir(value)
			if is := err == nil && resolved == working; is != namesWorkingDir(value) {
				t.Errorf("%q: resolved, %s (%v); named the working directory: %v", value, resolved, err, namesWorkingDir(value))
			} else if is {
				named++
			}
		}
		for i := 0; left > 0 && i < len(pieces); i++ {
			check(value+pieces[i], left-1)
		}
	}
	check("", 5)
	if named < 100 || total < 1500 {
		t.Errorf("only %d of %d values name the working directory: too few to prove it", named, total)
	}
}

// r255ConfigInUse is the configuration in use as a save writes it, without the credentials.
func r255ConfigInUse() (config string) {
	withReadLock(func() { config = createDefaultConfig(true, false, false) })
	return config
}

// B20: the response 0, the template of every code without one of its own, goes back to its built-in text when
// turbo.config no longer has one that can be used, as at a start. A reload kept the one in use, and the next save wrote
// it back in the file.
func TestR255_B20_TheDefaultResponseGoesBackToItsText(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	base := startServer(t)
	const builtIn, mine = `OKZGN Turbo\n{TURBO_RESPONSE_CODE}`, "<h1>Mine {TURBO_RESPONSE_CODE}</h1>"
	file := func(responses string) string {
		return `{"^":{"v":"2"},"localhost":{"":{"-":{"index.html":"1"}}}` + responses + `}`
	}
	for _, c := range []struct{ what, responses, zero, page string }{
		{"no response 0", `,"#":{"500":"Broken"}`, builtIn, "OKZGN Turbo\n404\n"},
		{"an empty list", `,"#":{}`, builtIn, "OKZGN Turbo\n404\n"},
		{"no list", ``, builtIn, "OKZGN Turbo\n404\n"},
		{"a response 0 that can't be used", `,"#":{"0":" "}`, builtIn, "OKZGN Turbo\n404\n"},
		{"a response 0 of another type", `,"#":{"0":true}`, builtIn, "OKZGN Turbo\n404\n"},
		{"only the response of the code", `,"#":{"404":"Not here"}`, builtIn, "Not here\n"},
		{"another response 0", `,"#":{"0":"Another {TURBO_RESPONSE_CODE}"}`, "Another {TURBO_RESPONSE_CODE}", "Another 404\n"},
		{"the same responses", `,"#":{"0":` + jsonString(mine) + `,"404":"Gone"}`, mine, "Gone\n"},
	} {
		loadConfig(t, dir, file(`,"#":{"0":`+jsonString(mine)+`,"404":"Gone"}`))
		if _, page, err := get(base, "/none", nil); err != nil || page != "Gone\n" || (*httpResponses.Load())[0] != mine {
			t.Fatalf("the responses to start from: %q (%v), %v", page, err, *httpResponses.Load())
		}
		r255EditConfig(t, dir, file(c.responses))
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
		reloaded := *httpResponses.Load()
		if _, page, err := get(base, "/none", nil); err != nil || page != c.page || reloaded[0] != c.zero {
			t.Errorf("%s: a reload leaves %q as the response 0, and answers %q (%v); expected %q and %q", c.what, reloaded[0], page, err, c.zero, c.page)
		}
		saved, saveErr := saveDefaultConfig(), error(nil)
		var written map[string]map[string]interface{}
		if data, err := os.ReadFile(dir + configFileName); err != nil || json.Unmarshal(data, &written) != nil {
			saveErr = fmt.Errorf("it can't be read: %v", err)
		}
		if !saved || saveErr != nil || written["#"]["0"] != c.zero {
			t.Errorf("%s: the next save writes %q as the response 0 (%v, %v); expected %q", c.what, written["#"]["0"], saved, saveErr, c.zero)
		}
		r255EditConfig(t, dir, file(c.responses))
		r255Start(t, dir)
		if atStart := *httpResponses.Load(); !maps.Equal(reloaded, atStart) {
			t.Errorf("%s: a reload leaves the responses %v, and a start %v", c.what, reloaded, atStart)
		}
	}
}

// B20: with setM too, a turbo.config there applies whole. Without one there, the lists in use stay, the response 0
// included, and are written there with the next save.
func TestR255_B20_TheDefaultResponseAfterSetM(t *testing.T) {
	r255QuickPasswords(t)
	for _, c := range []struct{ what, config, zero string }{
		{"a turbo.config without it", `{"^":{"v":"2"},"b.test":{"":{"-":{"index.html":"1"}}}}`, `OKZGN Turbo\n{TURBO_RESPONSE_CODE}`},
		{"no turbo.config", "", "Mine"},
	} {
		dir := initForTest(t)
		loadConfig(t, dir, `{"^":{"v":"2"},"localhost":{"":{"-":{"index.html":"1"}}},"#":{"0":"Mine"}}`)
		other := chainDir(t, "b.test", c.config)
		if ok, message := setSitesDir(other, ""); !ok || !sameDir(sitesDir.Get(), other) {
			t.Fatalf("setM to a directory with %s: %v, %q", c.what, ok, message)
		}
		if zero := (*httpResponses.Load())[0]; zero != c.zero {
			t.Errorf("setM to a directory with %s leaves %q as the response 0; expected %q", c.what, zero, c.zero)
		}
	}
}

// B20: a start has the built-in response 0 too, also without a turbo.config.
func TestR255_B20_AStartHasTheDefaultResponse(t *testing.T) {
	p := startTurbo(t, t.TempDir())
	if code, page, err := get(p.base, "/none", nil); err != nil || code != 404 || page != "OKZGN Turbo\n404\n" {
		t.Errorf("a Turbo just started answers %d, %q (%v); expected its built-in response\n%s", code, page, err, p.out.String())
	}
}

// B20: while a turbo.config is applied, the responses in use stay published, and the file's replace them once, whole:
// an error page sent meanwhile had the template 0 instead of its code's, and would have the built-in one now, whatever
// the file says. What the file has as it was in use isn't taken for unchanged and lost.
func TestR255_B20_ResponsesReplacedAtOnce(t *testing.T) {
	initForTest(t)
	inUse := map[int]string{0: "Mine", 404: "Not here", 500: "Broken"}
	withGlobalLock(func() {
		for code, response := range inUse {
			adminAddHandlers["#"](strconv.Itoa(code), response)
		}
		clearFileSettings() // As applySiteConfig does first
		for _, ofFile := range [][2]string{{"0", "New"}, {"403", "No"}, {"404", "Not here"}} {
			if applied, problem := adminAddHandlers["#"](ofFile[0], ofFile[1]); !applied {
				t.Errorf("the response %s of the file isn't applied: %s", ofFile[0], problem)
			}
			if published := *httpResponses.Load(); !maps.Equal(published, inUse) {
				t.Errorf("published while the file is applied: %v; expected the ones in use, %v", published, inUse)
			}
		}
		publishLoadedHTTPResponses()
		publishLoadedDeniedIPs()
	})
	published, expected := *httpResponses.Load(), map[int]string{0: "New", 403: "No", 404: "Not here"}
	if !maps.Equal(published, expected) {
		t.Errorf("published after applying the file: %v; expected %v", published, expected)
	}
	withGlobalLock(func() { adminAddHandlers["#"]("502", "Later") })
	if later := (*httpResponses.Load())[502]; later != "Later" || !maps.Equal(published, expected) { // The server may be reading that map
		t.Errorf("a response added afterwards: published, %q; the list published before it is now %v", later, published)
	}
	if fixedHTTPResponses[0] != `OKZGN Turbo\n{TURBO_RESPONSE_CODE}` || len(fixedHTTPResponses) != 1 {
		t.Errorf("the built-in responses have changed: %v", fixedHTTPResponses)
	}
}

// B20: whatever is taken out of turbo.config, a reload leaves what a start with that file has: each site, list, entry
// and setting, one by one, over a configuration with all of them. The credentials are the exception (see below). Every
// site has its own folder: the subdomains of one without it are looked for while Turbo knows it (knownSiteDomains).
func TestR255_B20_AReloadLeavesWhatAStartHas(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	for _, site := range []string{"a.test/@", "b.test/@", "b.test/sub/@"} {
		if err := os.MkdirAll(dir+site, 0755); err != nil {
			t.Fatal(err)
		}
	}
	whole := `{"^":{"v":"2"},
		"localhost":{"":{"!":{"R":"1","E":"a%40example.com","A":"dns-one","Z":"1"},"=":{"/r":"/x"},"$":{"x":"text/x"},".":{"X-A":"1"},"?":{"cgi":` + jsonString(toolPath("cgiecho")) + `},"-":{"a.htm":"1","index.html":"2"},"&":{"one.example":""}}},
		"a.test":{"":{".":{"X-B":"2"}}},
		"b.test":{"sub":{"=":{"/s":"https://example.org/"},"-":{"index.html":"1"}}},
		"@":{"203.0.113.7":"4102444800","2001:db8::1":"4102444801"},
		"#":{"0":"Mine","404":"Not here"},
		"_":{"!":"-1-"},
		".":{"PA":"localhost","MUB":"900","MHB":"6000","MBB":"2000000","CIL":"20000","CIS":"2000","CII":"500","CGL":"1000","CGP":"5","RT":"9s","RHT":"2s","WT":"11s","WFT":"24h0m0s","IT":"3s","PCE":"b@example.com","PCA":"dns-two"}}`
	type object = map[string]interface{}
	decode := func(text string) (decoded object) {
		if err := json.Unmarshal([]byte(text), &decoded); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		return decoded
	}
	var places [][]string // The path of every key
	var walk func(path []string, node object)
	walk = func(path []string, node object) {
		for _, key := range sortedKeys(node) {
			if key == "^" {
				continue
			}
			place := append(append([]string(nil), path...), key)
			places = append(places, place)
			if inner, isObject := node[key].(object); isObject {
				walk(place, inner)
			}
		}
	}
	walk(nil, decode(whole))
	at := func(node object, place []string) (interface{}, bool) {
		for _, key := range place[:len(place)-1] {
			node, _ = node[key].(object)
		}
		value, present := node[place[len(place)-1]]
		return value, present
	}
	loadConfig(t, dir, whole)
	inUse := r255ConfigInUse()
	for _, place := range places { // All of it is in use: what a start refuses would prove nothing
		value, _ := at(decode(whole), place)
		if _, isObject := value.(object); isObject {
			continue
		}
		if got, _ := at(decode(inUse), place); fmt.Sprint(got) != fmt.Sprint(value) {
			t.Errorf("%q is %v in the file and %v in use", place, value, got)
		}
	}
	for _, place := range places {
		edited := decode(whole)
		node := edited
		for _, key := range place[:len(place)-1] {
			node = node[key].(object)
		}
		delete(node, place[len(place)-1])
		config, err := json.Marshal(edited)
		if err != nil {
			t.Fatal(err)
		}
		loadConfig(t, dir, whole)
		if again := r255ConfigInUse(); again != inUse {
			t.Fatalf("the whole file, again: %s\nexpected %s", again, inUse)
		}
		r255EditConfig(t, dir, string(config))
		if err := updateSettings(true); err != nil {
			t.Fatalf("without %q: %v", place, err)
		}
		reloaded := r255ConfigInUse()
		r255Start(t, dir)
		if atStart := r255ConfigInUse(); reloaded != atStart {
			t.Errorf("without %q, a reload leaves\n%s\nand a start\n%s", place, reloaded, atStart)
		}
		if reloaded == inUse {
			t.Errorf("without %q nothing changes: it proves nothing", place)
		}
	}
	if len(places) < 55 {
		t.Errorf("only %d places tried", len(places))
	}
}

// r255CheckNextStart checks that the credentials in use are user and password and what the log says of the ones that the
// next start won't have (missing: "U", "PH", both or none), and starts from startDir to see that it is so. The log has
// nothing of what they are.
func r255CheckNextStart(t *testing.T, what string, logs *syncBuffer, user string, password string, missing string) {
	t.Helper()
	if panelUser.Get() != user || !passwordMatches(password) {
		t.Errorf("%s: the reload changed the credentials in use: user %q, the password stays: %v", what, panelUser.Get(), passwordMatches(password))
	}
	said, text := "", logs.String()
	if _, rest, found := strings.Cut(text, "level=WARN msg=\"The panel's credentials in use aren't in turbo.config: "); found {
		line, _, _ := strings.Cut(rest, "\n")
		_, said, _ = strings.Cut(line, " missing=")
		said = strings.Trim(said, `"`)
	}
	if said != missing {
		t.Errorf("%s: the log says that the next start won't have %q; expected %q:\n%s", what, said, missing, text)
	}
	if strings.Contains(text, user) && user != "Turbo" || strings.Contains(text, password) && password != "Admin" || strings.Contains(text, panelPasswordHash.Get()) {
		t.Errorf("%s: the log has the credentials:\n%s", what, text)
	}
	if userFromEnv || passwordFromEnv {
		return // Those of the environment, which a start of the test doesn't read
	}
	r255Start(t, startDir)
	var changed []string
	if panelUser.Get() != user {
		changed = append(changed, "U")
	}
	if !passwordMatches(password) {
		changed = append(changed, "PH")
	}
	if strings.Join(changed, ", ") != missing || missing != "" && (strings.Contains(missing, "U") != (panelUser.Get() == "Turbo") && user != "Turbo" || strings.Contains(missing, "PH") != passwordMatches("Admin") && password != "Admin") {
		t.Errorf("%s: a start changes %q, and has the user %q; expected %q, with their defaults", what, strings.Join(changed, ", "), panelUser.Get(), missing)
	}
}

// B20: a reload of a turbo.config without the panel's username or password keeps the ones in use, and says that the next
// start won't have them, naming what is missing, only when it is so. Nothing said it, and the default ones came back.
func TestR255_B20_CredentialsThatTheNextStartWontHave(t *testing.T) {
	r255QuickPasswords(t)
	dir := initForTest(t)
	const own = "a-password-of-its-own"
	hash, err := hashPassword(own)
	if err != nil {
		t.Fatal(err)
	}
	logs := captureLog(t)
	for _, c := range []struct {
		what, user, password string
		fromEnv              [2]bool // TURBO_USER and TURBO_PASSWORD
		settings, missing    string
	}{
		{"neither", "boss", own, [2]bool{}, ``, "U, PH"},
		{"only the username", "boss", own, [2]bool{}, `"U":"boss"`, "PH"},
		{"only the password", "boss", own, [2]bool{}, `"PH":"` + hash + `"`, "U"},
		{"both", "boss", own, [2]bool{}, `"U":"boss","PH":"` + hash + `"`, ""},
		{"the password in plain text", "boss", own, [2]bool{}, `"U":"boss","P":"` + own + `"`, ""},
		{"neither, with the default username", "Turbo", own, [2]bool{}, ``, "PH"},
		{"neither, with the default password", "boss", "Admin", [2]bool{}, ``, "U"},
		{"neither, with the default ones", "Turbo", "Admin", [2]bool{}, ``, ""},
		{"neither, with TURBO_USER", "boss", own, [2]bool{true, false}, ``, "PH"},
		{"neither, with TURBO_PASSWORD", "boss", own, [2]bool{false, true}, ``, "U"},
		{"neither, with both variables", "boss", own, [2]bool{true, true}, ``, ""},
	} {
		resetTestState(dir)
		loadConfig(t, dir, `{"^":{"v":"2"}}`)
		panelUser.Set(c.user)
		if err := setPanelPassword(c.password); err != nil {
			t.Fatal(err)
		}
		userFromEnv, passwordFromEnv = c.fromEnv[0], c.fromEnv[1]
		logs.Reset()
		r255EditConfig(t, dir, `{"^":{"v":"2"},".":{`+c.settings+`}}`)
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
		r255CheckNextStart(t, c.what, logs, c.user, c.password, c.missing)
	}
	resetTestState(dir) // Without the variables

	loadConfig(t, dir, `{"^":{"v":"2"},".":{"U":"boss","PH":"`+hash+`"}}`)
	r255EditConfig(t, dir, `{"^":{"v":"2"}}`)
	updateSettings(true)
	if !saveDefaultConfig() { // As the warning says
		t.Fatal("the configuration isn't saved")
	}
	logs.Reset()
	r255CheckNextStart(t, "saved after the warning", logs, "boss", own, "")
}

// B20: the next start reads from the start directory on: the credentials of a whole turbo.config that leads to another
// directory are there too, also when only the one of that directory changes later.
func TestR255_B20_CredentialsOfTheFilesOnTheWay(t *testing.T) {
	r255QuickPasswords(t)
	const own = "a-password-of-its-own"
	hash, err := hashPassword(own)
	if err != nil {
		t.Fatal(err)
	}
	both := `"U":"boss","PH":"` + hash + `"`
	config := func(settings ...string) string {
		return `{"^":{"v":"2"},"_":{},".":{` + strings.Join(settings, ",") + `}}`
	}
	leads := func(dir string) string { return `"M":` + jsonString(dir) }
	pointer := func(dir string) string { return `{"^":{"v":"2"},".":{` + leads(dir) + `}}` }
	logs := captureLog(t)
	reload := func(dir, text string) {
		t.Helper()
		logs.Reset()
		r255EditConfig(t, dir, text)
		if err := updateSettings(true); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		what    string
		run     func(dir, other string) // From dir, with the credentials in its turbo.config, to other, without a turbo.config
		missing string
	}{
		{"followed from a whole one that has them", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			reload(dir, config(both, leads(other)))
		}, ""},
		{"the other one, edited later", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			reload(dir, config(both, leads(other)))
			reload(other, config(`"CII":"56"`))
		}, ""},
		{"the other one, edited later, when the first has lost the password", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			reload(dir, config(both, leads(other)))
			os.WriteFile(dir+configFileName, []byte(config(`"U":"boss"`, leads(other))), 0600)
			reload(other, config(`"CII":"56"`))
		}, "PH"},
		{"the other one has one, and the first the other", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"PH":"`+hash+`"`)), 0600)
			reload(dir, config(`"U":"boss"`, leads(other)))
		}, ""},
		{"followed from a pointer, through a whole one that has them, and edited later", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			reload(dir, pointer(chainDir(t, "between.test", config(both, leads(other)))))
			reload(other, config(`"CII":"56"`))
		}, ""},
		{"followed from a pointer", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			reload(dir, pointer(other))
		}, "U, PH"},
		{"applied in a directory without turbo.config", func(dir, other string) {
			reload(dir, config(`"CII":"55"`, leads(other)))
		}, "U, PH"},
		{"applied there with them", func(dir, other string) {
			reload(dir, config(both, leads(other)))
		}, ""},
		{"setM, not saved: a start is where it was", func(dir, other string) {
			os.WriteFile(other+configFileName, []byte(config(`"CII":"55"`)), 0600)
			logs.Reset()
			if ok, message := setSitesDir(other, ""); !ok || !sameDir(sitesDir.Get(), other) {
				t.Fatalf("setM: %v, %q", ok, message)
			}
		}, ""},
		{"setM, saved, and taken out by hand", func(dir, other string) {
			if ok, message := setSitesDir(other, ""); !ok || !saveDefaultConfig() {
				t.Fatalf("setM and save: %v, %q", ok, message)
			}
			reload(other, config(`"U":"boss"`))
		}, "PH"},
	} {
		dir := initForTest(t)
		loadConfig(t, dir, config(both))
		other := chainDir(t, "b.test", "")
		c.run(dir, other)
		if !sameDir(sitesDir.Get(), other) {
			t.Fatalf("%s: the sites directory in use is %s", c.what, sitesDir.Get())
		}
		r255CheckNextStart(t, c.what, logs, "boss", own, c.missing)
	}

	// Back in the start directory with setM, its "M" isn't followed; the next start follows it, to where they are
	dir, other := initForTest(t), chainDir(t, "b.test", config(both))
	loadConfig(t, dir, config(leads(other)))
	logs.Reset()
	if ok, message := setSitesDir(dir, ""); !ok || !sameDir(sitesDir.Get(), dir) {
		t.Fatalf("setM to the start directory: %v, %q", ok, message)
	}
	r255CheckNextStart(t, "back in the start directory", logs, "boss", own, "")

	// A start directory whose turbo.config can't be used now: Turbo doesn't start with it, and says why
	dir, other = initForTest(t), chainDir(t, "b.test", config(both))
	loadConfig(t, dir, pointer(other))
	os.WriteFile(dir+configFileName, []byte(`{"^"`), 0600)
	reload(other, config())
	if text := logs.String(); strings.Contains(text, "aren't in turbo.config") || !strings.Contains(text, "turbo.config read and applied") {
		t.Errorf("with a start that isn't possible, the log says what it would have:\n%s", text)
	}
}
