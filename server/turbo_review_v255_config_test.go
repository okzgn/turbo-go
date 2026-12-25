package server

// The tests of the findings about turbo.config of the review of v2.5.5: each failed before its fix.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
