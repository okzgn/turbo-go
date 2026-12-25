package server

// The tests of the findings about turbo.config of the review of v2.5.5: each failed before its fix.

import (
	"errors"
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
