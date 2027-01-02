package server

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The pages of the panel are joined with all that they need: nothing of theirs is left to be asked for.
func TestThePagesOfThePanel(t *testing.T) {
	initForTest(t)
	for name, parts := range map[string][]string{
		"turbo.dev/admin/#.html":  {"--accent", `<form class="login-form"`},
		"turbo.dev/inside/#.html": {"--accent", ".dialog", "subdomainData"},
	} {
		joined, err := assemblePage(name, embeddedGUI.ReadFile)
		if err != nil {
			t.Fatal(err)
		}
		page := string(joined)
		for _, part := range parts {
			if !strings.Contains(page, part) {
				t.Errorf("%s doesn't have %q", name, part)
			}
		}
		if left := regexp.MustCompile(`(?m)^(?:import|export)\b.*|<link rel="stylesheet".*|<script [^>]*>`).FindString(page); left != "" {
			t.Errorf("%s still has %q", name, left)
		}
		node, err := exec.LookPath("node")
		if err != nil {
			continue
		}
		_, script, _ := strings.Cut(page, "<script>")
		script, _, _ = strings.Cut(script, "</script>")
		file := filepath.Join(t.TempDir(), "joined.cjs") // Not a module: as the page runs it
		if err := os.WriteFile(file, []byte(script), 0600); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command(node, "--check", file).CombinedOutput(); err != nil {
			t.Errorf("%s joined: %v\n%s", name, err, output)
		}
	}
}

// Every module and stylesheet of the panel is in one of its pages: what nothing uses is left over.
func TestThePanelHasNoFilesLeftOver(t *testing.T) {
	used := make(map[string]bool)
	for _, name := range []string{"turbo.dev/admin/#.html", "turbo.dev/inside/#.html"} {
		if _, err := assemblePage(name, func(file string) ([]byte, error) { used[file] = true; return embeddedGUI.ReadFile(file) }); err != nil {
			t.Fatal(err)
		}
	}
	_ = fs.WalkDir(embeddedGUI, "turbo.dev", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && (strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".css")) && !used[name] {
			t.Errorf("no page uses %s", name)
		}
		return nil
	})
}

// What can't be joined is an error, and never a page that doesn't work.
func TestAssemblePageRefusals(t *testing.T) {
	page := `<head></head><body><script type="module" src="/admin:inside:a.js"></script></body>`
	for what, files := range map[string]map[string]string{
		"a cycle":                      {"a.js": "import { b } from './b.js';\n", "b.js": "import { a } from './a.js';\n"},
		"a file that isn't there":      {"a.js": "import { b } from './b.js';\n"},
		"an export of another kind":    {"a.js": "export default 1;\n"},
		"an import over several lines": {"a.js": "import {\n\tb,\n} from './b.js'\n", "b.js": "export const b = 1;\n"},
		"the end of its element":       {"a.js": "const a = '</script>';\n"},
	} {
		got, err := assemblePage("turbo.dev/inside/#.html", func(name string) ([]byte, error) {
			if name == "turbo.dev/inside/#.html" {
				return []byte(page), nil
			}
			if content, there := files[strings.TrimPrefix(name, "turbo.dev/inside/")]; there {
				return []byte(content), nil
			}
			return nil, errors.New("not there: " + name)
		})
		if err == nil {
			t.Errorf("%s: joined as %s", what, got)
		}
	}
}

// A file of turbo.dev/ in the sites directory goes in the page in the place of the embedded one, with its policy; one
// that can't be joined leaves the page of the binary.
func TestAFileOfOnesOwnInThePanel(t *testing.T) {
	dir := initForTest(t)
	base := startServer(t)
	if err := os.MkdirAll(dir+"turbo.dev/admin/css", 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(dir+"turbo.dev/admin/"+name, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("css/tokens.css", ":root { --mine: 1; }\n")
	res, body, err := rawGet(base, "localhost", "/admin:")
	if err != nil || res.StatusCode != 200 || !strings.Contains(body, "--mine: 1") || strings.Contains(body, "--accent:") || !strings.Contains(body, ".button") {
		t.Fatalf("the page with a stylesheet of one's own: %v %v\n%.600s", res, err, body)
	}
	if policy := res.Header.Get("Content-Security-Policy"); policy != strictPageCSP([]byte(body)) {
		t.Errorf("its policy isn't that of what is sent: %s", policy)
	}
	write("login.js", "export default 1;\n")
	if _, body, err := rawGet(base, "localhost", "/admin:"); err != nil || body != string(embeddedPages()["turbo.dev/admin/#.html"]) {
		t.Errorf("with a module that can't be joined: %v %.300s; expected the page of the binary", err, body)
	}
}

// Every action that the page sends is one of the server.
func TestThePageSendsActionsOfTheServer(t *testing.T) {
	initForTest(t)
	base := startServer(t)
	token := login(t, base)
	source, err := embeddedGUI.ReadFile("turbo.dev/inside/app/core/api.js")
	if err != nil {
		t.Fatal(err)
	}
	code, unknown, _ := post(base, "/admin:inside:noSuchAction", token)
	found := regexp.MustCompile(`(?:send|query|upload)\('(\w+)'`).FindAllStringSubmatch(string(source), -1)
	if len(found) < 30 {
		t.Fatalf("only %d actions in api.js", len(found))
	}
	for _, action := range found {
		if action[1] == "set" { // set<KEY>
			continue
		}
		if gotCode, answer, err := post(base, "/admin:inside:"+action[1], token); err != nil || (gotCode == code && answer == unknown) {
			t.Errorf("%s: %d %q %v, as an action that isn't there", action[1], gotCode, answer, err)
		}
	}
}

// What the panel's modules do, in Node.js (testdata/panel).
func TestThePanelInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js isn't installed")
	}
	if version, err := exec.Command(node, "-p", "process.versions.node.split('.')[0] >= 22").Output(); err != nil || strings.TrimSpace(string(version)) != "true" {
		t.Skip("Node.js is older than 22")
	}
	if output, err := exec.Command(node, "--test", "testdata/panel/panel.test.mjs").CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, output)
	}
}
