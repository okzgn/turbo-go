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

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
)

// The pages of the panel are written as any other ones: an HTML with its stylesheets and its ES modules, in files of
// their own. Served like that, each visit would ask for some forty files, and with a low limit of requests (CII, which
// counts the panel's too) the administrator would be left out. So Turbo joins them: each page goes whole, with one
// <style> and one <script>, which its Content-Security-Policy allows by their hashes (strictPageCSP).

// panelFile is the file of an address of the panel, in embeddedGUI: /admin:inside:app/main.js is
// turbo.dev/inside/app/main.js.
func panelFile(address string) string {
	name := strings.TrimPrefix(address, "/"+adminPathPrefix+":")
	if inside, ok := strings.CutPrefix(name, adminInsideName+":"); ok {
		return path.Join(devGUIDirName, adminInsideName, inside)
	}
	return path.Join(devGUIDirName, adminPathPrefix, name)
}

var (
	pageStylesheet = regexp.MustCompile(`(?m)^\s*<link rel="stylesheet" href="([^"]+)">\n`)
	pageModule     = regexp.MustCompile(`<script type="module" src="([^"]+)"></script>`)

	// What the modules may use. Anything else of theirs is an error, which a test finds (TestThePagesOfThePanel).
	moduleImport = regexp.MustCompile(`(?m)^import (?:\{([^}]*)\}|\* as (\w+)) from '(\.[^']+)';$`)
	moduleExport = regexp.MustCompile(`(?m)^export ((?:const|class|function|async function) (\w+))`)
	moduleRest   = regexp.MustCompile(`(?m)^(?:import|export)\b.*`)
	importedAs   = regexp.MustCompile(`(\w+) as (\w+)`)
)

// moduleJoiner joins an ES module with those that it imports: each one is a function, called in the order in which they
// need one another, that returns what it exports.
type moduleJoiner struct {
	read  func(name string) ([]byte, error)
	names map[string]string // The constant of each module already joined; "" while it is being joined
	count int
	out   strings.Builder
}

func (joiner *moduleJoiner) join(name string) (constant string, err error) {
	if constant, seen := joiner.names[name]; seen {
		if constant == "" {
			return "", fmt.Errorf("%s: it imports itself, through others", name)
		}
		return constant, nil
	}
	joiner.names[name] = ""
	content, err := joiner.read(name)
	if err != nil {
		return "", err
	}
	source := moduleImport.ReplaceAllStringFunc(string(content), func(statement string) string {
		parts := moduleImport.FindStringSubmatch(statement)
		imported, joinErr := joiner.join(path.Join(path.Dir(name), parts[3]))
		if joinErr != nil {
			err = errors.Join(err, joinErr)
			return ""
		}
		if parts[2] != "" {
			return "const " + parts[2] + " = " + imported + ";"
		}
		return "const {" + importedAs.ReplaceAllString(parts[1], "$1: $2") + "} = " + imported + ";"
	})
	if err != nil {
		return "", err
	}
	var exported []string
	for _, match := range moduleExport.FindAllStringSubmatch(source, -1) {
		exported = append(exported, match[2])
	}
	source = moduleExport.ReplaceAllString(source, "$1")
	if rest := moduleRest.FindString(source); rest != "" {
		return "", fmt.Errorf("%s: what joins the modules doesn't know %q", name, rest)
	}
	joiner.count++
	constant = fmt.Sprintf("module%d", joiner.count)
	joiner.names[name] = constant
	fmt.Fprintf(&joiner.out, "// %s\nconst %s = (() => {\n%s\nreturn { %s };\n})();\n", name, constant, source, strings.Join(exported, ", "))
	return constant, nil
}

// assemblePage returns a page of the panel with its stylesheets and its modules inside. read gives each file.
func assemblePage(name string, read func(name string) ([]byte, error)) ([]byte, error) {
	content, err := read(name)
	if err != nil {
		return nil, err
	}
	page, styles := string(content), strings.Builder{}
	for _, link := range pageStylesheet.FindAllStringSubmatch(page, -1) {
		style, err := read(panelFile(link[1]))
		if err != nil {
			return nil, err
		}
		styles.Write(style)
	}
	joiner := &moduleJoiner{read: read, names: make(map[string]string)}
	for _, script := range pageModule.FindAllStringSubmatch(page, -1) {
		if _, err := joiner.join(panelFile(script[1])); err != nil {
			return nil, err
		}
	}
	for text, closing := range map[string]string{styles.String(): "</style", joiner.out.String(): "</script"} {
		if strings.Contains(strings.ToLower(text), closing) {
			return nil, fmt.Errorf("%s: %q in one of its files would close its element", name, closing)
		}
	}
	page = pageModule.ReplaceAllLiteralString(page, "")
	page = pageStylesheet.ReplaceAllLiteralString(page, "")
	page = strings.Replace(page, "</head>", "\t<style>\n"+styles.String()+"</style>\n</head>", 1)
	return []byte(strings.Replace(page, "</body>", "<script>\n'use strict';\n"+joiner.out.String()+"</script>\n</body>", 1)), nil
}

// embeddedPages are the pages of the binary, joined the first time that one is asked for.
var embeddedPages = sync.OnceValue(func() map[string][]byte {
	pages := make(map[string][]byte)
	for _, panelName := range []string{adminPathPrefix, adminInsideName} {
		name := path.Join(devGUIDirName, panelName, panelPageName)
		page, err := assemblePage(name, embeddedGUI.ReadFile)
		if err != nil {
			slog.Error("A page of the panel can't be joined", "page", name, "error", err)
			continue
		}
		pages[name] = page
	}
	return pages
})

// panelPage returns a page of the panel: that of the binary or, if the turbo.dev/ folder is in the sites directory, with
// the files that it replaces (a stylesheet, for instance). nil, if name isn't a page.
func panelPage(name string) []byte {
	page := embeddedPages()[name]
	folder := sitesDir.Get()
	if info, err := os.Stat(folder + devGUIDirName); page == nil || err != nil || !info.IsDir() {
		return page
	}
	replaced := false
	own, err := assemblePage(name, func(file string) ([]byte, error) {
		if file != name { // The page itself isn't there, or it would be sent as it is (consoleFiles)
			if content, err := os.ReadFile(folder + file); err == nil { // #nosec G304 -- a name of the panel's own pages
				replaced = true
				return content, nil
			}
		}
		return fs.ReadFile(embeddedGUI, file)
	})
	if err != nil {
		slog.Error("The panel is the one of the binary: a file of the folder turbo.dev can't be used", "error", err)
		return page
	}
	if !replaced {
		return page
	}
	return own
}
