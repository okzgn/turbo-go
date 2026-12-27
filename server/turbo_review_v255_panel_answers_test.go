package server

// The tests of B21 of the review of v2.5.5: with a slow connection, the panel noted the answer of an action in the site
// that was open when it came, and not in the one it was asked for: an alias, a rewrite, a MIME type, a header, a
// preprocessor or an index added to a site was shown in another one, and one deleted took away the one of its name there.
// Worse, what was asked in several steps, or while a site was being read, could be sent to the other site.
//
// The page has no other tests than its text here: these look at the rules that every action of a site keeps.

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// r255PageScript is the script of the page of the panel.
func r255PageScript(t *testing.T) string {
	t.Helper()
	page, err := fs.ReadFile(embeddedGUI, "turbo.dev/inside/#.html")
	if err != nil {
		t.Fatal(err)
	}
	_, script, found := strings.Cut(string(page), "<script>")
	if !found {
		t.Fatal("the page has no script")
	}
	return script
}

// What isn't code in a script, as its parentheses and braces don't count: a string or a comment, and a regular expression,
// which comes after an operator or something that opens.
var (
	r255ScriptText    = regexp.MustCompile(`^(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*(?s:.*?)\*/)`)
	r255ScriptPattern = regexp.MustCompile(`^/(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/`)
)

// r255Balanced is the text from start, where a parenthesis or a brace opens, to the one that closes it.
func r255Balanced(t *testing.T, script string, start int) string {
	t.Helper()
	depth, before := 0, byte('(')
	for i := start; i < len(script); i++ {
		skipped := r255ScriptText.FindString(script[i:])
		if skipped == "" && script[i] == '/' && strings.IndexByte("(,=:[!&|?{;+", before) != -1 {
			skipped = r255ScriptPattern.FindString(script[i:])
		}
		if skipped != "" {
			if i += len(skipped) - 1; !strings.HasPrefix(skipped, "//") && !strings.HasPrefix(skipped, "/*") {
				before = script[i]
			}
			continue
		}
		switch script[i] {
		case '(', '{':
			depth++
		case ')', '}':
			if depth--; depth == 0 {
				return script[start : i+1]
			}
		}
		if strings.IndexByte(" \t\n", script[i]) == -1 {
			before = script[i]
		}
	}
	t.Fatalf("it doesn't close: %.120s", script[start:])
	return ""
}

// r255After is each text that opens at the end of what is found.
func r255After(t *testing.T, script string, what string) (found []string) {
	t.Helper()
	for _, place := range regexp.MustCompile(what).FindAllStringIndex(script, -1) {
		found = append(found, r255Balanced(t, script, place[1]-1))
	}
	return found
}

// B21: an action of a site is sent to the one that was open when it was asked, and not when its dialogs are answered nor
// when the first of its two requests is; and its answer is noted there, whatever is open by then.
func TestR255_B21_AnActionIsOfTheSiteItWasAskedFor(t *testing.T) {
	script, sent := r255PageScript(t), 0
	open := regexp.MustCompile(`getCurrentContext\(|subdomainPanel\.|mainPanel\.site\b|siteSettingsDefs|statusMessageEl`)
	compared := regexp.MustCompile(`mainPanel\.dataset\.activeSite == (?:context|b)\.domain`) // Only to know whether it is still there
	for _, request := range r255After(t, script, `apiRequest\(`) {
		if !regexp.MustCompile(`\b(?:context|a|b)\.(?:request|domain)\b`).MatchString(request) {
			if strings.Contains(request, "activeSite") || strings.Contains(request, "getCurrentContext(") {
				t.Errorf("sent to the site that is open by then: %.300s", request)
			}
			continue // Not of a site
		}
		sent++
		if found := open.FindString(request); found != "" || strings.Contains(compared.ReplaceAllString(request, ""), "activeSite") {
			t.Errorf("it looks at what is open when it is sent, or when its answer comes (%q): %.300s", found, request)
		}
		if !strings.Contains(request, "sayFor(") {
			t.Errorf("its answer doesn't say which site it is of, with another one open: %.300s", request)
		}
	}
	// The entries that are added and deleted (12), a setting and the one that is emptied before it, the certificate that
	// is being issued, the e-mail, the subdomain added, what is uploaded, and the deletion
	if sent != 19 {
		t.Errorf("%d requests of a site; expected 19", sent)
	}
	for _, accepted := range r255After(t, script, `(?:okFn: |send = )function\([^)]*\)\{`) {
		if strings.Contains(accepted, "getCurrentContext(") {
			t.Errorf("what is open is looked at once the dialog is accepted: %.300s", accepted)
		}
	}
	for _, expected := range []string{
		"var context = (settingsDefs[settingKey].siteInfo ? getCurrentContext() : {}), typed = context.typed = {}, currentValue = settingsDefs[settingKey].value;",
		".valueFn.call(settingsDefs[settingKey], currentValue, dialogSteps)", // A switch changes the value that it showed
		"opening++, uploadFileInput.context = getCurrentContext(),",
		"a = this.context, b = this;",
	} {
		if !strings.Contains(script, expected) {
			t.Errorf("the page no longer has %q", expected)
		}
	}
	if strings.Contains(script, "tmpValue") || strings.Count(script, "typed[extraFieldDef.param] = ") != 3 {
		t.Error("the e-mail and the adapter typed for a site aren't kept with its request: those of another one could be noted in it")
	}
	// The files are in the request, so the answer of an upload doesn't take away those chosen for the next one
	upload := script[strings.Index(script, "data = new FormData()"):]
	if reset, request := strings.Index(upload, "uploadFileInput.parentNode.reset();"), strings.Index(upload, "apiRequest("); reset == -1 || reset > request {
		t.Error("the files chosen are let go when the answer of the upload comes, and not when it is sent")
	}
}

// B21: what the panel has read of a site changes only by the functions that take the site from the action, and a list
// on the screen is always drawn from it, if that site is the one open.
func TestR255_B21_AnAnswerIsNotedInItsSite(t *testing.T) {
	script := r255PageScript(t)
	body := func(name string) string {
		t.Helper()
		found := r255After(t, script, `function `+name+`\([^)]*\)\{`)
		if len(found) != 1 {
			t.Fatalf("the page has %d functions %s", len(found), name)
		}
		return found[0]
	}
	inOrder := func(name string, expected ...string) {
		t.Helper()
		text := body(name)
		for _, part := range expected {
			_, rest, found := strings.Cut(text, part)
			if !found {
				t.Errorf("%s doesn't have, in this order, %q: %s", name, expected, body(name))
				return
			}
			text = rest
		}
	}
	inOrder("isOpen", "getCurrentContext().request == context.request")
	inOrder("siteOf", "sitesListSection", "== context.domain")
	inOrder("subdomainOf", "siteOf(context)", "site[context.subdomain]")
	inOrder("sayFor", "isOpen(context) ? ''", "context.site + ': '")
	inOrder("noteEntry", "subdomain = subdomainOf(context)", "delete entries[name]", "entries[name] = value", "if(!isOpen(context)){ return; }", "renderEntries(kind, subdomain)", "edited.name != name", "edited.deleteBtn.click()")
	inOrder("noteSetting", "subdomain = subdomainOf(context)", "[settingKey] = encodeURIComponent(value)", "if(isOpen(context)){", ".value = value", ".setting(value)")

	// Each list: added or changed, and deleted
	for _, kind := range []string{"alias", "rewrite", "mime", "header", "preprocessor", "index"} {
		added, deleted := `noteEntry\(context, '`+kind+`', \w+, (?:c|''), edited\)`, `noteEntry\(context, '`+kind+`', \w+\)`
		if kind == "alias" { // It isn't changed: only added
			added = `noteEntry\(context, 'alias', \w+, ''\)`
		}
		for _, expected := range []string{added, deleted, `(?m)^\s+` + kind + `: \{ addLink: \w+, key: CONFIG_KEYS\.\w+, render: \w+`} {
			if len(regexp.MustCompile(expected).FindAllString(script, -1)) != 1 {
				t.Errorf("%s: the page doesn't have %s once", kind, expected)
			}
		}
	}
	// Nothing else writes in them, nor draws an entry of its own
	for _, settings := range r255After(t, script, `siteSettingsDefs = \{`) {
		if found := regexp.MustCompile(`(?:mainPanel|subdomainPanel)\.\w+`).FindString(settings); found != "" {
			t.Errorf("the answer of a setting is noted in what is open: %s", found)
		}
	}
	if found := regexp.MustCompile(`subdomainPanel\.subdomain\[|mainPanel\.site\[(?:context|a|b|e)\b`).FindString(script); found != "" {
		t.Errorf("the page writes in the data of what is open: %s", found)
	}
	for function, from := range map[string]string{"createKeyValueEntry": "renderKeyValueList", "createSimpleEntryLink": "renderSimpleEntries"} {
		if count := strings.Count(script, function); count != 2 || !strings.Contains(body(from), function) {
			t.Errorf("%s is in the page %d times; only %s draws the entries", function, count, from)
		}
	}
	if strings.Contains(body("renderKeyValueList"), "isReservedKey") { // A header may be called "-", as the indexes are in the data
		t.Error("an entry whose name is also a key of the data isn't shown")
	}
}

// B21: what is read slowly opens if nothing else has been opened, closed or asked since it was clicked. It opened over
// another site, also under its dialog, and what was accepted there went to the one that had just opened.
func TestR255_B21_WhatIsReadSlowlyDoesNotOpenOverAnotherSite(t *testing.T) {
	script := r255PageScript(t)
	for _, name := range []string{"loadSiteSubdomains", "loadSubdomainData"} {
		reading := r255After(t, script, `function `+name+`\([^)]*\)\{`)
		if len(reading) != 1 {
			t.Fatalf("the page has %d functions %s", len(reading), name)
		}
		if !regexp.MustCompile(`^\{\s+asked = opening, apiRequest\.call\((?s:.*?)function\(a, b\)\{\s+if\(asked != opening\)\{ return; \}(?s:.*?)\}, function\(a\)\{ \(asked != opening \? 0 : `).MatchString(reading[0]) {
			t.Errorf("%s opens what it has read, whatever was opened or asked since: %s", name, reading[0])
		}
	}
	for what, expected := range map[string]string{
		"a subdomain":                 `event\.preventDefault\(\), opening\+\+;\s+if\(!mainPanel\.loaded\[this\.site\._\.name \+ '\.' \+ `,
		"a site":                      `a\.preventDefault\(\), opening\+\+;\s+if\(!mainPanel\.loaded\)`,
		"going back":                  `subdomainBreadcrumbLink\.onclick = function\(a\)\{\s[^\n]*\n\s+opening\+\+, `,
		"going back to the sites":     `siteBreadcrumbLink\.onclick = function\(a\)\{\s[^\n]*\n\s+subdomainBreadcrumbLink\.onclick\(\), `,
		"a dialog about what is open": `\(!mainPanel\.dataset\.activeSite \? 0 : opening\+\+\), isPromptType = `,
	} {
		if !regexp.MustCompile(expected).MatchString(script) {
			t.Errorf("%s doesn't keep what is being read from opening", what)
		}
	}
}
