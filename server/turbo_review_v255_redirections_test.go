package server

// The tests of B23 of the review of v2.5.5: a redirection to only a domain gets after it what was asked for, the path and
// the query. Whether a target was only a domain was decided once its values were in their places, and a "?" that was left
// with nothing after it didn't count: the visitor went to another page, with parameters that the target leaves out.

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// B23: what is written after the domain tells whether a target is only a domain, and not what its values give for a
// request. In a text and in an expression, and the same once turbo.config is saved and read again.
func TestR255_B23_OnlyADomainIsWhatIsWritten(t *testing.T) {
	dir := initForTest(t)
	serverRequestLimits.CII.Store(1 << 40) // It asks more at once than a client may
	type redirection struct{ after, given, asked, alone string }
	rewrites, redirections := make(map[string]string), make(map[string]redirection)
	for _, value := range []struct{ name, asked, given, alone string }{ // What gives a value, what is asked for with it, and without it
		{"FILE", "a.txt?token=1", "a.txt", "?token=1"},
		{"EXT", "a.txt?token=1", "txt", "a?token=1"},
		{"FIRST_QUERY", "a?v", "v", "a"},
		{"REWRITE_COMPLEMENT", "a.txt", "a.txt", ""},
		{"QUERY('q')", "?q=v&token=1", "v", "?token=1"},
		{"urlencode(QUERY('q'))", "?q=v&token=1", "v", "?q=&token=1"},
		{"oneOf(QUERY('q'), ['v', 'w'])", "?q=v&token=1", "v", "?q=x&token=1"}, // It gives a text of the expression
	} {
		for _, after := range []string{"", ":8443", "?", "?V", ":8443?V", "?VV", "?a=V", "?V#", "?V#top", "?#V", "#V", "/", "/V", "/?V", "/x?", "/x?V"} { // V: the value
			written := "https://example.com" + after
			targets := []string{"='" + strings.ReplaceAll(written, "V", "' + "+value.name+" + '") + "'"}
			if !strings.Contains(value.name, "(") {
				targets = append(targets, strings.ReplaceAll(written, "V", "{"+value.name+"}"))
			}
			for _, target := range targets {
				source := "/" + strconv.Itoa(len(rewrites)) + "/"
				rewrites[source], redirections[source] = target, redirection{after, value.given, value.asked, value.alone}
			}
		}
	}
	addSiteRewrites(t, rewrites)
	base := startServer(t)
	check := func(when string) {
		t.Helper()
		for source, to := range redirections {
			for asked, given := range map[string]string{to.asked: to.given, to.alone: ""} {
				expected := "https://example.com" + to.after + source + asked
				if strings.ContainsAny(to.after, "/?#") { // Not only a domain: the target as it is, without a "?" that nothing follows
					target, fragment, hasFragment := strings.Cut(strings.ReplaceAll(to.after, "V", given), "#")
					if expected = "https://example.com" + strings.TrimSuffix(target, "?"); hasFragment {
						expected += "#" + fragment
					}
				}
				if code, location := rawLocation(t, base, source+asked); code != 302 || location != expected {
					t.Errorf("%s%s, to %s: %d %q; expected %q", when, source+asked, rewrites[source], code, location, expected)
				}
			}
		}
	}
	check("")
	if !saveDefaultConfig() { // Takes the locks itself (T20)
		t.Fatal("turbo.config couldn't be saved")
	}
	saved, err := os.ReadFile(dir + configFileName)
	if err != nil {
		t.Fatal(err)
	}
	resetSettings() // As at a start
	loadConfig(t, dir, string(saved))
	serverRequestLimits.CII.Store(1 << 40)
	check("after a restart, ")
}
