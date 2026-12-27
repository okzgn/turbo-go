package server

// The tests of what a script reads of a query through a rewrite that sets parameters (review of v2.5.5, B3 and M9), and of
// what an expression sees of a query or of the cookies when there are more than some scripts read (I28): each failed before
// its fix.

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"turbo/customNetHttp"
)

// r255First is the value of the first parameter name of a query among its first 1000, as dx-lua's REQUEST.params.
func r255First(query, name string) (value string, found bool) {
	read := 0
	for _, parameter := range strings.Split(query, "&") {
		if parameter == "" {
			continue
		}
		if read++; read > 1000 {
			break
		}
		if key, raw, _ := strings.Cut(parameter, "="); scriptQueryUnescape(key) == name {
			return scriptQueryUnescape(raw), true
		}
	}
	return "", false
}

// r255PHPGet is PHP's $_GET for a query, with this max_input_vars: php_default_treat_data and php_register_variable_ex, step
// by step, apart from the code that it checks. An array is a map, and its numbers are written as they are read.
func r255PHPGet(query string, maxInputVars int) map[string]any {
	return r255PHPVariables(strings.Split(query, "&"), false, maxInputVars)
}

// r255PHPCookies is PHP's $_COOKIE for a header Cookie, as r255PHPGet: a name isn't decoded there, and of two cookies with
// the same one, the first stays.
func r255PHPCookies(header string, maxInputVars int) map[string]any {
	var cookies []string
	for _, cookie := range strings.Split(header, ";") {
		if cookie = strings.TrimLeft(cookie, " \t\n\v\f\r"); !strings.HasPrefix(cookie, "=") {
			cookies = append(cookies, cookie)
		}
	}
	return r255PHPVariables(cookies, true, maxInputVars)
}

func r255PHPVariables(parameters []string, cookies bool, maxInputVars int) map[string]any {
	underscores := strings.NewReplacer(" ", "_", ".", "_", "[", "_")
	decodeName, decodeValue := scriptQueryUnescape, scriptQueryUnescape
	if cookies {
		decodeName, decodeValue = func(name string) string { return name }, phpCookieUnescape
	}
	get, read := map[string]any{}, 0
	for _, parameter := range parameters {
		if parameter == "" {
			continue
		}
		if read++; read > maxInputVars {
			break
		}
		name, value, _ := strings.Cut(parameter, "=")
		name, _, _ = strings.Cut(strings.TrimLeft(decodeName(name), " "), "\x00")
		key, rest := name, ""
		if open := strings.IndexByte(name, '['); open != -1 {
			key, rest = name[:open], name[open:]
		}
		if key = underscores.Replace(key); key == "" {
			continue
		}
		at, level := get, 0
		for ; strings.HasPrefix(rest, "["); level++ {
			index, blank := rest[1:], 0
			if index != "" && strings.IndexByte(" \t\n\v\f\r", index[0]) != -1 {
				blank = 1
			}
			end := strings.IndexByte(index, ']')
			if end == -1 {
				if level == 0 {
					key += underscores.Replace(rest)
				}
				break
			}
			inside, isArray := at[key].(map[string]any)
			if !isArray {
				inside = map[string]any{}
				at[key] = inside
			}
			at, key, rest = inside, index[:end], index[end+1:]
			if end == blank {
				next := 0
				for used := range at {
					if number, err := strconv.Atoi(used); err == nil && strconv.Itoa(number) == used {
						next = max(next, number+1)
					}
				}
				key = strconv.Itoa(next)
			}
		}
		if _, there := at[key]; there && cookies && level == 0 {
			continue
		}
		at[key] = decodeValue(value)
	}
	return get
}

// r255Keeps tells whether get has all that set has, with its values, and r255Touches whether it has anything in the
// places of set, inside them or over them.
func r255Keeps(get, set map[string]any) bool {
	for key, value := range set {
		inside, isArray := value.(map[string]any)
		has, hasArray := get[key].(map[string]any)
		if isArray != hasArray || isArray && !r255Keeps(has, inside) || !isArray && get[key] != value {
			return false
		}
	}
	return true
}

func r255Touches(get, set map[string]any) bool {
	for key, value := range set {
		has, found := get[key]
		inside, isArray := value.(map[string]any)
		hasInside, hasArray := has.(map[string]any)
		if found && (!isArray || !hasArray || r255Touches(hasInside, inside)) {
			return true
		}
	}
	return false
}

// r255Without tells whether left is value, or value without some of the parts that ";" separates, but the first.
func r255Without(value, left string) bool {
	parts, kept := strings.Split(value, ";"), strings.Split(left, ";")
	if parts[0] != kept[0] {
		return false
	}
	for _, part := range parts {
		if len(kept) > 0 && part == kept[0] {
			kept = kept[1:]
		}
	}
	return len(kept) == 0
}

// r255Scripts are a site's scripts of a CGI and of a worker of the mode dx that answer what they get, x.cgi and x.dxe, and
// these rewrites, with a URL as long as Turbo takes.
func r255Scripts(t *testing.T, rewrites map[string]string) (ask func(path string, cookies ...string) (queryString, requestURI, body string)) {
	t.Helper()
	dir := initForTest(t)
	withLimit(t, &customNetHttp.TurboMaxURILength, 10240)
	for _, name := range []string{"x.cgi", "x.dxe", "no.html"} {
		os.WriteFile(dir+"localhost/@/"+name, []byte("no"), 0644)
	}
	globalMutex.Lock()
	for _, preprocessor := range []map[string]interface{}{{"cgi": toolPath("cgiecho")}, {"dxe": "dx>" + toolPath("dxecho")}} {
		if ok, message := subdomainContentCheckers["?"](true, preprocessor, false, "localhost", ""); !ok {
			t.Error(message)
		}
	}
	globalMutex.Unlock()
	addSiteRewrites(t, rewrites)
	t.Cleanup(func() { stopPreprocessorModes(time.Second) })
	base := startServer(t)
	return func(path string, cookies ...string) (string, string, string) {
		t.Helper()
		code, body, err := get(base, path, map[string]string{"Cookie": strings.Join(cookies, "; ")})
		if err != nil || code != 200 {
			t.Fatalf("GET %.60s (%d bytes): %d %v", path, len(path), code, err)
		}
		env := cgiEnv(body)
		return env["QUERY_STRING"], env["REQUEST_URI"], body
	}
}

// B3: the scripts read 1000 parameters, and a rewrite's go after the client's: a client that sent 1000 hid them, and the
// script ran without the role that the rewrite sets, or, in PHP, with the client's, in another spelling of its name.
func TestR255_B3_AScriptReadsTheParametersOfARewrite(t *testing.T) {
	ask := r255Scripts(t, map[string]string{"/c": "/x.cgi?user_role=user&n=1", "/d": "/x.dxe?user_role=user&n=1", "/w/": "/x.cgi"})
	for _, path := range []string{"/x.cgi", "/x.dxe", "/w/a"} { // Without a rewrite that sets any, what the client sent
		query := "user_role=admin&&first=1;user_role" + strings.Repeat("&a", 1200)
		if queryString, requestURI, _ := ask(path + "?" + query); queryString != query || requestURI != path+"?"+query {
			t.Errorf("%s?%.60s: QUERY_STRING %.60q (%d bytes), REQUEST_URI %.60q (%d); expected what the client sent (%d)", path, query, queryString, len(queryString), requestURI, len(requestURI), len(query))
		}
	}
	for _, path := range []string{"/c", "/d"} {
		for _, c := range []struct{ query, left string }{ // left: what the script gets of it
			{"", ""},
			{"first=1", "first=1"},
			{"first=1&&a&", "first=1&&a&"}, // As it came
			{"first=1" + strings.Repeat("&a", 997), "first=1" + strings.Repeat("&a", 997)}, // 998 and the rewrite's two: 1000
			{"first=1" + strings.Repeat("&a", 998), "first=1" + strings.Repeat("&a", 997)},
			{"first=1" + strings.Repeat("&a", 1500), "first=1" + strings.Repeat("&a", 997)},
			{"first=1" + strings.Repeat("&", 1500) + "a", "first=1&a"}, // Empty: PHP and dx-lua don't count them, others do
			{"user.role=admin" + strings.Repeat("&a", 1200), "a" + strings.Repeat("&a", 997)},
			{"user_role=admin&user+role=admin&user[role=admin&+user_role[]=admin&first=1", "first=1"},
			{strings.Repeat("n&", 10) + strings.Repeat("a&", 990) + "late=1", "a" + strings.Repeat("&a", 989)}, // Its 1001st
		} {
			whole, uri := strings.TrimPrefix(c.left+"&user_role=user&n=1", "&"), strings.TrimSuffix(path+"?"+c.left, "?")
			queryString, requestURI, _ := ask(strings.TrimSuffix(path+"?"+c.query, "?"))
			if queryString != whole || requestURI != uri {
				t.Errorf("%s?%.70s (%d parameters): QUERY_STRING %.70q (%d), REQUEST_URI %.70q (%d); expected %.70q (%d) and %.70q (%d)",
					path, c.query, strings.Count(c.query, "&")+1, queryString, strings.Count(queryString, "&")+1, requestURI, strings.Count(requestURI, "&")+1,
					whole, strings.Count(whole, "&")+1, uri, strings.Count(uri, "&")+1)
			}
			if role, _ := r255First(queryString, "user_role"); role != "user" || r255PHPGet(queryString, 1000)["user_role"] != "user" {
				t.Errorf("%s?%.70s (%d parameters): dx-lua reads the role %q, and PHP %v; expected the rewrite's, user", path, c.query, strings.Count(c.query, "&")+1, role, r255PHPGet(queryString, 1000)["user_role"])
			}
		}
	}
}

// M9: a guard of an expression lets a request through by a parameter, and the script got another value of it when the
// rewrite's query dropped a parameter of the client's: what followed a ";" of that one was joined to the one before it
// ("id=1&role;x": "1" for the guard, "1;x" for the script) or became a parameter; and one after the first 1000, which
// the guard doesn't read, took the place of the one dropped.
func TestR255_M9_AScriptGetsWhatItsGuardSaw(t *testing.T) {
	guard := "=QUERY('id').matches('^[0-9]+$') ? '/x.%?role=user' : '/no.html'"
	ask := r255Scripts(t, map[string]string{"/c": strings.Replace(guard, "%", "cgi", 1), "/d": strings.Replace(guard, "%", "dxe", 1),
		"/without-c": "=QUERY('id') == '' ? '/x.cgi?role=user' : '/no.html'", "/without-d": "=QUERY('id') == '' ? '/x.dxe?role=user' : '/no.html'"})
	for _, path := range []string{"/c", "/d"} {
		for query, left := range map[string]string{
			"id=1":                     "id=1",
			"id=1&role;%20or%201=1":    "id=1&;%20or%201=1",
			"id=1&role=a;id=2":         "id=1&;id=2",
			"id=1&role;id=2&z=3":       "id=1&;id=2&z=3",
			"role;id=2&id=1":           ";id=2&id=1",
			"id=1&id;role=a":           "id=1&;id",
			"id=1&id;role":             "id=1&;id",
			"id=1&z=2;role=a;y=3":      "id=1&z=2;y=3",        // For who separates by ";" too, as it was
			"id=1&role[;]=a&z=3":       "id=1&;role[;]=a&z=3", // One of the rewrite's for who separates by "&" only
			"id=1&z=a;;b;&role=a":      "id=1&z=a;;b;",        // Nothing is dropped of z: its value is the client's
			"id=1&role=a&role=b;&&z=3": "id=1&z=3",
			"id=1&role&role&" + strings.Repeat("a&", 997) + "z=2": "id=1" + strings.Repeat("&a", 997),
		} {
			queryString, requestURI, body := ask(path + "?" + query)
			if queryString != left+"&role=user" || requestURI != path+"?"+left {
				t.Errorf("%s?%.60s: QUERY_STRING %.60q, REQUEST_URI %.60q; expected %.60q and %.60q", path, query, queryString, requestURI, left+"&role=user", path+"?"+left)
			}
			for _, read := range []string{queryString, strings.TrimPrefix(requestURI, path+"?")} {
				if id, _ := r255First(read, "id"); id != "1" || r255PHPGet(read, 1000)["id"] != "1" {
					t.Errorf("%s?%.60s: the guard saw id 1, dx-lua reads %q and PHP %v (%.40s)", path, query, id, r255PHPGet(read, 1000)["id"], body)
				}
			}
		}
		if queryString, _, _ := ask(strings.Replace(path, "/", "/without-", 1) + "?role;id=2&role=a;id=3"); queryString != ";id=2&;id=3&role=user" {
			t.Errorf("%s: its guard lets through who sends no id, and QUERY_STRING is %q", path, queryString)
		}
		many := strings.Repeat("a&", 998)
		if queryString, _, _ := ask(strings.Replace(path, "/", "/without-", 1) + "?role&role&" + many + "id=2"); queryString != many+"role=user" {
			t.Errorf("%s: its guard lets through who sends no id among the first 1000, and QUERY_STRING ends in %q", path, queryString[max(0, len(queryString)-40):])
		}
		for _, query := range []string{"", "?id=x", "?id=1;x", "?id=1&id=2", "?role;id=1", "?id;role=1"} {
			if _, _, body := ask(path + query); body != "no" {
				t.Errorf("%s%s: %.60q; expected the page of who isn't let through", path, query, body)
			}
		}
	}
}

// B3: which parameters of the client's are one that a rewrite sets, for PHP: the same place of $_GET, inside it or over it.
func TestR255_B3_TheSameParameterForPHP(t *testing.T) {
	for _, c := range []struct{ set, dropped, kept string }{
		{"user_role=1", "user_role user.role user+role user[role %20user.role user_role[] user.role[x] user_role%00x user_role[x][y user%5Brole", "userrole user_role2 user]role %09user_role user%00_role [user_role] user-role User_role user[role]"},
		{"f[a]=1", "f f[a] f[a]x f[a][] f[a][b] f[a][b] +f[a] f%5Ba%5D f%00[b]", "f[] f[b] f[ab] f[+a] f[A] f[b][a] f_a f.a f[[a] f[a g[a]"},
		{"f[a][b]=1", "f f[a] f[a]b f[a][b] f[a][b][c] f[a][c", "f[b] f[a][c] f[a][] f[a][c][b] f[][b]"},
		{"f[]=1", "f f[] f[+] f[0] f[7] f[-1] f[][x] f[0][x]", "f[x] f[x][] f[++] f[x][0]"},
		{"f[2]=1", "f f[] f[%09] f[2] f[2][x] f[][x]", "f[1] f[x] f[02] f[2x]"},
		{"[x]=1", "[x]", "x _x_ [y] +[x] x]"}, // PHP reads none of these: only dx-lua and others do, by their names
		{"a;b=1", "a b a%00 a%3Bb", "a;c a_b a.%00"},
	} {
		for _, name := range strings.Fields(c.dropped) {
			for _, query := range []string{name, name + "=2", name + "=2;" + name} {
				if got := withoutParametersOf(query, c.set); got != "" {
					t.Errorf("%q, with %q set by the rewrite: left %q; expected nothing", query, c.set, got)
				}
			}
		}
		for _, name := range strings.Fields(c.kept) {
			want := name + "=2"
			if head, tail, several := strings.Cut(name, ";"); several && head == "a" { // Its first part is set
				want = ";" + tail + "=2"
			}
			if got := withoutParametersOf(name+"=2", c.set); got != want {
				t.Errorf("%q, with %q set by the rewrite: left %q; expected %q", name+"=2", c.set, got, want)
			}
		}
	}
}

// B3 and M9, with any query: the scripts read what the rewrite sets, where it sets it, and of what the client sent, no
// more than what QUERY() let the guard of an expression see; and nothing is dropped that isn't one of the rewrite's.
func TestR255_B3_AnyQuery(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	pieces := []string{"a", "a", "a", "b", "b", "_", ".", "+", "[", "]", "[]", "[a]", "[b]", "[0]", "[1]", "[+]", "%00", "%5B", "%61"}
	name := func(separators int) string {
		text := ""
		for range 1 + random.IntN(4) {
			text += pieces[random.IntN(len(pieces))]
		}
		if separators > 0 && random.IntN(separators) == 0 {
			text += ";" + pieces[random.IntN(len(pieces))]
		}
		return text
	}
	query := func(most, separators int, value string) string {
		var parameters []string
		for i := range 1 + random.IntN(most) {
			parameter := name(separators)
			if random.IntN(8) != 0 {
				parameter += "=" + value + strconv.Itoa(i%3)
				if separators > 0 && random.IntN(separators) == 0 {
					parameter += ";" + name(separators) + "=" + value
				}
			}
			parameters = append(parameters, parameter)
		}
		return strings.Join(parameters, "&")
	}
	for i := range 30000 {
		client, set := query(6, 4, "c"), query(3, 12, "r")
		if slices.ContainsFunc(strings.Split(set, "&"), func(parameter string) bool {
			return strings.HasPrefix(strings.TrimLeft(queryParameterName(parameter), " "), ";")
		}) {
			continue // A rewrite that sets a parameter named ";": what is left of the client's goes by such a name
		}
		if i%50 == 0 { // Many, before, after or in the middle
			many, at := strings.Repeat("x&", 990+random.IntN(20)), strings.IndexByte(client+"&", '&')+1
			client = (client + "&")[:at] + many + strings.TrimSuffix((client + "&")[at:], "&")
		}
		left := clientParameters(client, set)
		whole := strings.TrimPrefix(left+"&"+set, "&")
		fail := func(what string, values ...any) {
			t.Helper()
			t.Fatalf("seed %d, %d: %s %q; the client's %.200q, the rewrite's %q, together %.200q (%d)", seed, i, what, values, client, set, whole, strings.Count(whole, "&")+1)
		}
		sets := r255PHPGet(set, 1000)
		if strings.Count(whole, "&") >= 1000 {
			fail("more than 1000 parameters")
		}
		get := r255PHPGet(whole, 1000)
		if !r255Keeps(get, sets) {
			fail("PHP doesn't read the rewrite's", get)
		}
		if get := r255PHPGet(left, 1000); r255Touches(get, sets) {
			fail("PHP reads from REQUEST_URI something of the client's for the rewrite's", get)
		}
		setNames, seen := map[string]bool{}, map[string]bool{}
		for _, parameter := range strings.Split(set, "&") {
			key := queryParameterName(parameter)
			setNames[key] = true
			want, _ := r255First(set, key)
			if got, _ := r255First(whole, key); got != want {
				fail("dx-lua doesn't read the rewrite's", key, got, want)
			}
		}
		// A value may lose what comes after a ";" in it, when it is a parameter that the rewrite sets for who separates by ";"
		guard := &expressionRequest{request: &customNetHttp.Request{RequestURI: "/x?" + client, Header: customNetHttp.Header{}}}
		for _, parameter := range strings.FieldsFunc(client, func(r rune) bool { return r == '&' || r == ';' }) {
			key := queryParameterName(parameter)
			variable, array := phpParameterName(key)
			if seen[key] {
				continue
			}
			seen[key] = true
			if setNames[key] || array || variable == "" || r255Touches(map[string]any{variable: ""}, sets) {
				continue
			}
			saw := guard.Query(key)
			first, found := r255First(whole, key)
			last, foundPHP := get[variable].(string)
			if saw != "" && (found && !r255Without(saw, first) || foundPHP && !r255Without(saw, last)) {
				fail("the guard saw one value and a script reads another", key, saw, first, last)
			}
			if sent, _ := r255First(client, key); found && !r255Without(sent, first) {
				fail("dx-lua reads a value that the client didn't send", key, sent, first)
			}
		}
		if strings.Contains(client+set, ";") || strings.Contains(scriptQueryUnescape(set), "[") || strings.Count(client, "&") > 900 {
			continue
		}
		for _, parameter := range strings.Split(client, "&") {
			name, _, _ := strings.Cut(parameter, "=")
			if strings.Contains("&"+left+"&", "&"+parameter+"&") || setNames[queryParameterName(name)] || strings.HasPrefix(strings.TrimLeft(queryParameterName(name), " "), "[") {
				continue // Not dropped, or by its name, or one that PHP ignores
			}
			if r255Keeps(r255PHPGet(set+"&"+name+"=another", 1000), sets) {
				fail("dropped, and it isn't one of the rewrite's", parameter)
			}
		}
	}
}

// r255InputVars are limits of PHP for how many parameters it reads (max_input_vars): its own, and larger ones, as a site with
// large forms has. Other scripts read them all.
var r255InputVars = []int{1000, 1500, 1 << 20}

// r255SeenByAll checks that every script reads value, which an expression saw, for a name: dx-lua, with what it reads
// (found tells whether it reads any), and PHP, with its variables for each one of r255InputVars.
func r255SeenByAll(name, value, dxLua string, found bool, variables []map[string]any) (problem string) {
	if !found || dxLua != value {
		return "dx-lua reads " + strconv.Quote(dxLua)
	}
	variable, _ := phpParameterName(name)
	for i, limit := range r255InputVars {
		if read := variables[i][variable]; read != value {
			return fmt.Sprintf("PHP, with max_input_vars %d, reads %q", limit, read)
		}
	}
	return ""
}

// I28: QUERY() read the first 1000 parameters, and COOKIE() the first 1000 cookies, as dx-lua and PHP do. PHP reads more
// with a larger max_input_vars, and other scripts read them all: they got a value that the guard of an expression hadn't
// seen. Now one that comes after them counts too, if it changes what a script reads.
func TestR255_I28_WhatComesAfterTheFirst1000(t *testing.T) {
	more := strings.Repeat("&a", 999)
	for _, c := range []struct{ query, name, want string }{
		{"id=1" + more + "&id=x", "id", ""},
		{"id=1" + more + "&id=1&id=x", "id", ""},
		{"id=1" + more + more + "&id=x", "id", ""},
		{"id=1" + more + "&id", "id", ""},
		{"id=1" + more + "&id[]=1", "id", ""},
		{"id=1" + more + "&+id[x]=1", "id", ""},
		{"id=1" + more + "&%69d%00=x", "id", ""},
		{"id_x=1" + more + "&id.x=2", "id_x", ""},
		{"id[]=1" + more + "&id[]=2", "id[]", ""},
		{"id=1" + more + "&id=1", "id", "1"}, // The same for every script
		{"id=1" + more + "&z=x&id2=x&i=d", "id", "1"},
		{"id=1" + more, "id", "1"},
		{"a" + more + "&id=1", "id", ""}, // Only there: dx-lua doesn't read it
		{"id.x=1" + more + "&id_x=1", "id_x", ""},
	} {
		read := &expressionRequest{request: &customNetHttp.Request{RequestURI: "/x?" + c.query, Header: customNetHttp.Header{}}}
		if got := read.Query(c.name); got != c.want {
			t.Errorf("QUERY(%q) of %.12q… %.20q, %d parameters: %q; expected %q", c.name, c.query, c.query[len(c.query)-12:], strings.Count(c.query, "&")+1, got, c.want)
		}
	}
	more = strings.Repeat(";a", 999)
	for _, c := range []struct{ header, name, want string }{
		{"id=1" + more + ";id[x]=2", "id", ""}, // An array for PHP, wherever it comes
		{"id=1" + more + more + "; id[]", "id", ""},
		{"id_x=1" + more + ";id.x[]=1", "id_x", ""},
		{"id=1" + more + ";id=2;id.=2;id[=2", "id", "1"}, // The first one of a name stays, for every script
		{"id=1" + more + ";z=2;[id]=2", "id", "1"},
		{"id=1" + more, "id", "1"},
		{"a" + more + ";id=1", "id", ""}, // Only there: PHP doesn't read it, with its own limit
	} {
		read := &expressionRequest{request: &customNetHttp.Request{Header: customNetHttp.Header{"Cookie": {c.header}}}}
		if got := read.Cookie(c.name); got != c.want {
			t.Errorf("COOKIE(%q) of %.12q… %.20q, %d cookies: %q; expected %q", c.name, c.header, c.header[len(c.header)-12:], strings.Count(c.header, ";")+1, got, c.want)
		}
	}
	for _, c := range cookieAsTheScriptsReadIt { // What php-cgi read of each, for r255PHPCookies
		variable, _ := phpParameterName(c.name)
		read, found := r255PHPCookies(strings.TrimPrefix(c.header, "turbo_session=s; "), 1000)[variable]
		if _, array := read.(map[string]any); array {
			read = phpArray
		} else if !found {
			read = notThere
		}
		if read != c.php {
			t.Errorf("$_COOKIE[%q] of %q: %q; expected %q", variable, c.header, read, c.php)
		}
	}
}

// I28, through a request: a guard doesn't let through what a script would read with another value.
func TestR255_I28_AGuardAndItsScript(t *testing.T) {
	ask := r255Scripts(t, map[string]string{"/c": "=QUERY('id').matches('^[0-9]+$') ? '/x.cgi' : '/no.html'", "/k": "=COOKIE('id').matches('^[0-9]+$') ? '/x.cgi' : '/no.html'"})
	more := strings.Repeat("&a", 1500)
	if queryString, _, _ := ask("/c?id=1" + more); queryString != "id=1"+more {
		t.Errorf("a long query: QUERY_STRING %.40q (%d bytes); expected what the client sent", queryString, len(queryString))
	}
	for _, last := range []string{"id=x", "id[]=x", "id"} {
		if queryString, _, body := ask("/c?id=1" + more + "&" + last); body != "no" {
			t.Errorf("a long query that ends in %q: the script gets %.20q…, and PHP may read id as %q; expected the page of who isn't let through", last, queryString, r255PHPGet(queryString, 5000)["id"])
		}
	}
	// What fits in the headers that Turbo takes unless it is told otherwise (MHB)
	for last, through := range map[string]bool{"b=x": true, "id[]=x": false} {
		_, _, body := ask("/k", "id=1"+strings.Repeat(";a", 1500)+";"+last)
		if (body != "no") != through {
			t.Errorf("a long header Cookie that ends in %q: %.20q; expected it let through: %v", last, body, through)
		}
	}
}

// I28, with any query and any cookies: what an expression sees for a name, when it sees something, is what every script
// reads, however many they read. And where they have nothing to disagree on, it sees it.
func TestR255_I28_AnyScript(t *testing.T) {
	seed := rand.Uint64()
	random := rand.New(rand.NewPCG(seed, 0))
	pick := func(from ...string) string { return from[random.IntN(len(from))] }
	saw := 0
	for i := range 500 {
		cookies, separator, equals := i%2 == 1, "&", "="
		if cookies {
			separator = ";"
		}
		var parameters []string
		for range 1 + random.IntN(5) {
			name := pick("id", "id", "id", "id", "id_x", "id_x", "id.x", "id x", "id[]", "id[x]", "id[", " id", "z", "")
			if !cookies {
				name = strings.ReplaceAll(name, " ", pick("+", "%20"))
			}
			parameters = append(parameters, name+pick(equals, equals, equals, equals, "")+pick("1", "1", "1", "1", "1", "2", "", "%31"))
		}
		for range random.IntN(3) { // Many, before, after or in the middle
			at := random.IntN(len(parameters) + 1)
			parameters = slices.Insert(parameters, at, strings.TrimSuffix(strings.Repeat("a"+separator, 990+random.IntN(20)), separator))
		}
		text := strings.Join(parameters, separator)
		request := &customNetHttp.Request{RequestURI: "/x?" + text, Header: customNetHttp.Header{}}
		if cookies {
			request = &customNetHttp.Request{RequestURI: "/x", Header: customNetHttp.Header{"Cookie": {text}}}
		}
		read, php, first := (&expressionRequest{request: request}).Query, r255PHPGet, r255First
		if cookies {
			read, php, first = (&expressionRequest{request: request}).Cookie, r255PHPCookies, dxLuaCookie
		}
		var variables []map[string]any
		for _, limit := range r255InputVars {
			variables = append(variables, php(text, limit))
		}
		for _, name := range []string{"id", "id_x", "id.x"} {
			value := read(name)
			dxLua, found := first(text, name)
			short := strings.ReplaceAll(text, strings.Repeat("a"+separator, 900), "…")
			if value != "" {
				saw++
				if problem := r255SeenByAll(name, value, dxLua, found, variables); problem != "" {
					t.Fatalf("seed %d, %d: the expression sees %s as %q, and %s, in %.300q", seed, i, name, value, problem, short)
				}
				continue
			}
			if dxLua == "" || r255SeenByAll(name, dxLua, dxLua, found, variables) != "" {
				continue
			}
			agree := true // For a query, those that no script reads count too: one between the first and the last
			for _, parameter := range strings.Split(text, separator) {
				key, raw, _ := strings.Cut(parameter, "=")
				if !cookies {
					key, raw = scriptQueryUnescape(key), scriptQueryUnescape(raw)
				}
				variable, array := phpParameterName(key)
				if same, _ := phpParameterName(name); variable == same && (array || raw != dxLua) {
					agree = false
				}
			}
			if agree {
				t.Fatalf("seed %d, %d: the expression sees nothing for %s, and every script reads %q, in %.300q", seed, i, name, dxLua, short)
			}
		}
	}
	if saw < 150 {
		t.Errorf("seed %d: only %d values seen: the queries aren't what this test needs", seed, saw)
	}
}
