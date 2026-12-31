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

// Package expr is the language of the expressions that compute, for each request, the value of a site's header or the
// target of a rewrite: a subset of CEL (Common Expression Language) without loops, variables or functions of its own,
// so that every expression ends and its cost follows its size. It reads a request only through Request, and has no
// access to the disk, the network or the clock.
//
// Every text it computes is a list of parts, each with the class of where it comes from (Class), which decides where it
// may go: a header never carries a part of the request as it came, and the client never chooses the host of a
// redirection. Compile refuses what could break those rules, and the evaluation checks them again.
package expr

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Target is what an expression computes.
type Target uint8

const (
	HeaderValue   Target = iota + 1 // The value of a response header: "" sends none
	RewriteTarget                   // The target of a rewrite ("/…", "http://…" or "https://…"): "" is no rewrite
	ProxyTarget                     // The same of a proxy, whose address the server visits itself: its host is only written in the expression
)

// Class is where a text comes from, which decides where it may go.
type Class uint8

const (
	Const  Class = iota // Written in the expression, also through oneOf, lower and upper
	Config              // From the configuration: the wildcards of the site, and the key of the rewrite
	Host                // A host name that Turbo validated, or an IP address
	Labels              // The labels of such a host before its domain, which a wildcard subdomain lets the client choose
	Clean               // Made safe for a header: the client's IP, and what token, quoted and urlencode give
	Raw                 // As the request sent it
)

// Part is a piece of the text an expression gives. Name is the variable it is, as a rewrite places some by their names
// (REWRITE_COMPLEMENT), or "". Encoded says that urlencode made it: a rewrite places it as it is.
type Part struct {
	Text    string
	Class   Class
	Name    string
	Encoded bool
}

// Variable is a value of the request that an expression reads by its name.
type Variable uint8

const (
	WildcardDomain Variable = iota + 1
	WildcardSubdomain
	WildcardSite
	Rewrite
	Domain
	Subdomain
	Site
	FirstDomain
	FirstSubdomain
	FirstSite
	IP
	FirstRequest
	FirstQuery
	Dir
	File
	Ext
	RewriteComplement
	Path
	Method
)

type variableInfo struct {
	name       string
	class      Class
	headerOnly bool
}

var variables = [...]variableInfo{
	WildcardDomain:    {"WILDCARD_DOMAIN", Config, false},
	WildcardSubdomain: {"WILDCARD_SUBDOMAIN", Config, false},
	WildcardSite:      {"WILDCARD_SITE", Config, false},
	Rewrite:           {"REWRITE", Config, false},
	Domain:            {"DOMAIN", Host, false},
	Subdomain:         {"SUBDOMAIN", Labels, false},
	Site:              {"SITE", Host, false},
	FirstDomain:       {"FIRST_DOMAIN", Host, false},
	FirstSubdomain:    {"FIRST_SUBDOMAIN", Labels, false},
	FirstSite:         {"FIRST_SITE", Host, false},
	IP:                {"IP", Clean, false},
	FirstRequest:      {"FIRST_REQUEST", Raw, false},
	FirstQuery:        {"FIRST_QUERY", Raw, false},
	Dir:               {"DIR", Raw, false},
	File:              {"FILE", Raw, false},
	Ext:               {"EXT", Raw, false},
	RewriteComplement: {"REWRITE_COMPLEMENT", Raw, false},
	Path:              {"PATH", Raw, true},
	Method:            {"METHOD", Raw, false},
}

var variablesByName = func() map[string]Variable {
	byName := make(map[string]Variable, len(variables))
	for v, info := range variables {
		if info.name != "" {
			byName[info.name] = Variable(v)
		}
	}
	return byName
}()

// Name is the name of a variable in the expressions ("DOMAIN"), or "" for none.
func (v Variable) Name() string {
	if int(v) < len(variables) {
		return variables[v].name
	}
	return ""
}

// ClassOf is the class of the variable named name ("DOMAIN"), and whether there is one: the rewrites written as a text
// follow the same rules.
func ClassOf(name string) (Class, bool) {
	v, found := variablesByName[name]
	if !found {
		return 0, false
	}
	return variables[v].class, true
}

// Request is what an expression reads of a request. Each method returns "" (or false) for what isn't there.
type Request interface {
	Variable(v Variable) string
	Header(name string) string // The values of the header name (any case), joined with ", "
	Query(name string) string  // The value of the parameter name of the query, as the scripts read it
	Cookie(name string) string // The value of the cookie name, as the scripts read it
	HTTPS() bool
}

// Options are what an expression is compiled for.
type Options struct {
	Target Target
	// UnreadableHeaders and UnreadableCookies can't be read, in any case: credentials, which an expression could copy
	// into a header or a redirection.
	UnreadableHeaders []string
	UnreadableCookies []string
	// NoQuoted refuses quoted, for a header where a ";" or a space inside the quotes still ends the value (Set-Cookie,
	// Content-Security-Policy).
	NoQuoted bool
	// NoLabels refuses the variables of the class Labels, which a wildcard subdomain lets the client choose, for a
	// header whose URL a browser follows (Refresh, Location, Content-Location): the client would choose where it goes.
	NoLabels bool
}

const (
	MaxSource      = 2048    // Bytes of an expression
	MaxText        = 8 << 10 // Bytes of a text while it is computed
	MaxHeaderValue = 512     // Bytes of the value of a header, as for a header written as it is
	maxDepth       = 32      // Levels of nesting: parentheses, arguments, "!" and "? :"
	maxNodes       = 512     // Elements: texts, names, operators and calls
	maxListItems   = 64      // Texts of a list
	maxListItem    = 512     // Bytes of each
	maxPattern     = 256     // Bytes of the pattern of matches
	maxPatternCost = 1000    // Instructions of the patterns of an expression, in all, as regexp compiles them
	maxName        = 128     // Bytes of the name that HEADER, QUERY or COOKIE read
)

// Error is why an expression can't be compiled. Position is in characters, from 1, or 0 for the whole expression.
type Error struct {
	Position int
	Message  string
}

func (e *Error) Error() string {
	if e.Position > 0 {
		return "Expression: " + e.Message + " (position " + strconv.Itoa(e.Position) + ")"
	}
	return "Expression: " + e.Message
}

// The errors of an evaluation: the request is answered with an error, never with the text of the expression.
var (
	ErrTooLong     = errors.New("expression: a text longer than 8 KiB")
	ErrHeaderValue = errors.New("expression: a value longer than 512 bytes, or with control characters, can't be a header's")
	ErrFailed      = errors.New("expression: the evaluation failed")
	ErrTarget      = errors.New("expression: evaluated for another target than the one it was compiled for")
)

// Program is a compiled expression. Nothing changes it once it is made: requests share it. It is only data, so that two
// compilations of the same expression are equal.
type Program struct {
	source  string
	target  Target
	root    *node
	headers []string
	cookies bool
	// What LabelsBeforeOneLabel, LabelsBeforeAnAliasName and ValueMayJoinTexts report
	labelsOneLabel  bool
	labelsAliasName bool
	valueJoinsTexts bool
}

// LabelsBeforeOneLabel reports whether the host of a redirection may be SUBDOMAIN or FIRST_SUBDOMAIN and one label
// ("SUBDOMAIN + '.com'"): under a wildcard subdomain the visitor chooses the whole domain. It compiles, as the suffix
// may be the site's own; the caller may warn of it.
func (p *Program) LabelsBeforeOneLabel() bool { return p.labelsOneLabel }

// LabelsBeforeAnAliasName reports whether the host of a redirection may be SUBDOMAIN or FIRST_SUBDOMAIN, a "." and
// FIRST_DOMAIN or FIRST_SITE, which give nothing for a request without an alias or a wildcard domain: it answers 500.
// The caller may warn of it.
func (p *Program) LabelsBeforeAnAliasName() bool { return p.labelsAliasName }

// ValueMayJoinTexts reports whether a target has, between two texts that would make "//" or "..", only values that may
// give nothing for a request ("'/' + EXT + '/x'"). It compiles, as the value is meant to be there; the caller may warn
// of it.
func (p *Program) ValueMayJoinTexts() bool { return p.valueJoinsTexts }

// Source is the expression as it was written.
func (p *Program) Source() string { return p.source }

// Target is what the expression was compiled for.
func (p *Program) Target() Target { return p.target }

// ReadsHeaders are the headers of the request that the expression reads, as written in it, each once, for Vary.
func (p *Program) ReadsHeaders() []string { return append([]string(nil), p.headers...) }

// ReadsCookies reports whether the expression reads a cookie (Vary: Cookie).
func (p *Program) ReadsCookies() bool { return p.cookies }

// Compile reads an expression for options.Target, and refuses what could break the rules of its target, with its
// position. One that compiles can only fail, when evaluated, by a text or a header's value too long.
func Compile(source string, options Options) (*Program, error) {
	if options.Target != HeaderValue && options.Target != RewriteTarget && options.Target != ProxyTarget {
		return nil, ErrTarget
	}
	if len(source) > MaxSource {
		return nil, &Error{Message: "longer than " + strconv.Itoa(MaxSource) + " bytes"}
	}
	if !utf8.ValidString(source) {
		return nil, &Error{Message: "invalid UTF-8"}
	}
	root, err := parse(source)
	if err != nil {
		return nil, err
	}
	c := &checker{source: source, options: options}
	result, err := c.kindOf(root)
	if err != nil {
		return nil, err
	}
	if result != kindText {
		return nil, c.errorAt(root.pos, "the expression must give a text, not a "+result.String())
	}
	if options.Target == HeaderValue {
		err = c.headerParts(root)
	} else {
		err = c.rewriteParts(root)
	}
	if err != nil {
		return nil, err
	}
	return &Program{source: source, target: options.Target, root: root, headers: c.headers, cookies: c.cookies, labelsOneLabel: c.labelsOneLabel, labelsAliasName: c.labelsAliasName, valueJoinsTexts: c.valueJoinsTexts}, nil
}

// Header is the value of the header for r, without the spaces and tabs at its ends, or "" not to send it.
func (p *Program) Header(r Request) (value string, err error) {
	if p.target != HeaderValue {
		return "", ErrTarget
	}
	parts, err := p.evaluate(r)
	if err != nil {
		return "", err
	}
	var text strings.Builder
	for _, part := range parts {
		if part.Class == Raw { // Compile refuses it: never sent, whatever happened
			return "", ErrFailed
		}
		text.WriteString(part.Text)
	}
	value = strings.Trim(text.String(), " \t")
	if len(value) > MaxHeaderValue {
		return "", ErrHeaderValue
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return "", ErrHeaderValue
		}
	}
	return value, nil
}

// Rewrite gives the parts of the target for r, without the empty ones; none means that the rewrite doesn't apply to r.
// The caller places and encodes them, and checks again that no part the client chose falls in the host of a
// redirection, and that none but the texts falls in that of a proxy.
func (p *Program) Rewrite(r Request) ([]Part, error) {
	if p.target != RewriteTarget && p.target != ProxyTarget {
		return nil, ErrTarget
	}
	return p.evaluate(r)
}

// evaluate computes the text of the expression. A panic, which no expression should cause, is an error of the
// evaluation: a request is answered while Turbo holds its lock.
func (p *Program) evaluate(r Request) (parts []Part, err error) {
	defer func() {
		if recover() != nil {
			parts, err = nil, ErrFailed
		}
	}()
	return evaluateText(p.root, r)
}
