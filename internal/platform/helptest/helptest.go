// Package helptest holds the checks of docs/development.md, "Writing
// help", that the command tree and the login help of the providers share.
package helptest

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gofika/polyctl/internal/platform"
)

// LineMax is the number of columns a line of help may take.
const LineMax = 80

// loginLinesMax is the number of lines the login help of a platform may
// take ("about 30").
const loginLinesMax = 36

// summaryMax keeps the table of platforms of `auth login --help` within
// LineMax columns.
const summaryMax = 60

// history are words of version history: help describes the command as it
// is. Hidden compatibility forms are documented in docs/ only.
var history = []*regexp.Regexp{
	regexp.MustCompile(`(^|[^0-9.])0\.[0-9]+(\.[0-9x]+)?($|[^0-9.]|\.(\s|$))`),
	regexp.MustCompile(`(?i)\bformer(ly)?\b`),
	regexp.MustCompile(`(?i)\bno longer\b`),
	regexp.MustCompile(`(?i)\bstill works?\b`),
}

// flowWords are the terms help replaces with "on a terminal" and "in
// scripts".
var flowWords = regexp.MustCompile(`(?i)\b(non-)?interactive flow\b`)

// braces is a placeholder in braces, as the naming templates of config.yaml
// write it: help writes what a name is made of as its arguments are
// written, <region>-vpc.
var braces = regexp.MustCompile(`\{[A-Za-z_-]+\}`)

// Wording reports the words of version history and of "the interactive
// flow" in a text of help, and placeholders in braces; what names the text
// in the reports.
func Wording(what, text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		for _, re := range history {
			if m := re.FindString(line); m != "" {
				out = append(out, fmt.Sprintf("%s: version history %q in %q", what, strings.TrimSpace(m), strings.TrimSpace(line)))
			}
		}
		if m := braces.FindString(line); m != "" {
			out = append(out, fmt.Sprintf("%s: placeholder %s in braces; write <%s>: %q", what, m, strings.Trim(m, "{}"), strings.TrimSpace(line)))
		}
		if m := flowWords.FindString(line); m != "" {
			out = append(out, fmt.Sprintf("%s: %q; say \"on a terminal\" or \"in scripts\": %q", what, m, strings.TrimSpace(line)))
		}
	}
	return out
}

// Lines reports the lines of text that take more than LineMax columns.
func Lines(what, text string) []string {
	var out []string
	for i, line := range strings.Split(text, "\n") {
		if n := utf8.RuneCountInString(line); n > LineMax {
			out = append(out, fmt.Sprintf("%s: line %d takes %d columns, more than %d: %q", what, i+1, n, LineMax, line))
		}
	}
	return out
}

// optionRow is a row of the options table: "  key=<value>  what it is".
var optionRow = regexp.MustCompile(`(?m)^  ([a-z_]+)=\S+ {2,}\S`)

// commandLine is a line that shows a command to type.
var commandLine = regexp.MustCompile(`(?m)^\s+(\S+ \| )?polyctl `)

// CheckLogin holds the login help of a provider to "Writing help": its
// sections, its width and length, its words, and an options table that
// lists the keys of LoginOptions, no more and no less; and its LoginExample
// to the rules of an Example. hidden are keys the
// login accepts for compatibility, which help does not mention.
func CheckLogin(t *testing.T, p platform.Provider, hidden ...string) {
	t.Helper()
	help := p.LoginHelp()
	for _, problem := range append(Lines("LoginHelp", help), Wording("LoginHelp", help)...) {
		t.Error(problem)
	}
	if help != strings.TrimSpace(help) {
		t.Error("LoginHelp: starts or ends with white space")
	}
	if n := strings.Count(help, "\n") + 1; n > loginLinesMax {
		t.Errorf("LoginHelp: %d lines, more than %d: move detail to docs/accounts.md", n, loginLinesMax)
	}
	at := -1
	for _, heading := range []string{"Methods:", "Options (--set key=value):", "In scripts:"} {
		i := strings.Index("\n"+help+"\n", "\n"+heading+"\n")
		switch {
		case i < 0:
			t.Errorf("LoginHelp: no section %q", heading)
		case i < at:
			t.Errorf("LoginHelp: the section %q is out of order", heading)
		}
		at = max(at, i)
	}
	skip := map[string]bool{}
	for _, k := range hidden {
		skip[k] = true
	}
	valid := map[string]bool{}
	for _, k := range p.LoginOptions() {
		valid[k] = true
		listed := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(k) + `=\S+ {2,}\S`).MatchString(help)
		switch {
		case skip[k] && listed:
			t.Errorf("LoginHelp: lists the hidden option %q", k)
		case !skip[k] && !listed:
			t.Errorf("LoginHelp: the options table has no row for %q", k)
		}
	}
	for _, m := range optionRow.FindAllStringSubmatch(help, -1) {
		if !valid[m[1]] {
			t.Errorf("LoginHelp: the options table lists %q, which is not a login option", m[1])
		}
	}
	// The examples are in LoginExample, not in the help: the login on a
	// terminal first, each command under a comment.
	if commandLine.MatchString(help) {
		t.Error("LoginHelp: shows a command line; examples go in LoginExample")
	}
	example := p.LoginExample()
	for _, problem := range append(Lines("LoginExample", example), Wording("LoginExample", example)...) {
		t.Error(problem)
	}
	first, commands, comment := "", 0, false
	for _, line := range strings.Split(example, "\n") {
		text := strings.TrimSpace(line)
		switch {
		case line != "" && !strings.HasPrefix(line, "  "):
			t.Errorf("LoginExample: a line is not indented two spaces: %q", line)
		case strings.HasPrefix(text, "#"):
			comment = true
		case strings.HasPrefix(text, "polyctl auth login "+string(p.ID())) || strings.Contains(text, "| polyctl auth login "+string(p.ID())):
			if commands++; first == "" {
				first = text
			}
			if !comment {
				t.Errorf("LoginExample: no comment above %q", text)
			}
			comment = false
		}
	}
	if commands < 2 || commands > 5 {
		t.Errorf("LoginExample: %d command lines, want 2 to 5", commands)
	}
	if first != "polyctl auth login "+string(p.ID()) {
		t.Errorf("LoginExample: the first example is %q, want the login on a terminal", first)
	}
	summary := p.LoginSummary()
	if summary == "" || utf8.RuneCountInString(summary) > summaryMax || strings.HasSuffix(summary, ".") || strings.Contains(summary, "\n") {
		t.Errorf("LoginSummary: one line of at most %d characters without a final period: %q", summaryMax, summary)
	}
}
