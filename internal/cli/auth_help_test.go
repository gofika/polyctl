package cli

import (
	"regexp"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/platform/helptest"
)

// helpBody is the part of a help output above its "Usage:" section.
func helpBody(t *testing.T, out string) string {
	t.Helper()
	body, _, ok := strings.Cut(out, "\nUsage:\n")
	if !ok {
		t.Fatalf("no usage section in:\n%s", out)
	}
	return strings.TrimSpace(body)
}

// auth login --help is the overview: every platform with its ways to log
// in, and where the options of one platform are shown.
func TestAuthLoginHelpIsAnOverview(t *testing.T) {
	_, cfgPath := setup(t, false)
	out, _, err := run(t, cfgPath, "auth", "login", "--help")
	if err != nil {
		t.Fatal(err)
	}
	body := helpBody(t, out)
	for _, p := range platform.Providers() {
		row := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(string(p.ID())) + ` +` + regexp.QuoteMeta(p.LoginSummary()) + `$`)
		if !row.MatchString(body) {
			t.Errorf("the overview has no row for %s with %q:\n%s", p.ID(), p.LoginSummary(), body)
		}
	}
	for _, want := range []string{`Run "polyctl auth login <platform> --help" for the options of a platform.`, "Details: docs/accounts.md#auth-login"} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Options (--set key=value):") {
		t.Errorf("the overview shows the options of a platform:\n%s", body)
	}
	// A word that names no platform shows the overview too.
	other, _, err := run(t, cfgPath, "auth", "login", "nowhere", "--help")
	if err != nil || helpBody(t, other) != body {
		t.Errorf("auth login nowhere --help: %v\n%s", err, other)
	}
}

// auth login <platform> --help shows the login of that platform: the text
// of its provider under a line that says what the command does, and the
// section of docs/accounts.md that holds the detail. An alias of the
// platform and the help command show the same.
func TestAuthLoginHelpOfAPlatform(t *testing.T) {
	_, cfgPath := setup(t, false)
	accounts := readDoc(t, "docs/accounts.md")
	for _, p := range platform.Providers() {
		id := string(p.ID())
		out, _, err := run(t, cfgPath, "auth", "login", id, "--help")
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		body := helpBody(t, out)
		want := "Log in to " + p.DisplayName() + " and add the account to a profile.\n\n" + strings.TrimSpace(p.LoginHelp()) + "\n\nDetails: " + loginDocs[p.ID()]
		if body != want {
			t.Errorf("auth login %s --help:\n%s\nwant:\n%s", id, body, want)
		}
		for _, problem := range helptest.Lines("auth login "+id+" --help", body) {
			t.Error(problem)
		}
		// The usage names the platform, and the examples are its own.
		if !strings.Contains(out, "\nUsage:\n  polyctl auth login "+id+" [flags]\n") {
			t.Errorf("auth login %s --help: the usage does not name the platform:\n%s", id, out)
		}
		if !strings.Contains(out, "\nExamples:\n"+strings.Trim(p.LoginExample(), "\n")+"\n") || strings.Contains(out, "polyctl auth login namecom") != (id == "namecom") {
			t.Errorf("auth login %s --help does not show the examples of the platform alone:\n%s", id, out)
		}
		// The section the last line names exists.
		page, anchor, _ := strings.Cut(loginDocs[p.ID()], "#")
		if page != "docs/accounts.md" || !hasHeading(accounts, anchor) {
			t.Errorf("%s: %q names no section of docs/accounts.md", id, loginDocs[p.ID()])
		}
		viaHelp, _, err := run(t, cfgPath, "help", "auth", "login", id)
		if err != nil || helpBody(t, viaHelp) != body {
			t.Errorf("help auth login %s: %v\n%s", id, err, viaHelp)
		}
	}
	// An alias shows the same help, with the platform's id in the usage.
	alias, _, err := run(t, cfgPath, "auth", "login", "cloudflare", "--help")
	if err != nil || !strings.HasPrefix(alias, "Log in to ") || !strings.Contains(alias, "Details: docs/accounts.md#cloudflare") ||
		!strings.Contains(alias, "\nUsage:\n  polyctl auth login cf [flags]\n") {
		t.Errorf("auth login cloudflare --help: %v\n%s", err, alias)
	}
	// The overview is back afterwards: the platform's text does not stick.
	again, _, err := run(t, cfgPath, "auth", "login", "--help")
	if err != nil || !strings.Contains(again, "\nPlatforms:\n") || !strings.Contains(again, "\nExamples:\n") {
		t.Errorf("auth login --help: %v\n%s", err, again)
	}
}

// hasHeading reports whether a Markdown document has a heading whose
// anchor, as GitHub derives it, is anchor.
func hasHeading(doc, anchor string) bool {
	drop := regexp.MustCompile("[^a-z0-9 -]")
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, "#") {
			continue
		}
		title := strings.ToLower(strings.TrimSpace(strings.TrimLeft(line, "#")))
		if strings.ReplaceAll(drop.ReplaceAllString(title, ""), " ", "-") == anchor {
			return true
		}
	}
	return false
}

// The "Details:" line of every auth command names a section that exists.
func TestAuthHelpDetailsExist(t *testing.T) {
	_, cfgPath := setup(t, false)
	details := regexp.MustCompile(`(?m)^Details: (docs/[a-z/]+\.md)(?:#([a-z0-9-]+))?$`)
	for _, args := range [][]string{{"auth"}, {"auth", "login"}, {"auth", "list"}, {"auth", "status"}, {"auth", "logout"}, {"auth", "rename"}, {"auth", "manage"}} {
		out, _, err := run(t, cfgPath, append(args, "--help")...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		m := details.FindStringSubmatch(helpBody(t, out))
		if m == nil {
			t.Errorf("%v --help has no Details line:\n%s", args, out)
			continue
		}
		if doc := readDoc(t, m[1]); m[2] != "" && !hasHeading(doc, m[2]) {
			t.Errorf("%v --help: %s has no section #%s", args, m[1], m[2])
		}
	}
}
