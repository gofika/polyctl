package app_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// A new password comes from a file, from stdin or from a variable; it is
// taken as it is but for the end of its line, and never shows in a message.
func TestPasswordFlags(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("NEW_PW", "from-the-variable")
	t.Setenv("SHORT_PW", "tiny")
	for _, c := range []struct {
		name, stdin string
		args        []string
		want, err   string
	}{
		{"file", "", []string{"--password-file", file("ok", "correct horse\n")}, "correct horse", ""},
		{"file of Windows", "", []string{"--password-file", file("crlf", "correct horse\r\n")}, "correct horse", ""},
		{"stdin", "battery staple\nnext line\n", []string{"--password-stdin"}, "battery staple", ""},
		{"variable", "", []string{"--password-env", "NEW_PW"}, "from-the-variable", ""},
		{"no file", "", []string{"--password-file", filepath.Join(dir, "none")}, "", "--password-file: open "},
		{"empty file", "", []string{"--password-file", file("empty", "\n")}, "", "is empty"},
		{"two lines", "", []string{"--password-file", file("two", "correct\nhorse\n")}, "", "more than one line"},
		{"short", "", []string{"--password-env", "SHORT_PW"}, "", "at least 8 characters"},
		{"space at the end", "battery staple \n", []string{"--password-stdin"}, "", "starts or ends with a space"},
		{"empty stdin", "", []string{"--password-stdin"}, "", "found no password of the user on stdin"},
		{"unset variable", "", []string{"--password-env", "NO_SUCH_PW"}, "", "not set or empty"},
		{"two flags", "", []string{"--password-stdin", "--password-env", "NEW_PW"}, "", "contradict each other"},
		{"none", "", nil, "", "the password of the user is required: pass --password-file <path>, --password-stdin or --password-env <VAR>"},
	} {
		var out bytes.Buffer
		rt := app.New(app.Flags{NonInteractive: true}, strings.NewReader(c.stdin), &out, &out)
		p := app.PasswordFlags{Name: "password", What: "password of the user", Min: 8}
		f := pflag.NewFlagSet("t", pflag.ContinueOnError)
		p.AddFlags(f)
		if err := f.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		if p.Given() != (len(c.args) > 0) {
			t.Errorf("%s: Given = %v", c.name, p.Given())
		}
		got, err := p.Read(t.Context(), rt)
		switch {
		case c.err == "" && (err != nil || got != c.want):
			t.Errorf("%s = %q, %v", c.name, got, err)
		case c.err != "" && (!errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s = %v, want %q", c.name, err, c.err)
		}
		if err != nil {
			for _, secret := range []string{"tiny", "horse", "staple", "from-the-variable"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s: the message shows the password: %v", c.name, err)
				}
			}
		}
		if out.Len() != 0 {
			t.Errorf("%s printed %q", c.name, out.String())
		}
	}
}

// On a terminal it is typed twice, until both are the same.
func TestPasswordIsTypedTwice(t *testing.T) {
	var out bytes.Buffer
	rt := app.New(app.Flags{}, strings.NewReader("short\ncorrect horse\ncorrect hrose\ncorrect horse\ncorrect horse\n"), &out, &out)
	rt.Picker = prompttest.New(t)
	p := app.PasswordFlags{Name: "password", What: "password of the user", Min: 8}
	got, err := p.Read(t.Context(), rt)
	if err != nil || got != "correct horse" {
		t.Fatalf("typed = %q, %v", got, err)
	}
	for _, want := range []string{"Password of the user (at least 8 characters)", "Password of the user again", "must have at least 8 characters", "the passwords differ; type them again"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "horse") {
		t.Errorf("the password shows: %s", out.String())
	}
}

// An error that quotes the password loses it, in the ways a request writes
// it too, and stays the error it is.
func TestHidePassword(t *testing.T) {
	const pw = `a"b c&d`
	base := errors.New("refused")
	for _, quoted := range []string{pw, `a\"b c&d`, `a\"b c\u0026d`, "a%22b+c%26d", "a%22b%20c&d"} {
		err := app.HidePassword(fmt.Errorf("%w: password=%s!", base, quoted), pw)
		if err.Error() != "refused: password=********!" || !errors.Is(err, base) {
			t.Errorf("%s: %v", quoted, err)
		}
	}
	if err := app.HidePassword(base, pw); err != base {
		t.Errorf("without the password: %v", err)
	}
	if err := app.HidePassword(base, ""); err != base {
		t.Errorf("no password: %v", err)
	}
	if err := app.HidePassword(nil, pw); err != nil {
		t.Errorf("no error: %v", err)
	}
}
