package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/prompt"
)

// PasswordFlags hand a command a new password. It is never an argument, so
// it stays out of the shell history and the list of processes: it comes
// from a file, from stdin or from an environment variable, or is typed
// twice on a terminal, hidden.
type PasswordFlags struct {
	// Name starts the flags: "password" makes --password-file,
	// --password-stdin and --password-env.
	Name string
	// What names the password in questions and messages: "master password".
	What string
	// Min is the fewest characters it has.
	Min int

	file, env string
	stdin     bool
}

// AddFlags registers the flags.
func (p *PasswordFlags) AddFlags(f *pflag.FlagSet) {
	f.StringVar(&p.file, p.Name+"-file", "", "read the "+p.What+" from this file")
	f.BoolVar(&p.stdin, p.Name+"-stdin", false, "read the "+p.What+" from stdin")
	f.StringVar(&p.env, p.Name+"-env", "", "read the "+p.What+" from this environment variable")
	FlagValue(f, p.Name+"-file", "path")
	FlagValue(f, p.Name+"-env", "VAR")
}

// Given reports whether a flag says where the password is.
func (p *PasswordFlags) Given() bool { return p.file != "" || p.stdin || p.env != "" }

// flags lists the flags: "--password-file <path>, --password-stdin or
// --password-env <VAR>".
func (p *PasswordFlags) flags() string {
	return fmt.Sprintf("--%s-file <path>, --%s-stdin or --%s-env <VAR>", p.Name, p.Name, p.Name)
}

// Read returns the password the flags name. Without one of them it is
// typed on a terminal, and a usage error in scripts.
func (p *PasswordFlags) Read(ctx context.Context, rt *Runtime) (string, error) {
	n := 0
	for _, given := range []bool{p.file != "", p.stdin, p.env != ""} {
		if given {
			n++
		}
	}
	switch {
	case n > 1:
		return "", UsageErrf("%s contradict each other: pass one", strings.Replace(p.flags(), " or ", " and ", 1))
	case n == 0 && !rt.Interactive():
		return "", UsageErrf("the %s is required: pass %s", p.What, p.flags())
	}
	var pw string
	switch {
	case p.file != "":
		data, err := os.ReadFile(p.file)
		if err != nil {
			return "", UsageErrf("--%s-file: %v", p.Name, err)
		}
		pw = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if strings.ContainsAny(pw, "\r\n") {
			return "", UsageErrf("--%s-file %s has more than one line: it is to hold the %s and nothing else", p.Name, p.file, p.What)
		}
		if pw == "" {
			return "", UsageErrf("--%s-file %s is empty", p.Name, p.file)
		}
	case p.env != "":
		if pw = strings.TrimRight(os.Getenv(p.env), "\r\n"); pw == "" {
			return "", UsageErrf("--%s-env %s: the variable is not set or empty", p.Name, p.env)
		}
	case rt.Interactive():
		return p.Ask(ctx, rt)
	default:
		var err error
		pw, err = rt.Prompt().WithContext(ctx).ReadLine()
		switch {
		case errors.Is(err, prompt.ErrStdinTerminal):
			return "", UsageErrf("--%s-stdin needs the %s piped on stdin (stdin is a terminal)", p.Name, p.What)
		case errors.Is(err, prompt.ErrNoValue):
			return "", UsageErrf("--%s-stdin found no %s on stdin", p.Name, p.What)
		case err != nil:
			return "", err
		}
	}
	if err := p.check(pw); err != nil {
		return "", UsageErrf("%v", err)
	}
	return pw, nil
}

func (p *PasswordFlags) check(pw string) error {
	switch {
	case utf8.RuneCountInString(pw) < p.Min:
		return fmt.Errorf("the %s must have at least %d characters", p.What, p.Min)
	case strings.TrimSpace(pw) != pw:
		return fmt.Errorf("the %s starts or ends with a space", p.What)
	}
	return nil
}

// Ask has the password typed on the terminal: hidden, and twice, so that a
// slip is noticed.
func (p *PasswordFlags) Ask(ctx context.Context, rt *Runtime) (string, error) {
	io := rt.Prompt().WithContext(ctx)
	label := strings.ToUpper(p.What[:1]) + p.What[1:]
	first := label
	if p.Min > 1 {
		first += fmt.Sprintf(" (at least %d characters)", p.Min)
	}
	for {
		pw, err := io.RequiredSecret(first)
		if err != nil {
			return "", err
		}
		pw = strings.TrimRight(pw, "\r\n")
		if err := p.check(pw); err != nil {
			rt.Infof("%v", err)
			continue
		}
		again, err := io.RequiredSecret(label + " again")
		if err != nil {
			return "", err
		}
		if strings.TrimRight(again, "\r\n") != pw {
			rt.Infof("the passwords differ; type them again")
			continue
		}
		return pw, nil
	}
}

// HidePassword takes the password pw out of the text of an error, as the
// API of a platform may quote the request it refuses. What the error is
// (errors.Is, errors.As) stays.
func HidePassword(err error, pw string) error {
	if err == nil || pw == "" {
		return err
	}
	text := err.Error()
	quoted, _ := json.Marshal(pw)
	// Longest first: each form may hold a shorter one.
	forms := []string{url.QueryEscape(pw), url.PathEscape(pw), strings.Trim(strconv.Quote(pw), `"`), string(quoted[1 : len(quoted)-1]), pw}
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	hidden := text
	for _, f := range forms {
		hidden = strings.ReplaceAll(hidden, f, "********")
	}
	if hidden == text {
		return err
	}
	return &hiddenError{text: hidden, err: err}
}

// hiddenError is an error with another text.
type hiddenError struct {
	text string
	err  error
}

func (e *hiddenError) Error() string { return e.text }
func (e *hiddenError) Unwrap() error { return e.err }
