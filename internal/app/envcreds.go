package app

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// UseEnvCredentials is the value AskEnvCredentials returns when the login
// goes on with the credentials found in the environment.
const UseEnvCredentials = "\x00env"

// EnvCredentials describes credentials a login found in the environment
// (CLOUDFLARE_API_TOKEN, AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, ...),
// for AskEnvCredentials.
type EnvCredentials struct {
	// What names the credentials: "API token", "access key".
	What string
	// Vars are the variables they come from, the one that tells them
	// apart first (the key id rather than the secret).
	Vars []string
	// Identify verifies them and says what they belong to, without any
	// secret: "account Acme", "AKIA..., account 123456789012". A failed
	// verification is the error, worded as the failure of the login (it
	// ends the login when the person chooses the credentials all the
	// same); the identity may still say what it can (the key id). It is
	// called on a terminal only, once.
	Identify func() (identity string, err error)
	// Reason says in a few words why the verification failed, for the
	// question: the platform's message or error code rather than the
	// request that carried it. Without it, or when it returns "", the
	// platform's error code is used, then the cause of a transport error,
	// then the first line of the error.
	Reason func(err error) string
	// Note says what a login with them covers ("every account the token
	// sees"), shown beside the option that uses them as the other options
	// show theirs (prompt.Cells). Without it the option is shown alone.
	Note string
}

// AskEnvCredentials decides whether a login uses the credentials found in
// the environment.
//
// In scripts it uses them: it says so on stderr, naming the variables, and
// returns UseEnvCredentials.
//
// On a terminal it never uses them without asking: the person may mean
// another account than the one they belong to. It verifies them once and
// asks with one list. The title, which wraps on a narrow terminal, names
// the variable and says what the credentials belong to, that the platform
// refused them ("not valid") or that they could not be verified (no
// answer from the platform, an error of the platform); it never shows a
// secret. The options are short, so that none is cut: the first one uses
// the credentials and is never the default, others follow it. def is the
// value of the option the login takes without the variables (the first of
// others when it is empty), so that Enter never logs in to their account
// silently.
//
// It returns the value chosen. Choosing the credentials after their
// verification failed is that failure, the error of Identify: they are not
// verified a second time. A verification that was cancelled or timed out
// is returned without asking. Leaving the question is prompt.ErrAborted,
// which ends the command with exit code 0.
func AskEnvCredentials(in platform.LoginInput, io *prompt.IO, env EnvCredentials, others []prompt.Option, def string) (string, error) {
	if !in.Interactive {
		fmt.Fprintf(io.Err, "using the %s from %s\n", env.What, strings.Join(env.Vars, " / "))
		return UseEnvCredentials, nil
	}
	var identity string
	var identifyErr error
	if env.Identify != nil {
		identity, identifyErr = env.Identify()
		if errors.Is(identifyErr, context.Canceled) || errors.Is(identifyErr, context.DeadlineExceeded) {
			return "", identifyErr
		}
	}
	title := env.Vars[0] + " is set"
	if identity = strings.TrimSpace(identity); identity != "" {
		title += " (" + identity + ")"
	}
	switch {
	case identifyErr == nil:
		title += "."
	case errors.Is(identifyErr, platform.ErrUnauthorized):
		title += fmt.Sprintf(", but the %s is not valid: %s.", env.What, env.reason(identifyErr))
	default:
		title += fmt.Sprintf(", but the %s could not be verified: %s.", env.What, env.reason(identifyErr))
	}
	title += " How do you want to log in?"
	opts := append([]prompt.Option{{Label: prompt.Cells(fmt.Sprintf("Use the %s from %s", env.What, env.Vars[0]), env.Note), Value: UseEnvCredentials}}, others...)
	if def == "" || def == UseEnvCredentials {
		def = others[0].Value
	}
	v, err := in.Select(io, title, opts, def)
	if err != nil {
		return "", err
	}
	if v == UseEnvCredentials && identifyErr != nil {
		return "", identifyErr
	}
	return v, nil
}

// reason says in a few words why the verification failed with err.
func (env EnvCredentials) reason(err error) string {
	if env.Reason != nil {
		if r := strings.TrimSpace(env.Reason(err)); r != "" {
			return shortReason(r)
		}
	}
	if code := platform.ErrorCode(err); code != "" {
		return shortReason(code)
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return shortReason(ue.Err.Error())
	}
	return shortReason(strings.TrimPrefix(err.Error(), platform.ErrUnauthorized.Error()+": "))
}

// maxReason is the length a reason is cut to in the question.
const maxReason = 80

// shortReason is the first line of s, without a final period, cut to
// maxReason characters.
func shortReason(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	s = strings.TrimRight(strings.TrimSpace(s), ".")
	if utf8.RuneCountInString(s) <= maxReason {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:maxReason-3])) + "..."
}
