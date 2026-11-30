package app

import (
	"fmt"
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
	// verification is the error; the identity may still say what it can
	// (the key id). It is called in the interactive flow only, once.
	Identify func() (identity string, err error)
}

// AskEnvCredentials decides whether a login uses the credentials found in
// the environment.
//
// The non-interactive flow uses them, as it always did: it says so on
// stderr, naming the variables, and returns UseEnvCredentials. Scripts
// that export them keep working.
//
// The interactive flow never uses them without asking: the person may mean
// another account than the one they belong to. It asks with one list whose
// first option uses them, says which they are (what they belong to, or
// that they are not valid, never a secret) and is never the default;
// others follow it. def is the value of the option the login takes without
// the variables (the first of others when it is empty), so that Enter never
// logs in to their account silently. It returns the value chosen; leaving
// the question is prompt.ErrAborted, which ends the command with exit code
// 0.
func AskEnvCredentials(in platform.LoginInput, io *prompt.IO, env EnvCredentials, others []prompt.Option, def string) (string, error) {
	if !in.Interactive {
		fmt.Fprintf(io.Err, "using the %s from %s\n", env.What, strings.Join(env.Vars, " / "))
		return UseEnvCredentials, nil
	}
	var facts []string
	if env.Identify != nil {
		identity, err := env.Identify()
		if identity = strings.TrimSpace(identity); identity != "" {
			facts = append(facts, identity)
		}
		if err != nil {
			facts = append(facts, "not valid: "+shortReason(err))
		}
	}
	label := fmt.Sprintf("Use the %s from %s", env.What, env.Vars[0])
	if len(facts) > 0 {
		label += " (" + strings.Join(facts, ", ") + ")"
	}
	opts := append([]prompt.Option{{Label: label, Value: UseEnvCredentials}}, others...)
	if def == "" || def == UseEnvCredentials {
		def = others[0].Value
	}
	return in.Select(io, fmt.Sprintf("%s is set. Log in with", env.Vars[0]), opts, def)
}

// maxReason is the length an error is cut to in an option.
const maxReason = 80

// shortReason is the first line of err, cut to maxReason characters.
func shortReason(err error) string {
	s, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxReason {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:maxReason-3])) + "..."
}
