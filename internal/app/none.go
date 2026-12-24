package app

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// None is how a query (a command that only reads: get, list, which) ends
// when what it was asked about is not there. That is an answer and not a
// failure: the command prints an empty answer on stdout and the reason as a
// note on stderr, and exits 0. Exit codes other than 0 are for queries that
// could not be carried out.
// A command that prints its empty answer itself returns one; AnswerNone
// prints it for the others.
type None struct {
	// Err says what is not there, and where it was looked for.
	Err error
}

func (e *None) Error() string { return e.Err.Error() }
func (e *None) Unwrap() error { return e.Err }

// IsNone reports whether err says that what a query asked about is not
// there, after every place it can be in was looked at. An error that names a
// profile, an account or a project that is not there, or an account that
// could not be read (platform.Unanswered), an inventory that was never
// synced, or that --profile / --platform select no account to look into,
// does not say that.
func IsNone(err error) bool {
	if !errors.Is(err, platform.ErrNotFound) && !errors.Is(err, ErrDomainUnknown) {
		return false
	}
	var amb *AmbiguousError
	var partial *platform.PartialError
	if errors.As(err, &amb) || errors.As(err, &partial) {
		return false
	}
	for _, other := range []error{platform.ErrUnanswered, inventory.ErrNeverSynced, platform.ErrUnauthorized, platform.ErrForbidden,
		platform.ErrAmbiguous, platform.ErrNotSupported, ErrNoAccount, ErrOffline, ErrUsage, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, other) {
			return false
		}
	}
	return true
}

// EmptyAnswer sets what the query cmd prints as json and yaml when what it
// was asked about is not there, for a command whose answer is an object with
// a list in it: the same object with an empty list, so that a script reads
// both alike. args are the arguments of the command.
func (rt *Runtime) EmptyAnswer(cmd *cobra.Command, answer func(args []string) any) {
	if rt == nil {
		return // a tree built for its help only
	}
	if rt.emptyAnswers == nil {
		rt.emptyAnswers = map[*cobra.Command]func([]string) any{}
	}
	rt.emptyAnswers[cmd] = answer
}

// AnswerNone turns the error of the query cmd into its outcome: a None when
// err says that what it was asked about is not there (IsNone), else err as
// it is. As json and yaml the empty answer is the one of EmptyAnswer, else
// [] for a command that lists and null for one that shows a single thing;
// a table has no rows to print.
func (rt *Runtime) AnswerNone(cmd *cobra.Command, args []string, lists bool, err error) error {
	var none *None
	if errors.As(err, &none) || !IsNone(err) {
		return err
	}
	if f := rt.Format(); f == output.JSON || f == output.YAML {
		var v any
		if answer := rt.emptyAnswers[cmd]; answer != nil {
			v = answer(args)
		} else if lists {
			v = []any{}
		}
		if perr := output.Render(rt.Stdout, rt.Stderr, f, "", v, nil); perr != nil {
			return perr
		}
	}
	return &None{Err: err}
}
