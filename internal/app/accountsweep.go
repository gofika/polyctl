package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A login whose credentials reach several accounts (the AWS accounts of
// the shared AWS files, the Alibaba Cloud accounts of the aliyun CLI
// config) reads every enabled account in its lists and lookups, finds the
// account that holds what a command names, and asks where something new
// goes. The helpers below are the common part of those walks: an
// AccountScope says which accounts a call reads and how to open the client
// of one.

// AccountConcurrency bounds the accounts read at the same time.
const AccountConcurrency = 4

// AccountScope is the accounts one call of a login reads, C being the
// client of one account.
type AccountScope[C any] struct {
	// Label names the login: "aws/prod".
	Label string
	// Flag is the flag that names an account, with what it takes:
	// "--account <aws-profile|account-id>".
	Flag string
	// Accounts are the accounts read: the enabled ones, or the one the
	// client is bound to.
	Accounts []platform.ReachAccount
	// Open returns the client of account id.
	Open func(ctx context.Context, id string) (C, error)
	// Who names the account of a client in candidates: the profile used
	// for it and its id.
	Who func(c C) (profile, id string)
	// Warn prints a warning (stderr).
	Warn func(format string, args ...any)
}

// IDs are the ids of the accounts of the scope.
func (s AccountScope[C]) IDs() []string {
	out := make([]string, 0, len(s.Accounts))
	for _, a := range s.Accounts {
		out = append(out, a.ID)
	}
	return out
}

// name names account id as a message does: "prod (123456789012)", its
// profile with the id.
func (s AccountScope[C]) name(id string) string {
	for _, a := range s.Accounts {
		if a.ID == id {
			return platform.Owner{ID: id, Name: a.Profile}.Full()
		}
	}
	return id
}

// SweepAccounts is a list read live: it runs fn with the client of every
// account of s, several at a time, and returns their rows in the order of
// the accounts. An account that fails is told in a warning and left out;
// the sweep fails when every account failed. fn runs on several
// goroutines: it returns what it found and leaves printing to its caller.
func SweepAccounts[T, C any](ctx context.Context, s AccountScope[C], fn func(ctx context.Context, c C) ([]T, error)) ([]T, error) {
	out, _, err := sweepAccounts(ctx, s, fn)
	return out, err
}

// sweepAccounts is SweepAccounts that also returns the error of the first
// account that failed while others answered (nil when none failed).
func sweepAccounts[T, C any](ctx context.Context, s AccountScope[C], fn func(ctx context.Context, c C) ([]T, error)) ([]T, error, error) {
	if len(s.Accounts) == 1 {
		c, err := s.Open(ctx, s.Accounts[0].ID)
		if err != nil {
			return nil, nil, err
		}
		out, err := fn(ctx, c)
		return out, nil, err
	}
	results := platform.RunEach(ctx, s.IDs(), AccountConcurrency, func(ctx context.Context, id string) ([]T, error) {
		c, err := s.Open(ctx, id)
		if err != nil {
			return nil, err
		}
		return fn(ctx, c)
	})
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var out []T
	var first error
	failed := 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			if first == nil {
				first = fmt.Errorf("account %s: %w", s.name(r.Scope), r.Err)
			}
			if s.Warn != nil {
				s.Warn("warning: %s, account %s: %v", s.Label, s.name(r.Scope), r.Err)
			}
			continue
		}
		out = append(out, r.Res...)
	}
	if failed == len(results) && first != nil {
		return nil, nil, first
	}
	return out, first, nil
}

// SyncAccounts runs fn with the client of every account of s and returns
// the rows of all of them, for the inventory (platform.SyncTrees): an
// account that fails keeps the rows stored for it, a part of an account
// that fails the rows of that part, and when every account fails nothing
// is replaced. hint wraps the error of an account that failed as a whole,
// to say how to stop asking it. empty is the error when there is no
// account.
func SyncAccounts[C any](ctx context.Context, s AccountScope[C], empty error, hint func(id string, err error) error, fn func(ctx context.Context, c C) ([]platform.Resource, error)) ([]platform.Resource, error) {
	if len(s.Accounts) == 0 {
		return nil, empty
	}
	return platform.SyncTrees(ctx, s.IDs(), platform.TreeSync{
		What: "account", Noun: "account or region", Concurrency: AccountConcurrency, Hint: hint,
	}, func(ctx context.Context, id string) ([]platform.Resource, error) {
		c, err := s.Open(ctx, id)
		if err != nil {
			return nil, err
		}
		return fn(ctx, c)
	})
}

// NewAccount tells the account something new is created in (what: "the
// new instance"), ChoosePlace over the accounts of s: the only one without
// a question, else the one chosen from a list on a terminal; several in
// scripts are exit code 5 naming the flag. An account is named by the
// profile used for it. empty is the error when there is none.
func NewAccount[C any](ctx context.Context, rt *Runtime, s AccountScope[C], what string, empty error) (C, error) {
	var zero C
	places := make([]Place, 0, len(s.Accounts))
	for _, a := range s.Accounts {
		places = append(places, Place{ID: a.ID, Name: a.Profile})
	}
	p, err := rt.ChoosePlace(PlaceChoice{Noun: "account", Login: s.Label, Flag: s.Flag, For: what, Places: places, Empty: empty})
	if err != nil {
		return zero, err
	}
	return s.Open(ctx, p.ID)
}

// FindAccount returns the client of the account of s that holds what (a
// kind: "key pair") named ref, which exists tells: the account itself when
// s has one, else every account is asked, several at a time. One holder is
// used, several are ambiguous (a pick on a terminal, exit code 5 in
// scripts, naming the flag), none is not found (exit code 4). When none
// holds it and an account could not be asked, whether it exists is not
// known: that account's error is returned, not "not found".
func FindAccount[C any](ctx context.Context, rt *Runtime, s AccountScope[C], what, ref string, exists func(ctx context.Context, c C) (bool, error)) (C, error) {
	c, failed, err := findHolder(ctx, rt, s, what, ref, exists)
	if errors.Is(err, platform.ErrNotFound) && failed != nil {
		return c, cannotTell(failed, what, ref)
	}
	return c, err
}

// cannotTell is the error of a lookup of what named ref that found nothing
// while an account failed with failed.
func cannotTell(failed error, what, ref string) error {
	return platform.Unanswered(fmt.Errorf("%w; cannot tell whether %s %q exists", failed, what, ref))
}

// findHolder is FindAccount that also returns, when nothing was found, the
// error of the first account that could not be asked (nil when every
// account answered).
func findHolder[C any](ctx context.Context, rt *Runtime, s AccountScope[C], what, ref string, exists func(ctx context.Context, c C) (bool, error)) (C, error, error) {
	var zero C
	if len(s.Accounts) == 1 {
		c, err := s.Open(ctx, s.Accounts[0].ID)
		return c, nil, err
	}
	found, failed, err := sweepAccounts(ctx, s, func(ctx context.Context, c C) ([]C, error) {
		if ok, err := exists(ctx, c); err != nil || !ok {
			return nil, err
		}
		return []C{c}, nil
	})
	if err != nil {
		return zero, nil, err
	}
	switch len(found) {
	case 0:
		return zero, failed, fmt.Errorf("%w: %s %q in the enabled accounts of %s (%s)", platform.ErrNotFound, what, ref, s.Label, AccountNames(s.IDs()))
	case 1:
		return found[0], nil, nil
	}
	cands := make([]string, 0, len(found))
	for _, f := range found {
		profile, id := s.Who(f)
		cands = append(cands, s.Label+", account "+platform.Owner{ID: id, Name: profile}.Full())
	}
	amb := &AmbiguousError{What: fmt.Sprintf("%s %q", what, ref), Candidates: cands, Hint: "pass " + s.Flag + " to choose"}
	c, err := OneOf(rt, amb, found, func(f C) string {
		profile, id := s.Who(f)
		return prompt.Cells(ref, "account "+profile, id, s.Label)
	})
	return c, nil, err
}

// EnsureAccount is the account of an ensure: the account of s that holds
// what named ref (FindAccount), else, for something that does not exist
// yet, the account a create goes to (NewAccount). When an account could
// not be asked and no other holds ref, whether ref exists is not known:
// that account's error is returned, and nothing is created. No account
// is empty.
func EnsureAccount[C any](ctx context.Context, rt *Runtime, s AccountScope[C], what, ref string, empty error, exists func(ctx context.Context, c C) (bool, error)) (C, error) {
	var zero C
	if len(s.Accounts) == 0 {
		return zero, empty
	}
	c, failed, err := findHolder(ctx, rt, s, what, ref, exists)
	if errors.Is(err, platform.ErrNotFound) && len(s.Accounts) > 1 {
		if failed != nil {
			return zero, cannotTell(failed, what, ref)
		}
		return NewAccount(ctx, rt, s, "the new "+what, empty)
	}
	return c, err
}

// AnyAccountHolds reports whether an account of s holds what exists
// tells, asking every account, several at a time: the live lookup of one
// profile in Runtime.ProfileFinding. When none holds it and an account
// could not be asked, whether it exists is not known: that account's
// error is returned, so that the profile is not taken for one that does
// not hold it (and an ensure does not go on to create it).
func AnyAccountHolds[C any](ctx context.Context, s AccountScope[C], exists func(ctx context.Context, c C) (bool, error)) (bool, error) {
	found, failed, err := sweepAccounts(ctx, s, func(ctx context.Context, c C) ([]bool, error) {
		if ok, err := exists(ctx, c); err != nil || !ok {
			return nil, err
		}
		return []bool{true}, nil
	})
	switch {
	case err != nil:
		return false, err
	case len(found) > 0:
		return true, nil
	}
	return false, failed
}

// AccountNames abbreviates a list of accounts for a message: "a, b, c", or
// "7 accounts" beyond three.
func AccountNames(ids []string) string {
	if len(ids) > 3 {
		return fmt.Sprintf("%d accounts", len(ids))
	}
	return strings.Join(ids, ", ")
}
