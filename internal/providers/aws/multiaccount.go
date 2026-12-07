package aws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// accountConcurrency bounds the accounts read at the same time.
const accountConcurrency = 4

// notef prints a note (stderr). Tests replace it to capture the output.
var notef = func(format string, args ...any) {
	fmt.Fprintln(os.Stderr, output.Clean(fmt.Sprintf(format, args...)))
}

// multi reports whether the lists and lookups of the client cover several
// accounts: a client of a profile login that is not bound to one account.
func (c *client) multi() bool {
	return c.cov != nil && c.cov.src.multi() && !c.pinned
}

// label names the login of the client: "aws/<profile>".
func (c *client) label() string {
	if c.cov == nil || c.cov.profile == "" {
		return string(platform.AWS)
	}
	return string(platform.AWS) + "/" + c.cov.profile
}

// enabledAccounts are the accounts the syncs, lists and lookups of the
// login cover, the default account first and the others by id: every
// account a profile of the shared files reaches but the disabled ones. For
// a login of one account (sso, keys) it is that account. The profiles whose
// account is not known are left out, with a note once per run.
func (c *client) enabledAccounts(ctx context.Context) ([]awsAccount, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.cov == nil || !c.cov.src.multi() {
		return []awsAccount{{id: c.ownerAccount(ctx), profile: c.awsProfile, profiles: []string{c.awsProfile}, region: c.region}}, nil
	}
	all, _, err := c.cov.resolve(ctx, false, true)
	if err != nil {
		return nil, err
	}
	if unknown := c.cov.takeNote(); len(unknown) > 0 {
		notef("%s", unknownNote(c.label(), unknown))
	}
	var out []awsAccount
	for _, a := range all {
		if a.profile == c.cov.def || !c.cov.isDisabled(a.id) {
			out = append(out, a)
		}
	}
	if !slices.ContainsFunc(out, func(a awsAccount) bool { return a.profile == c.cov.def }) {
		// The default profile was never checked: its account is the one
		// its credentials say, asked here.
		if id := c.ownerAccount(ctx); id != "" && !slices.ContainsFunc(out, func(a awsAccount) bool { return a.id == id }) {
			out = append([]awsAccount{{id: id, profile: c.cov.def, profiles: []string{c.cov.def}, region: c.region}}, out...)
		}
	}
	return out, nil
}

// sweep are the accounts a list or lookup of the client reads: its own
// account for a client bound to one, the enabled accounts otherwise.
func (c *client) sweep(ctx context.Context) ([]awsAccount, error) {
	if !c.multi() {
		return []awsAccount{{id: c.ownerAccount(ctx), profile: c.awsProfile, profiles: []string{c.awsProfile}, region: c.region}}, nil
	}
	return c.enabledAccounts(ctx)
}

// defaultClient is the client of the default account of the login.
func (c *client) defaultClient() *client {
	if c.cov != nil && c.cov.defClient != nil {
		return c.cov.defClient
	}
	return c
}

// inAccount returns the client of account id of the login, bound to it:
// its lists and lookups read that account alone. The default account is
// worked in with the credentials of the default profile; another account
// with those of the profile used for it (accountsOf), or, when they are
// refused, of the next profile that reaches it. An id the login does not
// reach is not found. A client bound to account id already (the one of
// --account, which may use another profile of the account) is returned as
// it is.
func (c *client) inAccount(ctx context.Context, id string) (*client, error) {
	if c.pinned && id != "" && id == c.account {
		return c, nil
	}
	if id == "" || c.cov == nil || !c.cov.src.multi() {
		if id != "" && c.cov != nil {
			if own := c.ownerAccount(ctx); own != "" && own != id {
				return nil, fmt.Errorf("%w: AWS account %s is not the account of %s (%s)", platform.ErrNotFound, id, c.label(), own)
			}
		}
		return c.bound(), nil
	}
	cov := c.cov
	cov.mu.Lock()
	if cached := cov.clients[id]; cached != nil {
		cov.mu.Unlock()
		return cached, nil
	}
	cov.mu.Unlock()
	if _, _, err := cov.resolve(ctx, false, true); err != nil {
		return nil, err
	}
	a, ok := cov.account(id)
	def := c.defaultClient()
	var out *client
	switch {
	case ok && a.profile == cov.def, !ok && def.ownerAccount(ctx) == id:
		cp := *def
		cp.account, cp.pinned = id, true
		out = &cp
	case !ok:
		return nil, fmt.Errorf("%w: no AWS profile of %s reaches account %s (polyctl aws account list shows the accounts)", platform.ErrNotFound, c.label(), id)
	default:
		var err error
		if out, err = cov.open(ctx, a); err != nil {
			return nil, err
		}
	}
	cov.mu.Lock()
	defer cov.mu.Unlock()
	if cov.clients == nil {
		cov.clients = map[string]*client{}
	}
	if cached := cov.clients[id]; cached != nil {
		return cached, nil
	}
	cov.clients[id] = out
	return out, nil
}

// open makes the client of account a with the credentials of its profile,
// or of the next profile of the account when they are refused.
func (cov *coverage) open(ctx context.Context, a awsAccount) (*client, error) {
	rs, err := cov.src.reaches(ctx)
	if err != nil {
		return nil, err
	}
	var first error
	for _, name := range a.profiles {
		i := slices.IndexFunc(rs, func(r reach) bool { return r.name == name })
		if i < 0 {
			continue
		}
		cfg, err := rs[i].load(ctx)
		if err == nil && cfg.Credentials != nil {
			_, err = cfg.Credentials.Retrieve(ctx)
			err = mapErr(err)
		}
		if err != nil {
			if first == nil {
				first = fmt.Errorf("AWS profile %s: %w", name, err)
			}
			if errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			return nil, first
		}
		region := cfg.Region
		if cov.region != "" {
			region = cov.region
		}
		out := newClient(cfg, regionOrDefault(region))
		out.account, out.awsProfile, out.cov, out.pinned = a.id, name, cov, true
		return out, nil
	}
	if first == nil {
		first = fmt.Errorf("%w: no AWS profile of the shared files reaches account %s any more", platform.ErrNotFound, a.id)
	}
	return nil, first
}

// bound returns the client bound to its own account.
func (c *client) bound() *client {
	if c.pinned {
		return c
	}
	cp := *c
	cp.pinned = true
	return &cp
}

// cacheable reports whether what was read with the client may be written
// to the inventory: not for a disabled account (the client of --account),
// which the syncs do not cover, so nothing would refresh its rows.
func (c *client) cacheable(ctx context.Context) bool {
	return c.cov == nil || !c.cov.isDisabled(c.ownerAccount(ctx))
}

// accountIDs are the ids of accounts.
func accountIDs(accounts []awsAccount) []string {
	out := make([]string, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, a.id)
	}
	return out
}

// eachAccount runs fn with the client of every account the client covers
// (sweep) and returns the rows of all of them, for the inventory
// (platform.SyncTrees): an account that fails keeps the rows stored for
// it, a region of an account that fails the rows of that region, and when
// every account fails nothing is replaced.
func (c *client) eachAccount(ctx context.Context, fn func(ctx context.Context, ac *client) ([]platform.Resource, error)) ([]platform.Resource, error) {
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("%w: no AWS profile of %s reaches an account", platform.ErrUnauthorized, c.label())
	}
	return platform.SyncTrees(ctx, accountIDs(accounts), platform.TreeSync{
		What: "account", Noun: "account or region", Concurrency: accountConcurrency,
		Hint: func(id string, err error) error {
			return fmt.Errorf("%w (if the account is not to be used any more: polyctl aws account disable %s%s)", err, id, profileFlagOf(c))
		},
	}, func(ctx context.Context, id string) ([]platform.Resource, error) {
		ac, err := c.inAccount(ctx, id)
		if err != nil {
			return nil, err
		}
		return fn(ctx, ac)
	})
}

// sweepAccounts is a list read live: it runs fn with the client of every
// account c covers (sweep), several at a time, and returns their rows in
// the order of the accounts. An account that fails is told in a warning
// and left out; the sweep fails when every account failed. fn runs on
// several goroutines: it returns what it found and leaves printing to its
// caller.
func sweepAccounts[T any](ctx context.Context, c *client, fn func(ctx context.Context, ac *client) ([]T, error)) ([]T, error) {
	accounts, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 1 {
		ac, err := c.inAccount(ctx, accounts[0].id)
		if err != nil {
			return nil, err
		}
		return fn(ctx, ac)
	}
	results := platform.RunEach(ctx, accountIDs(accounts), accountConcurrency, func(ctx context.Context, id string) ([]T, error) {
		ac, err := c.inAccount(ctx, id)
		if err != nil {
			return nil, err
		}
		return fn(ctx, ac)
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []T
	var first error
	failed := 0
	for _, r := range results {
		if r.Err != nil {
			failed++
			if first == nil {
				first = fmt.Errorf("account %s: %w", r.Scope, r.Err)
			}
			notef("warning: %s: account %s: %v", c.label(), r.Scope, r.Err)
			continue
		}
		out = append(out, r.Res...)
	}
	if failed == len(results) && first != nil {
		return nil, first
	}
	return out, nil
}

// profileFlagOf is " --profile <name>" for the login of the client, so that
// a command a hint names reaches the login the hint is about.
func profileFlagOf(c *client) string {
	if c.cov == nil || c.cov.profile == "" {
		return ""
	}
	return " --profile " + c.cov.profile
}

// accountNames abbreviates a list of accounts for a message: "a, b, c", or
// "7 accounts" beyond three.
func accountNames(ids []string) string {
	if len(ids) > 3 {
		return fmt.Sprintf("%d accounts", len(ids))
	}
	return strings.Join(ids, ", ")
}
