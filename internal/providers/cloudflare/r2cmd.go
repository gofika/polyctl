package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// newR2Cmd is `polyctl cloudflare r2`: R2 buckets and the custom domains
// bound to them.
func newR2Cmd(rt *app.Runtime) *cobra.Command {
	var jur string
	cmd := &cobra.Command{
		Use:   "r2",
		Short: "Manage the custom domains of R2 buckets",
		Long: help("r2-custom-domains", `List R2 buckets, and manage the custom domains that serve them. A
custom domain is a hostname of one of your zones, such as
cdn.example.com, that Cloudflare binds to a bucket.`,
			`Start here:
  polyctl cloudflare r2 bucket list                      list your buckets
  polyctl cloudflare r2 domain list <bucket>             list its domains
  polyctl cloudflare r2 domain ensure <bucket> <domain>  bind a domain`,
			`The commands look in every enabled account of every Cloudflare
profile. --profile narrows them to one profile, --account to one
account.`,
			`A bucket name that several accounts hold is asked about on a
terminal. In scripts it is exit code 5: pass --account or --profile.`,
			`A browser login needs the workers-r2.read scope to list, and
workers-r2.write to bind or remove a domain. An API token needs the R2
read/write permission.`),
	}
	addAccountFlag(rt, cmd)
	cmd.PersistentFlags().StringVar(&jur, "jurisdiction", "", "work on the buckets of this R2 jurisdiction: eu|fedramp")
	bucket := &cobra.Command{
		Use:   "bucket",
		Short: "List R2 buckets",
		Long: help("r2-custom-domains", `List the R2 buckets of your Cloudflare accounts. polyctl does not create
or delete buckets, and does not read or write their objects.`),
	}
	bucket.AddCommand(newR2BucketListCmd(rt, &jur))
	domain := &cobra.Command{
		Use:   "domain",
		Short: "Bind custom domains to R2 buckets, and change or unbind them",
		Long: help("r2-custom-domains", `Manage the custom domains of an R2 bucket: the hostnames that serve
its objects.`,
			`Binding a domain makes Cloudflare create a proxied CNAME record for it
in its zone, and unbinding it removes that record. The zone must be in
the account of the bucket.`),
	}
	domain.AddCommand(newR2DomainListCmd(rt, &jur), newR2DomainGetCmd(rt, &jur), newR2DomainAttachCmd(rt, &jur),
		newR2DomainUpdateCmd(rt, &jur), newR2DomainDetachCmd(rt, &jur), newR2DomainEnsureCmd(rt, &jur))
	cmd.AddCommand(bucket, domain)
	return cmd
}

// --- accounts ----------------------------------------------------------------

// r2Acct is an opened Cloudflare account, ready for R2 requests.
type r2Acct struct {
	profile string
	client  *Client
	// api is the client's API scoped to the --jurisdiction.
	api     *api
	account string
	// at is the place: the login and the account.
	at platform.Target
}

// target is the target of a change of a custom domain of a.
func (a *r2Acct) target(zone, domain string) platform.Target {
	t := a.at
	t.Zone, t.Domain = zone, domain
	return t
}

// cand is the account as a candidate of an ambiguous bucket name: the
// account is what chooses, so its id is always said.
func (a *r2Acct) cand() string {
	t := a.at
	t.ShowID = true
	return t.String()
}

// candCells is the candidate as an option of the pick that settles the
// lookup: "cloudflare/work  Acme  account acc1".
func (a *r2Acct) candCells() string {
	return prompt.Cells(a.at.Login(), a.at.AccountName, "account "+a.account)
}

// newR2Acct is the account of a scope's profile, opened as c.
func newR2Acct(ctx context.Context, rt *app.Runtime, c *Client, sc acctScope, account, jurisdiction string) *r2Acct {
	return &r2Acct{profile: sc.profile, client: c.inAccount(account), api: c.api.withJurisdiction(jurisdiction), account: account,
		at: rt.LocateAccount(ctx, platform.Cloudflare, sc.profile, account)}
}

// openR2Accounts opens the accounts an R2 command works on in the profile
// of a scope: the account of --account, else every enabled account of the
// login (see Client.enabledAccounts).
func openR2Accounts(ctx context.Context, rt *app.Runtime, sc acctScope, jurisdiction string) ([]*r2Acct, error) {
	c, err := openProfile(ctx, rt, sc.profile)
	if err != nil {
		return nil, err
	}
	ids := []string{sc.pin}
	if sc.pin == "" {
		if ids, err = c.enabledAccounts(ctx); err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("%w: every account the credentials of cloudflare/%s see is disabled", platform.ErrNotFound, sc.profile)
		}
	}
	out := make([]*r2Acct, 0, len(ids))
	for _, id := range ids {
		out = append(out, newR2Acct(ctx, rt, c, sc, id, jurisdiction))
	}
	return out, nil
}

// r2Profiles returns the Cloudflare profiles an R2 command looks at: the one
// of --profile, or all of them. explicit says which.
func r2Profiles(rt *app.Runtime) (names []string, explicit bool, err error) {
	if rt.Flags.Profile != "" {
		name, err := rt.ProfileFor(platform.Cloudflare)
		if err != nil {
			return nil, true, err
		}
		return []string{name}, true, nil
	}
	cfg, err := rt.Config()
	if err != nil {
		return nil, false, err
	}
	names = cfg.ProfilesFor(platform.Cloudflare)
	if len(names) == 0 {
		return nil, false, fmt.Errorf("%w: no cloudflare account configured (run `polyctl auth login cloudflare`)", platform.ErrUnauthorized)
	}
	return names, false, nil
}

// r2Scopes are the scopes of an R2 command: the enabled accounts of every
// Cloudflare login (or of the one of --profile), or, with --account, that
// account in the logins that know it and do not disable it; an account no
// login knows is taken through the profile every Cloudflare command would
// use, and read live when it is disabled there.
// explicit says --profile was given.
func r2Scopes(ctx context.Context, rt *app.Runtime) (scopes []acctScope, explicit bool, err error) {
	names, explicit, err := r2Profiles(rt)
	if err != nil {
		return nil, explicit, err
	}
	if pinnedAccount(rt) != "" {
		scopes, err = routeScopes(ctx, rt)
		return scopes, explicit, err
	}
	for _, name := range names {
		sc, err := profileScope(ctx, rt, name)
		if err != nil {
			return nil, explicit, err
		}
		scopes = append(scopes, sc)
	}
	return scopes, explicit, nil
}

// skipReason tells why an account is left out of a search, or "" when the
// error is not one that is skipped.
func skipReason(err error) string {
	switch {
	case errors.Is(err, platform.ErrNotSupported):
		return "R2 is not enabled"
	case missingScope(err) != "":
		return "the browser login lacks the " + missingScope(err) + " scope"
	case errors.Is(err, platform.ErrUnauthorized), errors.Is(err, platform.ErrForbidden):
		return "no R2 permission or rejected credentials"
	}
	return ""
}

// findBucket returns the account that holds bucket, among the accounts the
// command covers: every enabled account of every Cloudflare login, of the
// login of --profile, or the one account of --account. The same account
// in two logins counts once: it is asked through the first login that can
// use it for R2, and a login that cannot does not hide it from the next.
//
// The account of --account is used as it is, without a listing. Otherwise,
// in the default jurisdiction, the inventory (r2_bucket) is asked first:
// when it names exactly one account for the bucket, that account is used.
// Failing that (no inventory, no or several matches, --refresh) the
// accounts are asked live: the only account of the login of --profile is
// used as it is, and of several each one is asked for the bucket. A name several accounts hold a bucket of is a pick in the
// interactive flow and ambiguous (exit code 5) otherwise.
func findBucket(ctx context.Context, rt *app.Runtime, bucket, jurisdiction string) (*r2Acct, error) {
	scopes, explicit, err := r2Scopes(ctx, rt)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: no cloudflare account configured (run `polyctl auth login cloudflare`)", platform.ErrUnauthorized)
	}
	if pinnedAccount(rt) != "" {
		// One account: the logins of the scopes all name it.
		var first error
		for _, sc := range scopes {
			accts, err := openR2Accounts(ctx, rt, sc, jurisdiction)
			if err == nil {
				rt.Infof("bucket %s %s", bucket, accts[0].at.Via())
				return accts[0], nil
			}
			if first == nil {
				first = err
			}
		}
		return nil, first
	}
	if jurisdiction == "" && !rt.Flags.Refresh {
		if sc, account, ok := inventoryBucket(ctx, rt, scopes, bucket); ok {
			c, err := openProfile(ctx, rt, sc.profile)
			if err != nil {
				return nil, err
			}
			a := newR2Acct(ctx, rt, c, sc, account, jurisdiction)
			rt.Infof("bucket %s %s (local inventory)", bucket, a.at.Via())
			return a, nil
		}
	}
	var hits []*r2Acct
	var searched []string
	// failed are the logins and accounts that did not answer: account is
	// "" for a login that could not be opened, why "" for a failure that
	// is not skipped. An account that answered through another login is
	// dropped from them in the end (seen).
	type failure struct {
		who, account, why string
		err               error
	}
	var failed []failure
	skip := func(who, account string, err error) {
		why := skipReason(err)
		if why != "" {
			rt.Verbosef("%s: skipped: %v", who, err)
		}
		failed = append(failed, failure{who: who, account: account, why: why, err: fmt.Errorf("%s: %w", who, err)})
	}
	seen := map[string]bool{}
	for _, sc := range scopes {
		accts, err := openR2Accounts(ctx, rt, sc, jurisdiction)
		if err != nil {
			if explicit {
				return nil, err
			}
			skip("cloudflare/"+sc.profile, "", err)
			continue
		}
		if explicit && len(scopes) == 1 && len(accts) == 1 {
			// The one account of the login of --profile: no listing.
			rt.Infof("bucket %s %s", bucket, accts[0].at.Via())
			return accts[0], nil
		}
		for _, a := range accts {
			if seen[a.account] {
				continue
			}
			if !slices.Contains(searched, a.at.AccountLabel()) {
				searched = append(searched, a.at.AccountLabel())
			}
			buckets, err := a.api.listBuckets(ctx, a.account, bucket)
			if err != nil {
				// The account is not counted as asked: a later login
				// that can use it for R2 is still asked for the bucket.
				skip(a.at.String(), a.account, err)
				continue
			}
			seen[a.account] = true
			if slices.ContainsFunc(buckets, func(b r2Bucket) bool { return b.Name == bucket }) {
				hits = append(hits, a)
			}
		}
	}
	switch len(hits) {
	case 1:
		rt.Infof("bucket %s %s", bucket, hits[0].at.Via())
		return hits[0], nil
	case 0:
	default:
		a, err := app.OneOf(rt, ambiguousBucket(bucket, hits), hits, (*r2Acct).candCells)
		if err != nil {
			return nil, err
		}
		rt.Infof("bucket %s %s", bucket, a.at.Via())
		return a, nil
	}
	var skipped []string
	for _, f := range failed {
		if f.account != "" && seen[f.account] {
			// Another login read the account.
			continue
		}
		if f.why == "" {
			// The bucket may be in the account that could not be read.
			return nil, f.err
		}
		skipped = append(skipped, f.who+" ("+f.why+")")
	}
	msg := fmt.Sprintf("bucket %s not found in any cloudflare profile", bucket)
	what := "profiles"
	if explicit {
		msg = fmt.Sprintf("bucket %s not found in the enabled accounts of cloudflare/%s (%s)", bucket, scopes[0].profile, strings.Join(searched, ", "))
		what = "accounts"
	}
	if len(skipped) > 0 {
		msg += "; these " + what + " were skipped: " + strings.Join(skipped, "; ")
	}
	return nil, fmt.Errorf("%w: %s", platform.ErrNotFound, msg)
}

// ambiguousBucket is the error of a bucket name several accounts hold a
// bucket of: every account with its profile, and the flags whose value
// differs among them.
func ambiguousBucket(bucket string, hits []*r2Acct) *app.AmbiguousError {
	cands := make([]string, 0, len(hits))
	profiles := false
	for _, h := range hits {
		cands = append(cands, h.cand())
		profiles = profiles || h.profile != hits[0].profile
	}
	hint := "pass --account <id or name> to choose"
	if profiles {
		hint = "pass --profile <name> or --account <id or name> to choose"
	}
	return &app.AmbiguousError{What: fmt.Sprintf("R2 bucket %q (several accounts hold a bucket of that name)", bucket), Candidates: cands, Hint: hint}
}

// bucketRowAccount is the account of a cached bucket row.
func bucketRowAccount(r inventory.Resource, row r2BucketRow) string {
	if row.AccountID != "" {
		return row.AccountID
	}
	return r.ParentID
}

// inventoryBucket returns the scope and the account whose synced buckets
// hold bucket, when the bucket sets of all the profiles of the scopes are
// fresh and name exactly one account of the scopes that has it.
func inventoryBucket(ctx context.Context, rt *app.Runtime, scopes []acctScope, bucket string) (acctScope, string, bool) {
	none := acctScope{}
	db, err := rt.DB()
	if err != nil {
		return none, "", false
	}
	byProfile := map[string]acctScope{}
	for _, sc := range scopes {
		st, err := db.GetState(ctx, inventory.Set{Platform: platform.Cloudflare, Profile: sc.profile, Type: platform.ResR2Bucket})
		if err != nil || st == nil || !st.Fresh(time.Now()) {
			return none, "", false
		}
		byProfile[sc.profile] = sc
	}
	rows, err := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Type: platform.ResR2Bucket, Name: bucket})
	if err != nil {
		return none, "", false
	}
	found, account := none, ""
	for _, r := range rows {
		sc, ok := byProfile[r.Profile]
		if !ok {
			continue
		}
		var row r2BucketRow
		if r.Decode(&row) != nil {
			return none, "", false
		}
		acc := bucketRowAccount(r, row)
		switch {
		case acc == "" || !sc.keeps(acc):
			// A row of an account that is disabled for the login.
		case account == "":
			found, account = sc, acc
		case acc != account:
			return none, "", false // several accounts: let the live search report it
		}
	}
	return found, account, account != ""
}

// r2Err explains an error of an R2 request of account a.
func r2Err(err error, a *r2Acct, bucket string) error {
	switch {
	case err == nil:
		return nil
	case hasCode(err, codeR2NoSuchBucket):
		return fmt.Errorf("bucket %s not found in %s: %w", bucket, a.at, err)
	case errors.Is(err, platform.ErrNotSupported):
		return fmt.Errorf("R2 is not enabled on %s: %w", a.at, err)
	case errors.Is(err, platform.ErrUnauthorized) && a.client.api.oauth != nil:
		return refusedBrowserLogin(err, a.profile, "R2 on account "+a.at.AccountLabel(), "R2 read/write")
	case errors.Is(err, platform.ErrUnauthorized):
		return fmt.Errorf("the credentials of cloudflare/%s cannot use R2 on account %s (an API token needs R2 read/write permission, and a binding also DNS edit on the zone): %w", a.profile, a.at.AccountLabel(), err)
	}
	return err
}

// --- output shapes ---------------------------------------------------------

type r2BucketRow struct {
	Profile      string `json:"profile" yaml:"profile"`
	AccountID    string `json:"account_id" yaml:"account_id"`
	AccountName  string `json:"account_name,omitempty" yaml:"account_name,omitempty"`
	Name         string `json:"name" yaml:"name"`
	CreationDate string `json:"creation_date" yaml:"creation_date"`
	Location     string `json:"location,omitempty" yaml:"location,omitempty"`
	StorageClass string `json:"storage_class,omitempty" yaml:"storage_class,omitempty"`
	Jurisdiction string `json:"jurisdiction,omitempty" yaml:"jurisdiction,omitempty"`
}

// rowTarget is the place of a listed bucket.
func rowTarget(ctx context.Context, rt *app.Runtime, r r2BucketRow) platform.Target {
	return rt.Locate(ctx, platform.Target{Platform: platform.Cloudflare, Profile: r.Profile, Account: r.AccountID, AccountName: r.AccountName})
}

type r2StatusView struct {
	Ownership string `json:"ownership" yaml:"ownership"`
	SSL       string `json:"ssl" yaml:"ssl"`
}

// r2DomainView is a custom domain as polyctl prints it. MinTLS is null when
// it was never set (Cloudflare then applies its own default).
type r2DomainView struct {
	Domain   string       `json:"domain" yaml:"domain"`
	Enabled  bool         `json:"enabled" yaml:"enabled"`
	ZoneID   string       `json:"zone_id" yaml:"zone_id"`
	ZoneName string       `json:"zone_name" yaml:"zone_name"`
	MinTLS   *string      `json:"min_tls" yaml:"min_tls"`
	Ciphers  []string     `json:"ciphers,omitempty" yaml:"ciphers,omitempty"`
	Status   r2StatusView `json:"status" yaml:"status"`
}

// r2DomainResult is one custom domain with its bucket and where that is.
type r2DomainResult struct {
	heldBy       `yaml:",inline"`
	Bucket       string `json:"bucket" yaml:"bucket"`
	r2DomainView `yaml:",inline"`
}

type r2DomainListResult struct {
	Bucket  string `json:"bucket" yaml:"bucket"`
	Profile string `json:"profile" yaml:"profile"`
	// AccountID is the account that holds the bucket.
	AccountID   string         `json:"account_id" yaml:"account_id"`
	AccountName string         `json:"account_name,omitempty" yaml:"account_name,omitempty"`
	Domains     []r2DomainView `json:"domains" yaml:"domains"`
}

// zoneNamesOf maps the zone ids of a profile to their names, from the
// inventory: the name of a zone a custom domain answer leaves out.
func zoneNamesOf(ctx context.Context, rt *app.Runtime, profile string) map[string]string {
	out := map[string]string{}
	db, err := rt.DB()
	if err != nil {
		return out
	}
	rows, err := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResZone})
	if err != nil {
		return out
	}
	for _, r := range rows {
		out[r.ID] = r.Name
	}
	return out
}

func viewOf(d r2CustomDomain, zoneNames map[string]string) r2DomainView {
	v := r2DomainView{Domain: platform.NormalizeDomain(d.Domain), Enabled: d.Enabled, ZoneID: d.ZoneID, ZoneName: d.ZoneName, Ciphers: d.Ciphers}
	if v.ZoneName == "" && d.ZoneID != "" {
		v.ZoneName = zoneNames[d.ZoneID]
	}
	if d.MinTLS != "" {
		m := d.MinTLS
		v.MinTLS = &m
	}
	if d.Status != nil {
		v.Status = r2StatusView{Ownership: d.Status.Ownership, SSL: d.Status.SSL}
	}
	return v
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (v r2DomainView) zoneLabel() string {
	if v.ZoneName != "" {
		return v.ZoneName
	}
	return dash(v.ZoneID)
}

func (v r2DomainView) minTLSLabel() string {
	if v.MinTLS == nil {
		return "-"
	}
	return *v.MinTLS
}

func domainGrid(views []r2DomainView) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "ENABLED", "ZONE", "MIN_TLS", "OWNERSHIP", "SSL"}, Empty: "no custom domains",
		Context: []string{"ZONE"}, Optional: []string{"MIN_TLS", "OWNERSHIP", "SSL"}}
	for _, v := range views {
		g.Rows = append(g.Rows, []string{v.Domain, fmt.Sprint(v.Enabled), v.zoneLabel(), v.minTLSLabel(), dash(v.Status.Ownership), dash(v.Status.SSL)})
	}
	return g
}

// --- bucket list -------------------------------------------------------------

func newR2BucketListCmd(rt *app.Runtime, jur *string) *cobra.Command {
	var wide bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the R2 buckets of your Cloudflare accounts",
		Long: help("r2-custom-domains", `List the R2 buckets of every enabled account of every Cloudflare
profile, with their creation date. --profile lists those of one
profile, --account those of one account.`,
			app.InventoryHelp("buckets", "Cloudflare"),
			`--wide reads each bucket for its location, storage class and
jurisdiction. An account without R2 is skipped.`),
		Example: `  polyctl cloudflare r2 bucket list

  # with location, storage class and jurisdiction
  polyctl cloudflare r2 bucket list --wide

  # the buckets of the EU jurisdiction of one profile
  polyctl cloudflare r2 bucket list --jurisdiction eu --profile acme`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if rt.Flags.Offline && (*jur != "" || wide) {
				return app.ErrOffline
			}
			scopes, explicit, err := r2Scopes(ctx, rt)
			if err != nil {
				return err
			}
			rows := []r2BucketRow{}
			owner := map[string]string{} // account -> the profile that lists it
			clients := map[string]*Client{}
			var failures []error
			// counted says every scope told the accounts it read: the
			// inventory does not, it holds the buckets alone.
			read, cachedSets, counted := 0, 0, true
			for _, sc := range scopes {
				list, accounts, cached, err := scopeBuckets(ctx, rt, sc, *jur)
				if cached {
					cachedSets++
				}
				if err != nil {
					if explicit {
						return err
					}
					if errors.Is(err, platform.ErrNotSupported) {
						rt.Verbosef("cloudflare/%s: skipped: %v", sc.profile, err)
						continue
					}
					rt.Infof("warning: cloudflare/%s: %v", sc.profile, err)
					failures = append(failures, err)
					continue
				}
				// The accounts the profile answered for: the ones it read.
				// The inventory names those of its buckets and the stored
				// account only: an enabled account without a bucket is not
				// told from one that was never read, so the accounts are
				// not counted then.
				covered := accounts
				if covered == nil {
					counted = false
					if sc.def != "" {
						covered = []string{sc.def}
					}
					for _, row := range list {
						if !slices.Contains(covered, row.AccountID) {
							covered = append(covered, row.AccountID)
						}
					}
				}
				if len(covered) == 0 {
					read++
				}
				for _, acc := range covered {
					if p, ok := owner[acc]; ok && p != sc.profile {
						rt.Verbosef("cloudflare/%s: account %s is listed already", sc.profile, acc)
						continue
					}
					if _, ok := owner[acc]; !ok {
						owner[acc] = sc.profile
						read++
					}
				}
				for _, row := range list {
					if owner[row.AccountID] != sc.profile {
						continue
					}
					if wide {
						c := clients[sc.profile]
						if c == nil {
							if c, err = openProfile(ctx, rt, sc.profile); err != nil {
								return err
							}
							clients[sc.profile] = c
						}
						a := newR2Acct(ctx, rt, c, sc, row.AccountID, *jur)
						full, err := a.api.getBucket(ctx, row.AccountID, row.Name)
						if err != nil {
							return r2Err(err, a, row.Name)
						}
						row.Location, row.StorageClass, row.Jurisdiction = full.Location, full.StorageClass, full.Jurisdiction
					}
					rows = append(rows, row)
				}
			}
			if read == 0 && len(failures) > 0 {
				return failures[0]
			}
			sort.SliceStable(rows, func(i, j int) bool {
				if rows[i].Profile != rows[j].Profile {
					return rows[i].Profile < rows[j].Profile
				}
				if rows[i].Name != rows[j].Name {
					return rows[i].Name < rows[j].Name
				}
				return rows[i].AccountID < rows[j].AccountID
			})
			// The account is named as everywhere else, by its name when it
			// is known.
			labels := map[string]string{}
			for i, r := range rows {
				t := rowTarget(ctx, rt, r)
				rows[i].AccountName = t.AccountName
				labels[r.Profile+"/"+r.AccountID] = t.AccountLabel()
			}
			note := ""
			if cachedSets > 0 {
				note = " (local inventory)"
			}
			title := output.Count(len(rows), "bucket", "buckets") + note
			if counted {
				title = fmt.Sprintf("%s in %s%s", output.Count(len(rows), "bucket", "buckets"), output.Count(read, "account", "accounts"), note)
			}
			// The profile and the account of a bucket are columns when
			// the buckets are of several, and in the heading otherwise;
			// the account says nothing when each profile lists one.
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{output.HeaderProfile, "ACCOUNT", "BUCKET", "CREATED"}, Empty: "no buckets",
					Context:  []string{output.HeaderProfile, "ACCOUNT", "LOCATION", "JURISDICTION"},
					Optional: []string{"STORAGE_CLASS"},
					Under:    map[string]string{"ACCOUNT": output.HeaderProfile}}
				if wide {
					g.Headers = append(g.Headers, "LOCATION", "STORAGE_CLASS", "JURISDICTION")
				}
				for _, r := range rows {
					line := []string{r.Profile, labels[r.Profile+"/"+r.AccountID], r.Name, r.CreationDate}
					if wide {
						line = append(line, dash(r.Location), dash(r.StorageClass), dash(r.Jurisdiction))
					}
					g.Rows = append(g.Rows, line)
				}
				return g
			})
		},
	}
	cmd.Flags().BoolVar(&wide, "wide", false, "also show location, storage class and jurisdiction: one request per bucket")
	return cmd
}

// scopeBuckets lists the buckets of a scope: through the inventory in the
// default jurisdiction, live in another one and for an account that is
// disabled for the login. accounts are the accounts that were read: the
// one of --account, or the enabled ones that answered the listing (one
// that cannot be used for R2 is left out); nil when the
// inventory answered for the enabled accounts, which it does not name.
// cached says the inventory answered.
func scopeBuckets(ctx context.Context, rt *app.Runtime, sc acctScope, jurisdiction string) (list []r2BucketRow, accounts []string, cached bool, err error) {
	if jurisdiction == "" && !sc.live {
		list, accounts, cached, err = cachedBuckets(ctx, rt, sc)
		if err != nil || len(list) > 0 || sc.pin == "" || sc.pin == sc.def || rt.Flags.Offline {
			return list, accounts, cached, err
		}
		// The inventory holds no bucket of the account of --account. It
		// may hold none because the sync does not reach the account
		// (credentials that cannot list their accounts sync the stored
		// one alone): the account is asked.
	}
	list, accounts, err = liveBuckets(ctx, rt, sc, jurisdiction)
	return list, accounts, false, err
}

// cachedBuckets serves the buckets of the accounts of a scope (default
// jurisdiction) through the inventory, which holds those of every enabled
// account of the profile. accounts is as scopeBuckets says.
func cachedBuckets(ctx context.Context, rt *app.Runtime, sc acctScope) (list []r2BucketRow, accounts []string, cached bool, err error) {
	set := inventory.Set{Platform: platform.Cloudflare, Profile: sc.profile, Type: platform.ResR2Bucket}
	res, cached, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
		c, err := openProfile(ctx, rt, sc.profile)
		if err != nil {
			return nil, err
		}
		out, left, err := c.bucketResources(ctx)
		if err != nil {
			// The account of a login without one is known by now.
			err = r2Err(err, newR2Acct(ctx, rt, c, acctScope{profile: sc.profile, def: sc.def}, nonEmpty(c.api.accountID, c.r2AccountID), ""), "")
		}
		// The listing asked for the enabled accounts: they are remembered
		// by the client, so this is no request. One that cannot be used
		// for R2 did not answer: it is not an account that was read.
		if ids, idErr := c.enabledAccounts(ctx); idErr == nil {
			accounts = []string{}
			for _, id := range ids {
				if !slices.Contains(left, id) {
					accounts = append(accounts, id)
				}
			}
		}
		return out, err
	})
	if err != nil {
		return nil, nil, cached, err
	}
	if sc.pin != "" {
		accounts = []string{sc.pin}
	}
	out := make([]r2BucketRow, 0, len(res))
	for _, r := range res {
		var row r2BucketRow
		if err := r.Decode(&row); err != nil {
			return nil, nil, cached, fmt.Errorf("decode cached bucket %s: %w", r.ID, err)
		}
		row.Profile = sc.profile
		row.AccountID = bucketRowAccount(r, row)
		if !sc.keeps(row.AccountID) {
			continue
		}
		out = append(out, row)
	}
	return out, accounts, cached, nil
}

// liveBuckets reads the buckets of the accounts of a scope in a
// jurisdiction, and tells those accounts. Of several accounts, one that
// cannot be used for R2 is left out; when none can, that is the answer.
func liveBuckets(ctx context.Context, rt *app.Runtime, sc acctScope, jurisdiction string) ([]r2BucketRow, []string, error) {
	accts, err := openR2Accounts(ctx, rt, sc, jurisdiction)
	if err != nil {
		return nil, nil, err
	}
	out := []r2BucketRow{}
	ids := make([]string, 0, len(accts))
	var unusable []error
	for _, a := range accts {
		buckets, err := a.api.listBuckets(ctx, a.account, "")
		if err != nil {
			err = r2Err(err, a, "")
			if len(accts) == 1 || skipReason(err) == "" {
				return nil, nil, err
			}
			rt.Verbosef("%s: skipped: %v", a.at, err)
			unusable = append(unusable, err)
			continue
		}
		// The accounts that answered are the ones that were read.
		ids = append(ids, a.account)
		for _, b := range buckets {
			out = append(out, r2BucketRow{Profile: a.profile, AccountID: a.account, AccountName: a.at.AccountName, Name: b.Name, CreationDate: b.CreationDate})
		}
	}
	if len(unusable) == len(accts) && len(unusable) > 0 {
		return nil, nil, errors.Join(unusable...)
	}
	return out, ids, nil
}

// --- domain list / get -------------------------------------------------------

func newR2DomainListCmd(rt *app.Runtime, jur *string) *cobra.Command {
	return &cobra.Command{
		Use:   "list <bucket>",
		Short: "List the custom domains of a bucket",
		Long: help("r2-custom-domains", `List the custom domains bound to <bucket>: whether each is enabled, its
zone, its minimum TLS version and the status of its certificate.`,
			bucketArgHelp),
		Example: `  polyctl cloudflare r2 domain list assets

  # the bucket of one account, as JSON
  polyctl cloudflare r2 domain list assets --account "Acme Ltd" -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			ds, err := a.api.listCustomDomains(ctx, a.account, bucket)
			if err != nil {
				return r2Err(err, a, bucket)
			}
			names := zoneNamesOf(ctx, rt, a.profile)
			views := make([]r2DomainView, 0, len(ds))
			for _, d := range ds {
				views = append(views, viewOf(d, names))
			}
			sort.SliceStable(views, func(i, j int) bool { return views[i].Domain < views[j].Domain })
			title := ""
			if len(views) > 0 {
				title = output.Count(len(views), "custom domain", "custom domains") + " of bucket " + bucket
			}
			return rt.RenderTitled(title, r2DomainListResult{Bucket: bucket, Profile: a.profile, AccountID: a.account, AccountName: a.at.AccountName, Domains: views}, func() output.Grid { return domainGrid(views) })
		},
	}
}

// domainArg validates the <domain> argument (a usage error otherwise).
func domainArg(s string) (string, error) {
	d, err := NormalizeR2Domain(s)
	if err != nil {
		return "", app.UsageErrf("%v", err)
	}
	return d, nil
}

// minTLSFlag validates --min-tls.
func minTLSFlag(v string) error {
	if v != "" && !ValidMinTLS(v) {
		return app.UsageErrf("--min-tls must be one of %s, got %q", strings.Join(minTLSValues, ", "), v)
	}
	return nil
}

// currentDomain reads one custom domain; a domain that is not bound to the
// bucket is not found (exit code 4).
func currentDomain(ctx context.Context, a *r2Acct, bucket, domain string) (*r2CustomDomain, error) {
	d, err := a.api.getCustomDomain(ctx, a.account, bucket, domain)
	if err != nil {
		if hasCode(err, codeR2DomainNotFound) || (errors.Is(err, platform.ErrNotFound) && !hasCode(err, codeR2NoSuchBucket)) {
			return nil, fmt.Errorf("%w: custom domain %s is not bound to bucket %s (%s)", platform.ErrNotFound, domain, bucket, a.at)
		}
		return nil, r2Err(err, a, bucket)
	}
	return d, nil
}

func newR2DomainGetCmd(rt *app.Runtime, jur *string) *cobra.Command {
	return &cobra.Command{
		Use:   "get <bucket> <domain>",
		Short: "Show one custom domain of a bucket",
		Long: help("r2-custom-domains", `Show one custom domain of <bucket>: whether it is enabled, its zone, its
minimum TLS version and the status of its certificate. A status of
pending or initializing is normal right after binding.`,
			bucketDomainArgHelp),
		Example: `  polyctl cloudflare r2 domain get assets cdn.example.com`,
		Args:    app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			domain := ""
			if len(args) > 1 {
				if domain, err = domainArg(args[1]); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			if domain == "" {
				if domain, err = pickBucketDomain(ctx, rt, a, bucket); err != nil {
					return err
				}
			}
			d, err := currentDomain(ctx, a, bucket, domain)
			if err != nil {
				return err
			}
			v := r2DomainResult{heldBy: heldByOf(a.at), Bucket: bucket, r2DomainView: viewOf(*d, zoneNamesOf(ctx, rt, a.profile))}
			return rt.Render(v, func() output.Grid {
				return output.KV("domain", v.Domain, "bucket", bucket, "profile", a.profile, "enabled", fmt.Sprint(v.Enabled),
					"zone", v.zoneLabel(), "zone_id", dash(v.ZoneID), "min_tls", v.minTLSLabel(),
					"ownership", dash(v.Status.Ownership), "ssl", dash(v.Status.SSL))
			})
		},
	}
}

// --- writes ----------------------------------------------------------------

func domainResource(bucket, domain string) string { return "r2/" + bucket + "/domain/" + domain }

func recordResource(bucket, domain string) string {
	return domainResource(bucket, domain) + "/dns-record"
}

// act returns action in its dry-run form when the run is a dry run.
func act(rt *app.Runtime, a platform.Action) platform.Action {
	if rt.DryRun() {
		return a.DryRun()
	}
	return a
}

// r2Run collects the change report of an R2 write command.
type r2Run struct {
	rt      *app.Runtime
	target  platform.Target
	changes []platform.Change
}

func (r *r2Run) add(c platform.Change) {
	r.changes = append(r.changes, c)
	if r.rt.DryRun() && c.Action.Writes() {
		r.rt.Infof("dry run: %s %s (%s)%s", c.Action.Label(), c.Resource, c.Detail, r.rt.Via(r.target))
	}
}

// fail records the failed step and returns err.
func (r *r2Run) fail(resource string, err error) error {
	r.changes = append(r.changes, platform.Change{Resource: resource, Action: platform.Failed, Detail: err.Error()})
	return err
}

// finish prints the report and returns err. A failure of an ensure (event
// set; not a dry run, not a usage error) goes to hooks.on_failure too.
func (r *r2Run) finish(ctx context.Context, event string, err error) error {
	rep := platform.Report{Target: r.target, DryRun: r.rt.DryRun(), Changes: r.changes}
	if rerr := r.rt.RenderReport(rep); rerr != nil && err == nil {
		err = rerr
	}
	if err != nil && event != "" && !rep.DryRun && !errors.Is(err, app.ErrUsage) {
		f := app.FailureAt(event+".failed", r.target, err)
		f.Changes = rep.Changes
		r.rt.NotifyFailure(ctx, f)
	}
	return err
}

// selectZone returns the zone a custom domain is bound with: --zone (a name
// or an id), or the longest zone name domain ends in, among the zones of
// the bucket's account. The zone must be active.
func selectZone(ctx context.Context, rt *app.Runtime, a *r2Acct, domain, flag string) (*platform.Zone, error) {
	byName := func(name string) (*apiZone, error) {
		q := url.Values{}
		q.Set("account.id", a.account)
		q.Set("name", name)
		zs, err := paginate[apiZone](ctx, a.client.api, "/zones", q, zonesPerPage)
		if err != nil {
			return nil, err
		}
		for i := range zs {
			if platform.NormalizeDomain(zs[i].Name) == name && (zs[i].Account.ID == "" || zs[i].Account.ID == a.account) {
				return &zs[i], nil
			}
		}
		return nil, nil
	}
	active := func(z platform.Zone) (*platform.Zone, error) {
		if z.Status != "" && z.Status != "active" {
			return nil, fmt.Errorf("zone %s is %s, not active yet: custom domains can only be bound in an active zone", z.Name, z.Status)
		}
		return &z, nil
	}
	notInAccount := func(z string) error {
		return fmt.Errorf("%w: zone %s not found in the account of the bucket (%s); the zone must belong to the same account as the bucket", platform.ErrNotFound, z, a.at)
	}
	if flag != "" {
		var z *apiZone
		var err error
		if strings.Contains(flag, ".") {
			if z, err = byName(platform.NormalizeDomain(flag)); err != nil {
				return nil, err
			}
		} else {
			z, err = a.client.api.getZone(ctx, flag)
			if errors.Is(err, platform.ErrNotFound) {
				z, err = nil, nil
			}
			if err != nil {
				return nil, err
			}
			if z != nil && z.Account.ID != "" && z.Account.ID != a.account {
				z = nil
			}
		}
		if z == nil {
			return nil, notInAccount(flag)
		}
		if !underZone(domain, platform.NormalizeDomain(z.Name)) {
			return nil, app.UsageErrf("%s is not in zone %s", domain, z.Name)
		}
		return active(toZone(*z))
	}
	known := map[string]platform.Zone{}
	if db, err := rt.DB(); err == nil {
		if rows, err := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: a.profile, Type: platform.ResZone}); err == nil {
			for _, r := range rows {
				var z platform.Zone
				if r.Decode(&z) == nil {
					if acc, _ := z.Extra["account_id"].(string); acc == a.account {
						known[platform.NormalizeDomain(z.Name)] = z
					}
				}
			}
		}
	}
	for _, cand := range zoneCandidates(domain) {
		if z, ok := known[cand]; ok && z.Status == "active" {
			return &z, nil
		}
		z, err := byName(cand)
		if err != nil {
			return nil, err
		}
		if z != nil {
			return active(toZone(*z))
		}
	}
	return nil, fmt.Errorf("%w: no zone for %s found in %s; add the zone to that account first, or pass --zone", platform.ErrNotFound, domain, a.at)
}

// checkConflicts looks for the records of domain that make Cloudflare refuse
// the binding: an A, AAAA or CNAME record of that name (a TXT record does
// not conflict). The answer of the API would only say "invalid zone"
// (code 10051). A zone whose records cannot be read is not checked.
func checkConflicts(ctx context.Context, rt *app.Runtime, a *r2Acct, z *platform.Zone, bucket, domain string) error {
	recs, err := a.client.api.listRecordsNamed(ctx, z.ID, domain)
	if err != nil {
		rt.Verbosef("records of %s in zone %s not checked: %v", domain, z.Name, err)
		return nil
	}
	for _, ar := range recs {
		r := toRecord(ar)
		if r.Name != domain {
			continue
		}
		switch r.Type {
		case "A", "AAAA", "CNAME":
		default:
			continue
		}
		if b := R2Bucket(r); b != "" {
			if b == bucket {
				return fmt.Errorf("custom domain %s is already bound to bucket %s; `polyctl cloudflare r2 domain ensure %s %s` accepts a domain that is bound already", domain, bucket, bucket, domain)
			}
			return fmt.Errorf("custom domain %s is already bound to R2 bucket %s; detach it there first", domain, b)
		}
		return fmt.Errorf("zone %s already has the %s record %s -> %s: Cloudflare does not bind a custom domain over an A, AAAA or CNAME record of the same name; delete that record first (see `polyctl cloudflare dns list %s --name %s`)",
			z.Name, r.Type, domain, r.Value, z.Name, domain)
	}
	return nil
}

// explainAttach adds what an error of the creation of a custom domain means.
func explainAttach(err error, bucket, domain string) error {
	switch {
	case hasCode(err, codeR2DomainInUse):
		return fmt.Errorf("custom domain %s is already in use (bound to this bucket or another one; `polyctl cloudflare r2 domain ensure %s %s` succeeds when it is bound to this bucket): %w", domain, bucket, domain, err)
	case hasCode(err, codeR2InvalidZone), hasCode(err, codeR2ZoneNotFound):
		return fmt.Errorf("%w; Cloudflare gives this answer when the zone is not active yet, when %s is not in the zone, or when the zone has an A, AAAA or CNAME record named %s", err, domain, domain)
	}
	return err
}

// bind creates the custom domain and reports it, with the CNAME record
// Cloudflare creates for it once that record could be read.
func bind(ctx context.Context, rt *app.Runtime, run *r2Run, a *r2Acct, bucket, domain string, z *platform.Zone, enabled bool, minTLS string) error {
	detail := fmt.Sprintf("enabled=%t zone=%s", enabled, z.Name)
	if minTLS != "" {
		detail += " min_tls=" + minTLS
	}
	res := domainResource(bucket, domain)
	if rt.DryRun() {
		run.add(platform.Change{Resource: res, Action: platform.WouldCreate, Detail: detail})
		run.add(platform.Change{Resource: recordResource(bucket, domain), Action: platform.WouldCreate, Detail: "CNAME " + domain + " -> " + r2PublicHost + " (auto-created by Cloudflare)"})
		return nil
	}
	body := r2AttachBody{Domain: domain, Enabled: enabled, ZoneID: z.ID, MinTLS: minTLS}
	if _, err := a.api.attachCustomDomain(ctx, a.account, bucket, body); err != nil {
		return run.fail(res, explainAttach(r2Err(err, a, bucket), bucket, domain))
	}
	run.add(platform.Change{Resource: res, Action: platform.Created, Detail: detail})
	rt.Infof("bound %s to bucket %s (%s)%s", domain, bucket, detail, rt.Via(a.at))
	// The answer of the creation has no status; reading it back is for -v.
	if d, err := a.api.getCustomDomain(ctx, a.account, bucket, domain); err == nil && d.Status != nil {
		rt.Verbosef("custom domain %s: ownership %s, ssl %s", domain, dash(d.Status.Ownership), dash(d.Status.SSL))
	}
	recs, err := a.client.api.listRecordsNamed(ctx, z.ID, domain)
	if err != nil {
		rt.Verbosef("CNAME record of %s not confirmed: %v", domain, err)
		return nil
	}
	for _, ar := range recs {
		r := toRecord(ar)
		if r.Type != "CNAME" || r.Name != domain {
			continue
		}
		px := ""
		if r.Proxied != nil && *r.Proxied {
			px = "proxied, "
		}
		run.add(platform.Change{Resource: recordResource(bucket, domain), Action: platform.Created, ID: r.ID,
			Detail: fmt.Sprintf("CNAME %s -> %s (%sauto-created by Cloudflare)", domain, r.Value, px)})
		storeRecord(ctx, rt, a.profile, z, r)
		break
	}
	return nil
}

// forgetDomainRecord removes the CNAME record of a custom domain from the
// inventory once the domain is unbound (Cloudflare deletes the record).
func forgetDomainRecord(ctx context.Context, rt *app.Runtime, profile, domain string) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	rows, err := db.List(ctx, inventory.Query{Platform: platform.Cloudflare, Profile: profile, Type: platform.ResDNSRecord, Name: domain})
	if err != nil {
		return
	}
	for _, row := range rows {
		var rec platform.Record
		if row.Decode(&rec) == nil && strings.EqualFold(rec.Type, "CNAME") {
			if err := db.Delete(ctx, recordSet(profile, ""), platform.ResDNSRecord, row.ID); err != nil {
				rt.Verbosef("inventory: %v", err)
			}
		}
	}
}

// domainUpdate is the partial update that brings cur to the wanted state,
// with the description of the change; an empty description means nothing
// differs. enabled is nil and minTLS "" for "keep".
func domainUpdate(cur r2CustomDomain, enabled *bool, minTLS string) (r2UpdateBody, string) {
	var body r2UpdateBody
	var parts []string
	if enabled != nil && *enabled != cur.Enabled {
		e := *enabled
		body.Enabled = &e
		parts = append(parts, fmt.Sprintf("enabled %t -> %t", cur.Enabled, e))
	}
	if minTLS != "" && minTLS != cur.MinTLS {
		body.MinTLS = minTLS
		parts = append(parts, fmt.Sprintf("min_tls %s -> %s", dash(cur.MinTLS), minTLS))
	}
	return body, strings.Join(parts, "; ")
}

// applyUpdate reports and (unless in a dry run) writes the update of cur.
func applyUpdate(ctx context.Context, rt *app.Runtime, run *r2Run, a *r2Acct, bucket, domain string, cur r2CustomDomain, enabled *bool, minTLS string) error {
	res := domainResource(bucket, domain)
	body, desc := domainUpdate(cur, enabled, minTLS)
	if desc == "" {
		run.add(platform.Change{Resource: res, Action: platform.Unchanged, Detail: fmt.Sprintf("enabled=%t min_tls=%s", cur.Enabled, dash(cur.MinTLS))})
		return nil
	}
	if !rt.DryRun() {
		if _, err := a.api.updateCustomDomain(ctx, a.account, bucket, domain, body); err != nil {
			return run.fail(res, r2Err(err, a, bucket))
		}
		rt.Infof("updated custom domain %s of bucket %s: %s%s", domain, bucket, desc, rt.Via(a.at))
	}
	run.add(platform.Change{Resource: res, Action: act(rt, platform.Updated), Detail: desc})
	return nil
}

// zoneFlagHelp is the usage text of --zone on r2 domain attach and ensure.
const zoneFlagHelp = "zone of the domain, <name|id>; without it, the longest zone name the domain ends in"

func newR2DomainAttachCmd(rt *app.Runtime, jur *string) *cobra.Command {
	var zone, minTLS string
	var disabled bool
	cmd := &cobra.Command{
		Use:   "attach <bucket> <domain>",
		Short: "Bind a custom domain to a bucket",
		Long: help("r2-custom-domains", `Bind the custom domain <domain> to <bucket>. Cloudflare creates a
proxied CNAME record for <domain> in its zone.`,
			`The zone is the longest zone name <domain> ends in, in the account of
the bucket; --zone names another. The zone must be active.`,
			`The command fails when the domain is bound already, to this bucket or
another, or when its name has an A, AAAA or CNAME record. For a
binding that may exist, use "r2 domain ensure".`,
			`On a terminal, leave <domain> out to type it, and <bucket> to choose
the bucket from a list.`),
		Example: `  polyctl cloudflare r2 domain attach assets cdn.example.com

  # with a minimum TLS version
  polyctl cloudflare r2 domain attach assets cdn.example.com --min-tls 1.2

  # bound but not served yet
  polyctl cloudflare r2 domain attach assets cdn.example.com --disabled`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			domain := ""
			if len(args) > 1 {
				if domain, err = domainArg(args[1]); err != nil {
					return err
				}
			}
			if domain == "" {
				// A new binding: the hostname cannot be listed, it is
				// asked and checked as it is typed.
				v, err := rt.AskInput("<domain>", "Custom domain to bind to "+bucket, "", func(s string) error {
					_, err := domainArg(s)
					return err
				})
				if err != nil {
					return err
				}
				if domain, err = domainArg(v); err != nil {
					return err
				}
			}
			if err := minTLSFlag(minTLS); err != nil {
				return err
			}
			if err := localZoneCheck(domain, zone); err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			run := &r2Run{rt: rt, target: a.target("", domain)}
			z, err := selectZone(ctx, rt, a, domain, zone)
			if err != nil {
				return err
			}
			run.target.Zone = z.Name
			if err := checkConflicts(ctx, rt, a, z, bucket, domain); err != nil {
				return err
			}
			return run.finish(ctx, "", bind(ctx, rt, run, a, bucket, domain, z, !disabled, minTLS))
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", zoneFlagHelp)
	cmd.Flags().BoolVar(&disabled, "disabled", false, "bind the domain disabled: it is not served until you enable it")
	cmd.Flags().StringVar(&minTLS, "min-tls", "", "minimum TLS version: 1.0|1.1|1.2|1.3; without it, Cloudflare decides")
	return cmd
}

// localZoneCheck refuses a --zone given by name that does not hold domain,
// before anything is requested.
func localZoneCheck(domain, zone string) error {
	if zone == "" || !strings.Contains(zone, ".") {
		return nil
	}
	if z := platform.NormalizeDomain(zone); !underZone(domain, z) {
		return app.UsageErrf("%s is not in zone %s", domain, z)
	}
	return nil
}

func newR2DomainUpdateCmd(rt *app.Runtime, jur *string) *cobra.Command {
	var minTLS string
	var enabled bool
	cmd := &cobra.Command{
		Use:   "update <bucket> <domain>",
		Short: "Enable or disable a custom domain, or set its minimum TLS version",
		Long: help("r2-custom-domains", `Change a custom domain of <bucket>: --enabled switches it on,
--enabled=false off (the = is needed), and --min-tls sets its minimum
TLS version. What you do not give keeps its value.`,
			`On a terminal:
  Without --enabled and --min-tls you are asked what to change. Leave
  out <domain>, or <bucket> too, to choose from a list.`,
			`In scripts:
  --enabled or --min-tls is required (exit code 2 without).`),
		Example: `  # stop serving the domain, and keep it bound
  polyctl cloudflare r2 domain update assets cdn.example.com --enabled=false

  polyctl cloudflare r2 domain update assets cdn.example.com --min-tls 1.3`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			domain := ""
			if len(args) > 1 {
				if domain, err = domainArg(args[1]); err != nil {
					return err
				}
			}
			if err := minTLSFlag(minTLS); err != nil {
				return err
			}
			var want *bool
			if cmd.Flags().Changed("enabled") {
				e := enabled
				want = &e
			}
			if want == nil && minTLS == "" && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --enabled[=false] and/or --min-tls")
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			if domain == "" {
				if domain, err = pickBucketDomain(ctx, rt, a, bucket); err != nil {
					return err
				}
			}
			// The API answers 200 to an update of a domain that is not
			// bound, so the domain is read first.
			cur, err := currentDomain(ctx, a, bucket, domain)
			if err != nil {
				return err
			}
			if want == nil && minTLS == "" {
				// The interactive flow asks what to change.
				if want, minTLS, err = askDomainUpdate(rt, *cur); err != nil {
					return err
				}
			}
			run := &r2Run{rt: rt, target: a.target(cur.ZoneName, domain)}
			return run.finish(ctx, "", applyUpdate(ctx, rt, run, a, bucket, domain, *cur, want, minTLS))
		},
	}
	cmd.Flags().BoolVar(&enabled, "enabled", false, "serve the domain (--enabled=false: do not); without it, the state stays")
	cmd.Flags().StringVar(&minTLS, "min-tls", "", "new minimum TLS version: 1.0|1.1|1.2|1.3")
	return cmd
}

func newR2DomainDetachCmd(rt *app.Runtime, jur *string) *cobra.Command {
	return &cobra.Command{
		Use:   "detach <bucket> <domain>",
		Short: "Unbind a custom domain from a bucket",
		Long: help("r2-custom-domains", `Unbind the custom domain <domain> from <bucket>. Cloudflare deletes the
CNAME record it created for the domain.`,
			`On a terminal:
  You confirm first; --yes skips the question. Leave out <domain>, or
  <bucket> too, to choose from a list.`,
			`In scripts:
  --yes is required (exit code 2 without it).`),
		Example: `  polyctl cloudflare r2 domain detach assets cdn.example.com

  # in a script: no question
  polyctl cloudflare r2 domain detach assets cdn.example.com --yes`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			domain := ""
			if len(args) > 1 {
				if domain, err = domainArg(args[1]); err != nil {
					return err
				}
			}
			action := fmt.Sprintf("unbind %s from R2 bucket %s", domain, bucket)
			if !rt.DryRun() {
				if err := rt.CanConfirm(action); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			if domain == "" {
				if domain, err = pickBucketDomain(ctx, rt, a, bucket); err != nil {
					return err
				}
				action = fmt.Sprintf("unbind %s from R2 bucket %s", domain, bucket)
			}
			// The API answers 200 to the removal of a domain that is not
			// bound, so the domain is read first.
			cur, err := currentDomain(ctx, a, bucket, domain)
			if err != nil {
				return err
			}
			run := &r2Run{rt: rt, target: a.target(cur.ZoneName, domain)}
			res := domainResource(bucket, domain)
			if !rt.DryRun() {
				ok, err := rt.Confirm(ctx, action+" (Cloudflare deletes its CNAME record)", false)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%w: custom domain %s was not detached", platform.ErrNothingToDo, domain)
				}
				if err := a.api.removeCustomDomain(ctx, a.account, bucket, domain); err != nil {
					return run.finish(ctx, "", run.fail(res, r2Err(err, a, bucket)))
				}
				forgetDomainRecord(ctx, rt, a.profile, domain)
				rt.Infof("unbound %s from bucket %s%s", domain, bucket, rt.Via(a.at))
			}
			run.add(platform.Change{Resource: res, Action: act(rt, platform.Deleted), Detail: "zone " + dash(viewOf(*cur, zoneNamesOf(ctx, rt, a.profile)).ZoneName)})
			run.add(platform.Change{Resource: recordResource(bucket, domain), Action: act(rt, platform.Deleted), Detail: "CNAME " + domain + " -> " + r2PublicHost + " (removed by Cloudflare)"})
			return run.finish(ctx, "", nil)
		},
	}
}

func newR2DomainEnsureCmd(rt *app.Runtime, jur *string) *cobra.Command {
	var zone, minTLS string
	var disabled bool
	cmd := &cobra.Command{
		Use:   "ensure <bucket> <domain>",
		Short: "Bind a custom domain to a bucket, or bring the binding up to date",
		Long: help("r2-custom-domains", `Make sure <domain> is bound to <bucket> in the state you give: enabled,
or disabled with --disabled, and with the minimum TLS version of
--min-tls when you pass it. The command can be run again and again.`,
			`What it changes:
  - No binding: the domain is bound, as "r2 domain attach" does.
  - A binding that differs: it is updated.
  - A binding as you gave it: nothing is written.`,
			`A domain that is bound to another bucket, or in another zone than
--zone, is an error: it is never unbound for you.`,
			`On a terminal, leave <domain> out to type it, and <bucket> to choose
the bucket from a list.`),
		Example: `  polyctl cloudflare r2 domain ensure assets cdn.example.com

  # with a minimum TLS version
  polyctl cloudflare r2 domain ensure assets cdn.example.com --min-tls 1.2

  # show what would change, and change nothing
  polyctl cloudflare r2 domain ensure assets cdn.example.com --dry-run`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := bucketArgs(ctx, rt, args)
			if err != nil {
				return err
			}
			bucket := args[0]
			domain := ""
			if len(args) > 1 {
				if domain, err = domainArg(args[1]); err != nil {
					return err
				}
			}
			if domain == "" {
				// A new binding: the hostname cannot be listed, it is
				// asked and checked as it is typed.
				v, err := rt.AskInput("<domain>", "Custom domain to bind to "+bucket, "", func(s string) error {
					_, err := domainArg(s)
					return err
				})
				if err != nil {
					return err
				}
				if domain, err = domainArg(v); err != nil {
					return err
				}
			}
			if err := minTLSFlag(minTLS); err != nil {
				return err
			}
			if err := localZoneCheck(domain, zone); err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			a, err := findBucket(ctx, rt, bucket, *jur)
			if err != nil {
				return err
			}
			run := &r2Run{rt: rt, target: a.target("", domain)}
			const event = "cloudflare.r2.domain.ensure"
			ds, err := a.api.listCustomDomains(ctx, a.account, bucket)
			if err != nil {
				return run.finish(ctx, event, run.fail(domainResource(bucket, domain), r2Err(err, a, bucket)))
			}
			var cur *r2CustomDomain
			for i := range ds {
				if platform.NormalizeDomain(ds[i].Domain) == domain {
					cur = &ds[i]
					break
				}
			}
			want := !disabled
			if cur != nil {
				run.target.Zone = cur.ZoneName
				if zone != "" && zone != cur.ZoneID && platform.NormalizeDomain(zone) != platform.NormalizeDomain(cur.ZoneName) {
					z, err := selectZone(ctx, rt, a, domain, zone)
					if err != nil {
						return run.finish(ctx, event, err)
					}
					if z.ID != cur.ZoneID {
						bound := cur.ZoneName
						if bound == "" {
							bound = cur.ZoneID
						}
						return run.finish(ctx, event, run.fail(domainResource(bucket, domain),
							fmt.Errorf("custom domain %s is bound with zone %s, not %s; the zone of a binding cannot be changed: detach it first", domain, bound, z.Name)))
					}
				}
				return run.finish(ctx, event, applyUpdate(ctx, rt, run, a, bucket, domain, *cur, &want, minTLS))
			}
			z, err := selectZone(ctx, rt, a, domain, zone)
			if err != nil {
				return run.finish(ctx, event, err)
			}
			run.target.Zone = z.Name
			if err := checkConflicts(ctx, rt, a, z, bucket, domain); err != nil {
				return run.finish(ctx, event, run.fail(domainResource(bucket, domain), err))
			}
			return run.finish(ctx, event, bind(ctx, rt, run, a, bucket, domain, z, want, minTLS))
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", zoneFlagHelp)
	cmd.Flags().BoolVar(&disabled, "disabled", false, "keep the domain bound but disabled: it is not served")
	cmd.Flags().StringVar(&minTLS, "min-tls", "", "minimum TLS version: 1.0|1.1|1.2|1.3; without it, it is left as it is")
	return cmd
}
