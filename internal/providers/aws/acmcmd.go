package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// acmCmd is `aws acm`: AWS Certificate Manager certificates.
func acmCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "acm",
		Short: "Manage ACM certificates: list, show, request and import",
		Long: help(docACM,
			`Manage the certificates of AWS Certificate Manager (ACM): list and show
them, request a public certificate, or import one you already have.`,
			`Start here:
  polyctl aws acm certificate list              list the certificates
  polyctl aws acm certificate request <domain>  request a certificate
  polyctl aws acm certificate import <domain>   import one you have`,
			`A certificate belongs to one region of one account. CloudFront uses
the certificates of us-east-1, a load balancer those of its own region.`),
	}
	c := &cobra.Command{
		Use:   "certificate",
		Short: "List, show, request and import ACM certificates",
		Long: help(docACM,
			`List and show the certificates of ACM, request a public certificate
validated through DNS, or import a certificate you already have.`,
			`A certificate belongs to one region: the commands work in your default
region, or in --region.`),
	}
	c.AddCommand(acmListCmd(rt), acmGetCmd(rt), acmRequestCmd(rt), acmImportCmd(rt))
	cmd.AddCommand(c)
	return cmd
}

// ------------------------------------------------------------ settings

// acmSettings are the defaults.aws.acm keys, with the built-in defaults.
type acmSettings struct {
	keyAlgorithm string
	keyTypes     []string
	wildcard     bool
}

func acmDefaults(rt *app.Runtime, profile string) (acmSettings, error) {
	s := acmSettings{keyAlgorithm: acmDefaultKeyAlgorithm, keyTypes: acmDefaultKeyTypes, wildcard: true}
	cfg, err := rt.Config()
	if err != nil {
		return s, err
	}
	if v, err := cfg.DefaultString(profile, platform.AWS, "acm.default_key_algorithm"); err != nil {
		return s, app.UsageErrf("config.yaml: %v", err)
	} else if v != "" {
		k, ok := canonicalKeyAlgorithm(v)
		if !ok {
			return s, app.UsageErrf("config.yaml: defaults.aws.acm.default_key_algorithm %q: expected one of %s", v, strings.Join(acmKeyAlgorithms, ", "))
		}
		s.keyAlgorithm = k
	}
	if v, err := cfg.DefaultStrings(profile, platform.AWS, "acm.default_key_types"); err != nil {
		return s, app.UsageErrf("config.yaml: %v", err)
	} else if len(v) > 0 {
		kt, err := parseKeyTypes("config.yaml: defaults.aws.acm.default_key_types", v)
		if err != nil {
			return s, err
		}
		s.keyTypes = kt
	}
	if v, err := cfg.DefaultString(profile, platform.AWS, "acm.wildcard"); err != nil {
		return s, app.UsageErrf("config.yaml: %v", err)
	} else if v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return s, app.UsageErrf("config.yaml: defaults.aws.acm.wildcard %q: expected true or false", v)
		}
		s.wildcard = b
	}
	return s, nil
}

// parseKeyTypes checks key algorithms and returns them in ACM's spelling,
// without repeats.
func parseKeyTypes(what string, values []string) ([]string, error) {
	var out []string
	for _, v := range values {
		k, ok := canonicalKeyAlgorithm(v)
		if !ok {
			return nil, app.UsageErrf("%s %q: expected one of %s", what, v, strings.Join(acmKeyAlgorithms, ", "))
		}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out, nil
}

// parseStatuses checks certificate states (any case).
func parseStatuses(values []string) ([]string, error) {
	var out []string
	for _, v := range values {
		s := strings.ToUpper(strings.TrimSpace(v))
		if !slices.Contains(acmStatuses, s) {
			return nil, app.UsageErrf("--status %q: expected one of %s", v, strings.Join(acmStatuses, ", "))
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// checkCertName checks a name of a certificate request the way ACM does
// (letters, digits and hyphens in labels of at most 63 characters, no
// hyphen first or last, at least two labels, an optional leading "*.").
func checkCertName(what, name string) error {
	bad := func(why string) error { return app.UsageErrf("%s %q: %s", what, name, why) }
	switch {
	case name == "":
		return app.UsageErrf("%s is empty", what)
	case strings.Contains(name, "://") || strings.ContainsAny(name, "/ \t"):
		return bad("expected a domain name, without a scheme, a path or spaces")
	case len(name) > 253:
		return bad("longer than 253 characters")
	}
	rest := strings.TrimPrefix(name, "*.")
	labels := strings.Split(rest, ".")
	if len(labels) < 2 {
		return bad("expected at least two labels (example.com)")
	}
	for i, l := range labels {
		if l == "" || len(l) > 63 {
			return bad("every label must have 1 to 63 characters")
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return bad("a label may not begin or end with a hyphen")
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				if r == '*' {
					return bad("only a single leading *. is allowed")
				}
				return bad(fmt.Sprintf("%q is not allowed (letters, digits and hyphens only)", r))
			}
		}
		if i == len(labels)-1 && len(l) < 2 {
			return bad("the last label must have at least 2 characters")
		}
	}
	return nil
}

// certDomainArg normalizes the <domain> argument of get and request: no
// trailing dot, lowercase, and a leading "*." removed (wildcard reports
// whether there was one).
func certDomainArg(s string) (domain string, wildcard bool, err error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	d, wildcard = strings.CutPrefix(d, "*.")
	if strings.HasPrefix(d, "*") {
		return "", false, app.UsageErrf("domain %q: only a single leading *. is allowed", s)
	}
	if err := checkCertName("domain", d); err != nil {
		return "", false, err
	}
	return d, wildcard, nil
}

// parseACMTags parses --tag key=value flags.
func parseACMTags(args []string) (map[string]string, error) {
	out := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, app.UsageErrf("--tag %q: expected key=value", a)
		}
		out[k] = v
	}
	return out, nil
}

// ------------------------------------------------------------ views

func timeStr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// acmRow is a certificate of a list.
type acmRow struct {
	ARN          string     `json:"arn" yaml:"arn"`
	Domain       string     `json:"domain" yaml:"domain"`
	Status       string     `json:"status" yaml:"status"`
	Type         string     `json:"type" yaml:"type"`
	KeyAlgorithm string     `json:"key_algorithm" yaml:"key_algorithm"`
	InUse        bool       `json:"in_use" yaml:"in_use"`
	NotAfter     *time.Time `json:"not_after" yaml:"not_after"`
	CreatedAt    *time.Time `json:"created_at" yaml:"created_at"`
	Profile      string     `json:"profile" yaml:"profile"`
	Region       string     `json:"region" yaml:"region"`
	// Account is the AWS account of the certificate (from its ARN).
	Account string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
}

func acmRowOf(profile string, c platform.Certificate) acmRow {
	r := acmRow{ARN: c.ID, Domain: c.Domain, Status: c.Status, Type: c.Type, KeyAlgorithm: normalizeKeyAlgorithm(c.KeyAlgorithm), InUse: c.InUse,
		NotAfter: c.NotAfter, CreatedAt: c.CreatedAt, Profile: profile, Region: c.Region}
	if a, ok := parseACMARN(c.ID); ok {
		r.Account = a.Account
	}
	return r
}

// acmListGridOf is acmListGrid with the account of each certificate when
// the login covers several accounts.
func acmListGridOf(v accountView, rows []acmRow) output.Grid {
	accounts := make([]string, len(rows))
	for i, r := range rows {
		accounts[i] = r.Account
	}
	return v.withAccounts(acmListGrid(rows), accounts)
}

func acmListGrid(rows []acmRow) output.Grid {
	g := output.Grid{Headers: []string{"DOMAIN", "STATUS", "TYPE", "KEY", "EXPIRES", "REGION", "ARN"}, Empty: "no certificates",
		Context: []string{"REGION"}, Optional: []string{"KEY", "EXPIRES"}}
	for _, r := range rows {
		g.Rows = append(g.Rows, []string{r.Domain, r.Status, r.Type, r.KeyAlgorithm, timeStr(r.NotAfter), r.Region, r.ARN})
	}
	return g
}

// acmValidationView is a DNS validation record in the output.
type acmValidationView struct {
	Domain           string `json:"domain" yaml:"domain"`
	ValidationStatus string `json:"validation_status" yaml:"validation_status"`
	Name             string `json:"name" yaml:"name"`
	Type             string `json:"type" yaml:"type"`
	Value            string `json:"value" yaml:"value"`
}

// validationViews returns the published validation records, one per
// distinct record (the wildcard and the bare name share theirs), as AWS
// reports them (trailing dot and case kept).
func validationViews(recs []platform.ValidationRecord) []acmValidationView {
	out := []acmValidationView{}
	seen := map[string]bool{}
	for _, v := range recs {
		if !v.Ready() {
			continue
		}
		key := strings.ToLower(v.Name) + "|" + strings.ToUpper(v.Type) + "|" + strings.ToLower(v.Value)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, acmValidationView{Domain: v.Domain, ValidationStatus: v.Status, Name: v.Name, Type: v.Type, Value: v.Value})
	}
	return out
}

func validationGrid(views []acmValidationView) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "VALUE", "STATUS", "DOMAIN"}, Empty: "no validation records published yet"}
	for _, v := range views {
		g.Rows = append(g.Rows, []string{v.Name, v.Type, v.Value, v.ValidationStatus, v.Domain})
	}
	return g
}

// acmDetail is the output of certificate get.
type acmDetail struct {
	ARN                string               `json:"arn" yaml:"arn"`
	Domain             string               `json:"domain" yaml:"domain"`
	SANs               []string             `json:"sans" yaml:"sans"`
	Status             string               `json:"status" yaml:"status"`
	Type               string               `json:"type" yaml:"type"`
	KeyAlgorithm       string               `json:"key_algorithm" yaml:"key_algorithm"`
	Issuer             string               `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	CreatedAt          *time.Time           `json:"created_at" yaml:"created_at"`
	IssuedAt           *time.Time           `json:"issued_at" yaml:"issued_at"`
	NotBefore          *time.Time           `json:"not_before" yaml:"not_before"`
	NotAfter           *time.Time           `json:"not_after" yaml:"not_after"`
	RenewalEligibility string               `json:"renewal_eligibility,omitempty" yaml:"renewal_eligibility,omitempty"`
	InUseBy            []string             `json:"in_use_by" yaml:"in_use_by"`
	FailureReason      string               `json:"failure_reason,omitempty" yaml:"failure_reason,omitempty"`
	ValidationRecords  *[]acmValidationView `json:"validation_records,omitempty" yaml:"validation_records,omitempty"`
	Profile            string               `json:"profile" yaml:"profile"`
	Region             string               `json:"region" yaml:"region"`
	Cached             bool                 `json:"cached" yaml:"cached"`
}

func acmDetailOf(profile string, c *platform.Certificate, cached, withRecords bool) acmDetail {
	d := acmDetail{ARN: c.ID, Domain: c.Domain, SANs: c.Names, Status: c.Status, Type: c.Type, KeyAlgorithm: normalizeKeyAlgorithm(c.KeyAlgorithm),
		Issuer: c.Issuer, CreatedAt: c.CreatedAt, IssuedAt: c.IssuedAt, NotBefore: c.NotBefore, NotAfter: c.NotAfter,
		RenewalEligibility: c.RenewalEligibility, InUseBy: c.InUseBy, FailureReason: c.FailureReason, Profile: profile, Region: c.Region, Cached: cached}
	if d.SANs == nil {
		d.SANs = []string{}
	}
	if d.InUseBy == nil {
		d.InUseBy = []string{}
	}
	if withRecords {
		v := validationViews(c.Validation)
		d.ValidationRecords = &v
	}
	return d
}

func acmDetailGrid(d acmDetail) output.Grid {
	return output.KV(
		"DOMAIN", d.Domain,
		"ARN", d.ARN,
		"SANS", dashIfEmpty(strings.Join(d.SANs, ", ")),
		"STATUS", d.Status,
		"TYPE", d.Type,
		"KEY", d.KeyAlgorithm,
		"ISSUER", dashIfEmpty(d.Issuer),
		"CREATED", timeStr(d.CreatedAt),
		"ISSUED", timeStr(d.IssuedAt),
		"NOT BEFORE", timeStr(d.NotBefore),
		"NOT AFTER", timeStr(d.NotAfter),
		"RENEWAL", dashIfEmpty(d.RenewalEligibility),
		"IN USE BY", dashIfEmpty(strings.Join(d.InUseBy, ", ")),
		"FAILURE", dashIfEmpty(d.FailureReason),
		"REGION", d.Region,
		"PROFILE", d.Profile,
	)
}

// renderValidationBlock prints the validation records after a table.
func renderValidationBlock(rt *app.Runtime, views []acmValidationView) error {
	if rt.Format() != output.Table {
		return nil
	}
	fmt.Fprintln(rt.Stdout, "\n# validation records")
	return output.RenderGrid(rt.Stdout, "", validationGrid(views))
}

// noteDNSEnsure prints the `dns ensure` commands that write the validation
// records, and why they must stay. `dns ensure <domain>` reads record names
// relative to the zone serving <domain>, which may be a parent of it, so
// the names are written in full (without the trailing dot): a name that
// ends with the zone is taken as is. Records of a name outside domain (a
// --san of another domain) get a command of their own.
func noteDNSEnsure(rt *app.Runtime, domain string, c *platform.Certificate) {
	domain = platform.NormalizeDomain(domain)
	var order []string
	groups := map[string][]platform.ValidationRecord{}
	for _, v := range c.Validation {
		if !v.Ready() {
			continue
		}
		base := platform.NormalizeDomain(strings.TrimPrefix(strings.TrimSpace(v.Domain), "*."))
		if base == "" || base == domain || strings.HasSuffix(base, "."+domain) {
			base = domain
		}
		if _, ok := groups[base]; !ok {
			order = append(order, base)
		}
		groups[base] = append(groups[base], v)
	}
	seen := map[string]bool{}
	printed := false
	for _, base := range order {
		var args []string
		for _, s := range platform.ACMValidationRecords("", groups[base]) {
			key := strings.ToLower(s.Inline())
			if seen[key] {
				continue
			}
			seen[key] = true
			args = append(args, "--record "+s.Inline())
		}
		if len(args) == 0 {
			continue
		}
		rt.Infof("write the validation records with: polyctl dns ensure %s %s", base, strings.Join(args, " "))
		printed = true
	}
	if printed {
		rt.Infof("note: keep the validation records in DNS while the certificate is in use: ACM renews it through them")
	}
}

// ------------------------------------------------------------ inventory

// storeCert writes a certificate to the inventory, as a row of the account
// its ARN names; not for a disabled account.
func storeCert(ctx context.Context, rt *app.Runtime, profile string, c platform.Certificate) {
	if c.ID == "" || c.ID == platform.Pending {
		return
	}
	res := acmRecord(c).resource()
	if a, ok := parseACMARN(c.ID); ok && a.Account != "" {
		if accountDisabled(ctx, rt, profile, a.Account) {
			return
		}
		res = stampRows(a.Account, []platform.Resource{res})[0]
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResCertificate}, res, cfg.TTLFor(platform.ResCertificate))
}

func dropCert(ctx context.Context, rt *app.Runtime, profile, arn string) {
	if db, err := rt.DB(); err == nil {
		_ = db.Delete(ctx, inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResCertificate}, platform.ResCertificate, arn)
	}
}

// certHit is a certificate of the inventory and the profile that holds it.
type certHit struct {
	profile string
	account string
	cert    platform.Certificate
}

// certInventoryHits returns the cached certificates of the accounts that
// match. When none does, the stale certificate sets (all of them with
// --refresh, none with --offline) are synced once and the lookup repeated;
// an account that could not be synced is returned as the error when still
// nothing matches (it may hold the certificate).
func certInventoryHits(ctx context.Context, rt *app.Runtime, accounts []config.AccountRef, what string, match func(profile string, c acmCertificate) bool) ([]certHit, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	lookup := func() ([]certHit, error) {
		var out []certHit
		for _, a := range accounts {
			rows, err := db.List(ctx, inventory.Query{Platform: platform.AWS, Profile: a.Profile, Type: platform.ResCertificate})
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				var c acmCertificate
				if r.Decode(&c) != nil {
					continue
				}
				if c.ARN == "" {
					c.ARN = r.ID
				}
				account := c.Account
				if account == "" {
					account = rowAccount(r)
				}
				if p, ok := parseACMARN(c.ARN); account == "" && ok {
					account = p.Account
				}
				if match(a.Profile, c) && keepAccount(ctx, rt, a.Profile, account) {
					out = append(out, certHit{profile: a.Profile, account: account, cert: c.certificate()})
				}
			}
		}
		return out, nil
	}
	hits, err := lookup()
	if err != nil || len(hits) > 0 {
		return hits, err
	}
	if rt.Flags.Offline {
		// No data at all is a set that was never synced, as for list.
		for _, a := range accounts {
			st, err := db.GetState(ctx, inventory.Set{Platform: a.Platform, Profile: a.Profile, Type: platform.ResCertificate})
			if err != nil {
				return nil, err
			}
			if st != nil {
				return nil, nil
			}
		}
		return nil, fmt.Errorf("%w: certificate for the selected AWS accounts is not in the local inventory", inventory.ErrNeverSynced)
	}
	var stale []config.AccountRef
	for _, a := range accounts {
		st, err := db.GetState(ctx, inventory.Set{Platform: a.Platform, Profile: a.Profile, Type: platform.ResCertificate})
		if err != nil {
			return nil, err
		}
		if rt.Flags.Refresh || !st.Fresh(time.Now()) {
			stale = append(stale, a)
		}
	}
	if len(stale) == 0 {
		return nil, nil
	}
	rt.Infof("looking up %s: syncing the certificates of %d account(s)...", what, len(stale))
	var syncErr error
	for _, a := range stale {
		reps, err := rt.SyncAccount(ctx, a, []platform.ResourceType{platform.ResCertificate})
		if err == nil {
			for _, r := range reps {
				if r.Err != nil {
					err = r.Err
					break
				}
			}
		}
		if err != nil {
			rt.Infof("warning: sync %s: %v", a.Label(), err)
			if syncErr == nil {
				syncErr = fmt.Errorf("sync %s: %w", a.Label(), err)
			}
		}
	}
	if hits, err = lookup(); err != nil {
		return nil, err
	}
	if len(hits) == 0 && syncErr != nil {
		return nil, fmt.Errorf("cannot tell where %s is: %w", what, syncErr)
	}
	return hits, nil
}

// acmProfileForAccount returns the AWS profile of the account id of an ARN:
// --profile when given, the only AWS account, the profile whose metadata
// or cached certificates name the account id, else the profile whose
// credentials belong to it (asked live). Several profiles of that account
// are the same target: the first by name is used and named in a note. No profile of that account is ErrNotFound.
func acmProfileForAccount(ctx context.Context, rt *app.Runtime, account string) (string, error) {
	if rt.Flags.Profile != "" {
		return rt.ProfileFor(platform.AWS)
	}
	accounts, err := awsAccounts(rt)
	if err != nil {
		return "", err
	}
	if len(accounts) == 1 {
		return accounts[0].Profile, nil
	}
	var hits []string
	for _, a := range accounts {
		if l, err := loginOf(ctx, rt, a.Profile); err == nil && l.Reaches(account) {
			hits = append(hits, a.Profile)
		}
	}
	if len(hits) == 0 {
		if db, err := rt.DB(); err == nil {
			for _, a := range accounts {
				rows, _ := db.List(ctx, inventory.Query{Platform: platform.AWS, Profile: a.Profile, Type: platform.ResCertificate})
				for _, r := range rows {
					if p, ok := parseACMARN(r.ID); ok && p.Account == account {
						hits = append(hits, a.Profile)
						break
					}
				}
			}
		}
	}
	if len(hits) == 0 && !rt.Flags.Offline {
		for _, a := range accounts {
			c, err := openProfile(ctx, rt, a.Profile)
			if err != nil {
				rt.Infof("warning: aws/%s: %v", a.Profile, err)
				continue
			}
			id, err := c.Verify(ctx)
			if err != nil {
				rt.Infof("warning: aws/%s: %v", a.Profile, err)
				continue
			}
			if id.Account == account {
				hits = append(hits, a.Profile)
			}
		}
	}
	switch len(hits) {
	case 0:
		return "", fmt.Errorf("%w: no selected AWS profile belongs to account %s (pass --profile)", platform.ErrNotFound, account)
	case 1:
		return hits[0], nil
	}
	// Several profiles of one AWS account reach the same certificate:
	// nothing tells targets apart, so nothing is asked: the first by name
	// is used.
	slices.Sort(hits)
	use := hits[0]
	rt.Infof("note: the profiles %s belong to AWS account %s; using aws/%s (pass --profile <name> for another)", strings.Join(hits, ", "), account, use)
	return use, nil
}

// ---------------------------------------------------------------- list

func acmListCmd(rt *app.Runtime) *cobra.Command {
	var keyTypes, statuses []string
	var domain, region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the ACM certificates of a region",
		Long: help(docACM,
			`List the ACM certificates of your default region, with their domain,
state, type, key algorithm and expiry date.`,
			app.HelpFill(regionListHelp("certificates", "--region <region> asks")+" --region all lists every region the inventory holds."),
			`Filters:
  --key-type  key algorithms, such as RSA_4096 (default:
              EC_secp384r1, EC_prime256v1 and RSA_2048)
  --status    states, such as ISSUED or PENDING_VALIDATION
  --domain    certificates whose main name is the domain or its
              wildcard

Give several key algorithms or states separated by commas.`),
		Example: `  polyctl aws acm certificate list

  # the issued certificates of us-east-1, as JSON
  polyctl aws acm certificate list --region us-east-1 --status ISSUED -o json

  # the certificates of one domain, in every region
  polyctl aws acm certificate list --domain example.com --region all`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			settings, err := acmDefaults(rt, profile)
			if err != nil {
				return err
			}
			kt := settings.keyTypes
			if len(keyTypes) > 0 {
				if kt, err = parseKeyTypes("--key-type", keyTypes); err != nil {
					return err
				}
			}
			st, err := parseStatuses(statuses)
			if err != nil {
				return err
			}
			if domain != "" {
				if domain, _, err = certDomainArg(domain); err != nil {
					return err
				}
			}
			all := region == "all"
			if region != "" && !all && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1, or all", region)
			}
			// The inventory holds the key types of the SDK only; others
			// are asked live.
			live := region != "" && !all
			for _, k := range kt {
				if !slices.Contains(acmSyncKeyTypes, k) {
					live = true
				}
			}
			var certs []platform.Certificate
			where := "aws/" + profile
			cached := false
			if live {
				if rt.Flags.Offline {
					return app.ErrOffline
				}
				c, err := openProfile(ctx, rt, profile)
				if err != nil {
					return err
				}
				regions := []string{c.regionOr(region)}
				if all {
					if regions, err = c.enabledRegions(ctx); err != nil {
						return err
					}
				} else {
					where += "/" + regions[0]
				}
				for _, r := range regions {
					got, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: r, KeyTypes: kt, Statuses: st})
					if err != nil {
						return err
					}
					for _, cert := range got {
						storeCert(ctx, rt, profile, cert)
					}
					certs = append(certs, got...)
				}
			} else {
				set := inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResCertificate}
				listRegion := ""
				rows, fromCache, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
					c, err := openLogin(ctx, rt)
					if err != nil {
						return nil, err
					}
					listRegion = c.region
					return c.Sync(ctx, platform.ResCertificate)
				})
				if err != nil {
					return err
				}
				cached = fromCache
				if listRegion == "" {
					listRegion = profileRegion(rt, profile)
				}
				if !all && listRegion != "" {
					where += "/" + listRegion
				}
				view := viewOf(ctx, rt, profile, listRegion)
				for _, r := range rows {
					var a acmCertificate
					if err := r.Decode(&a); err != nil {
						return fmt.Errorf("decode cached certificate %s: %w", r.ID, err)
					}
					account := a.Account
					if p, ok := parseACMARN(r.ID); account == "" && ok {
						account = p.Account
					}
					if !view.keep(account) {
						continue
					}
					if want := view.regionOf(account, false); !all && want != "" && a.Region != "" && a.Region != want {
						continue
					}
					c := a.certificate()
					if !slices.Contains(kt, normalizeKeyAlgorithm(c.KeyAlgorithm)) {
						continue
					}
					if len(st) > 0 && !slices.Contains(st, c.Status) {
						continue
					}
					certs = append(certs, c)
				}
			}
			rows := []acmRow{}
			for _, c := range certs {
				if domain != "" && !certMatchesDomain(c, domain) {
					continue
				}
				rows = append(rows, acmRowOf(profile, c))
			}
			slices.SortFunc(rows, func(a, b acmRow) int {
				return strings.Compare(a.Domain+"|"+a.Region+"|"+a.ARN, b.Domain+"|"+b.Region+"|"+b.ARN)
			})
			// The region is a column of the table, or in its heading when
			// every certificate shares it: the title names the profile only.
			title := listTitle(len(rows), "certificate", "certificates", "aws/"+profile, cached)
			if len(rows) == 0 {
				if cached {
					rt.Infof("certificates via %s (local inventory)", where)
				}
				rt.Infof("no certificates via %s", where)
				title = ""
			}
			v := viewOf(ctx, rt, profile, "")
			return rt.RenderTitled(title, rows, func() output.Grid { return acmListGridOf(v, rows) })
		}),
	}
	cmd.Flags().StringSliceVar(&keyTypes, "key-type", nil, "only these key algorithms, "+certKeyTypeHint)
	app.FlagValue(cmd.Flags(), "key-type", "types")
	cmd.Flags().StringSliceVar(&statuses, "status", nil, "only certificates in these states, comma-separated, such as ISSUED,EXPIRED")
	app.FlagValue(cmd.Flags(), "status", "statuses")
	cmd.Flags().StringVar(&domain, "domain", "", "only certificates whose main name is this domain or its wildcard")
	cmd.Flags().StringVar(&region, "region", "", "region to list instead of your default region, or all for every region")
	return cmd
}

// ----------------------------------------------------------------- get

func acmGetCmd(rt *app.Runtime) *cobra.Command {
	var keyTypes []string
	var region string
	var withRecords bool
	cmd := &cobra.Command{
		Use:   "get <domain|arn>",
		Short: "Show an ACM certificate, by domain or ARN",
		Long: help(docACM,
			`Show one ACM certificate: its names, state, key algorithm, validity and
the resources that use it. While it waits for validation, the DNS
records that validate it are shown too.`,
			`Which certificate:
  <arn>     that certificate, in its own account and region
  <domain>  the certificate whose main name is the domain or its
            wildcard; polyctl finds its account and region itself`,
			`Of several certificates of a domain the best one is shown: an issued
one first, then the one that expires last. "list --domain" shows all.`,
			`On a terminal:
  Leave the argument out to choose the certificate from a list. You
  also choose when a domain has certificates in several accounts or
  regions.

In scripts:
  Such a domain is exit code 5: pass --profile, --region or the ARN.`,
			`Write the validation records with "polyctl dns ensure" within 72 hours
of the request, and keep them: ACM renews the certificate through them.`),
		Example: `  polyctl aws acm certificate get example.com

  # by ARN, with its validation records, as JSON
  polyctl aws acm certificate get "$CERT_ARN" --validation-records -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 0 {
				// The interactive flow: a certificate of the inventory.
				arn, err := rt.PickResource(ctx, app.ResourcePick{Platform: platform.AWS, Kind: platform.ResCertificate,
					Title: "Certificate", Arg: "<domain|arn>", What: "ACM certificate",
					Filter: func(r inventory.Resource) bool {
						var c acmCertificate
						return r.Decode(&c) == nil && c.ARN != "" && (region == "" || c.Region == region)
					},
					Label: func(r inventory.Resource) string {
						var c acmCertificate
						_ = r.Decode(&c)
						return certOptionLabel(c.certificate(), "aws/"+r.Profile+"/"+c.Region)
					},
					Value: func(r inventory.Resource) string { return r.ID }})
				if err != nil {
					return err
				}
				args = []string{arn}
			}
			ref := strings.TrimSpace(args[0])
			if region != "" && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1", region)
			}
			var profile string
			var found *platform.Certificate
			cached := rt.Flags.Offline
			if strings.HasPrefix(ref, "arn:") {
				a, ok := parseACMARN(ref)
				if !ok {
					return app.UsageErrf("%q is not an ACM certificate ARN (arn:aws:acm:<region>:<account-id>:certificate/<id>)", ref)
				}
				if region != "" && region != a.Region {
					return app.UsageErrf("--region %s differs from the region of %s (%s)", region, ref, a.Region)
				}
				if rt.Flags.Offline {
					accounts, err := awsAccounts(rt)
					if err != nil {
						return err
					}
					hits, err := certInventoryHits(ctx, rt, accounts, "certificate "+ref, func(_ string, c acmCertificate) bool { return c.ARN == ref })
					if err != nil {
						return err
					}
					if len(hits) == 0 {
						return fmt.Errorf("%w: certificate %s is not in the local inventory (retry without --offline)", platform.ErrNotFound, ref)
					}
					profile, found = hits[0].profile, &hits[0].cert
				} else {
					var err error
					if profile, err = acmProfileForAccount(ctx, rt, a.Account); err != nil {
						return err
					}
					c, err := openAccount(ctx, rt, profile, a.Account)
					if err != nil {
						return err
					}
					if found, err = c.DescribeCertificate(ctx, a.Region, ref); err != nil {
						if errors.Is(err, platform.ErrNotFound) {
							dropCert(ctx, rt, profile, ref)
						}
						return err
					}
					storeCert(ctx, rt, profile, *found)
				}
			} else {
				domain, _, err := certDomainArg(ref)
				if err != nil {
					return err
				}
				var settings acmSettings
				var hits []certHit
				if region != "" {
					if rt.Flags.Offline {
						return app.ErrOffline
					}
					// Every account of every profile is asked in that region.
					logins, err := awsAccounts(rt)
					if err != nil {
						return err
					}
					var failure error
					for _, login := range logins {
						if settings, err = acmDefaults(rt, login.Profile); err != nil {
							return err
						}
						kt := settings.keyTypes
						if len(keyTypes) > 0 {
							if kt, err = parseKeyTypes("--key-type", keyTypes); err != nil {
								return err
							}
						}
						scopes, err := scopesOf(ctx, rt, []config.AccountRef{login})
						if err != nil {
							return err
						}
						for _, sc := range scopes {
							certs, err := sc.c.ListCertificates(ctx, platform.CertificateFilter{Region: region, KeyTypes: kt})
							if err != nil {
								if len(logins) == 1 && len(scopes) == 1 {
									return err
								}
								rt.Infof("warning: looking up the certificate of %s in %s: %v", domain, sc, err)
								if failure == nil {
									failure = fmt.Errorf("%s: %w", sc, err)
								}
								continue
							}
							for _, cert := range certs {
								storeCert(ctx, rt, login.Profile, cert)
								if certMatchesDomain(cert, domain) {
									hits = append(hits, certHit{profile: login.Profile, account: sc.account, cert: cert})
								}
							}
						}
					}
					if len(hits) == 0 && failure != nil {
						// An account that could not be asked may hold it.
						return fmt.Errorf("cannot tell where the certificate of %s is: %w", domain, failure)
					}
				} else {
					accounts, err := awsAccounts(rt)
					if err != nil {
						return err
					}
					// The key types of each login, from its own defaults
					// unless --key-type names them.
					kts := map[string][]string{}
					for _, a := range accounts {
						if _, ok := kts[a.Profile]; ok {
							continue
						}
						if settings, err = acmDefaults(rt, a.Profile); err != nil {
							return err
						}
						kt := settings.keyTypes
						if len(keyTypes) > 0 {
							if kt, err = parseKeyTypes("--key-type", keyTypes); err != nil {
								return err
							}
						}
						kts[a.Profile] = kt
					}
					hits, err = certInventoryHits(ctx, rt, accounts, "the certificate of "+domain, func(profile string, c acmCertificate) bool {
						return certMatchesDomain(c.certificate(), domain) && slices.Contains(kts[profile], normalizeKeyAlgorithm(c.KeyAlgorithm))
					})
					if err != nil {
						return err
					}
				}
				if len(hits) == 0 {
					return fmt.Errorf("%w: no certificate of domain %s in the selected AWS accounts (ACM certificates belong to one region: check --region; other key types need --key-type)", platform.ErrNotFound, domain)
				}
				groups := map[string]bool{}
				var names, profiles, accts, regions []string
				for _, h := range hits {
					groups[h.profile+"/"+h.account+"/"+h.cert.Region] = true
					names = append(names, fmt.Sprintf("aws/%s/%s (%s)", h.profile, parentOf(h.account, h.cert.Region), h.cert.ID))
					profiles, accts, regions = append(profiles, h.profile), append(accts, h.account), append(regions, h.cert.Region)
				}
				best := pickCertificate(certsOf(hits))
				profile = hits[0].profile
				account := hits[0].account
				for _, h := range hits {
					if h.cert.ID == best.ID {
						profile, account = h.profile, h.account
					}
				}
				if len(groups) > 1 {
					slices.Sort(names)
					amb := &app.AmbiguousError{What: "certificate of " + domain, Candidates: names, Hint: ambiguityHint(profiles, accts, regions, "")}
					// The interactive flow asks which one.
					h, err := app.OneOf(rt, amb, hits, func(h certHit) string {
						return certOptionLabel(h.cert, "aws/"+h.profile+"/"+parentOf(h.account, h.cert.Region))
					})
					if err != nil {
						return err
					}
					best, profile, account = h.cert, h.profile, h.account
				}
				found = &best
				if !rt.Flags.Offline {
					c, err := openAccount(ctx, rt, profile, account)
					if err != nil {
						return err
					}
					if found, err = c.DescribeCertificate(ctx, best.Region, best.ID); err != nil {
						if errors.Is(err, platform.ErrNotFound) {
							dropCert(ctx, rt, profile, best.ID)
						}
						return err
					}
					storeCert(ctx, rt, profile, *found)
				}
			}
			pending := found.Status == acmPendingValidation
			show := (withRecords || pending) && !cached
			if (withRecords || pending) && cached {
				rt.Infof("note: the local inventory holds no validation records; run without --offline to read them")
			}
			if found.Type == acmImported && withRecords {
				rt.Infof("note: %s is an imported certificate: it has no DNS validation records", found.ID)
			}
			if pending && !cached {
				left := ""
				if found.CreatedAt != nil {
					if h := int(found.CreatedAt.Add(acmValidationWindow).Sub(acmClock.Now()).Hours()); h >= 0 {
						left = fmt.Sprintf(" (requested %s: about %d hours left)", timeStr(found.CreatedAt), h)
					}
				}
				rt.Infof("note: certificate %s waits for DNS validation; unvalidated within 72 hours it becomes VALIDATION_TIMED_OUT and has to be requested again%s", found.ID, left)
				noteDNSEnsure(rt, strings.TrimPrefix(strings.ToLower(found.Domain), "*."), found)
			}
			d := acmDetailOf(profile, found, cached, show)
			if err := rt.Render(d, func() output.Grid { return acmDetailGrid(d) }); err != nil {
				return err
			}
			if show {
				return renderValidationBlock(rt, *d.ValidationRecords)
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&keyTypes, "key-type", nil, "only these key algorithms, "+certKeyTypeHint)
	app.FlagValue(cmd.Flags(), "key-type", "types")
	cmd.Flags().StringVar(&region, "region", "", "look the domain up in this region only, in every enabled account of every profile")
	cmd.Flags().BoolVar(&withRecords, "validation-records", false, "show the DNS validation records, even of a certificate that is issued")
	return cmd
}

func certsOf(hits []certHit) []platform.Certificate {
	out := make([]platform.Certificate, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.cert)
	}
	return out
}
