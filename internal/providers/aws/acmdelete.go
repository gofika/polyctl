package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// acmSummaryNames is how many names of a certificate a listing has at
// most; the names of one with more are not all in the inventory.
const acmSummaryNames = 100

func acmDeleteCmd(rt *app.Runtime) *cobra.Command {
	var keyTypes []string
	var region string
	cmd := &cobra.Command{
		Use:   "delete <domain|arn>",
		Short: "Delete an ACM certificate that nothing uses",
		Long: help(docACM,
			`Delete one ACM certificate, of any key algorithm. One that is in use is
refused, with the resources that use it: give them another certificate
first.`,
			`Which certificate:
  <arn>     that certificate, in its own account and region
  <domain>  the certificate whose main name is the domain or its
            wildcard; polyctl finds its account and region itself`,
			`DNS is not changed. The validation record of the certificate is named
with its delete command when no other certificate of the account needs
it.`,
			`On a terminal:
  Leave the argument out to choose the certificate from a list. You
  also choose when a domain has several. The certificate is shown and
  you confirm.

In scripts:
  --yes is required (exit code 2 without it). A domain with several
  certificates is exit code 5: pass the ARN or --key-type.`),
		Example: `  polyctl aws acm certificate delete example.com

  # the P-256 certificate of a domain that has a P-384 one as well
  polyctl aws acm certificate delete example.com --key-type EC_prime256v1

  # in a script, by ARN
  polyctl aws acm certificate delete "$CERT_ARN" --yes`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeCert(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if region != "" && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1", region)
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			args, err := app.ArgOr(args, func() (string, error) { return pickCertARN(ctx, rt, region) })
			if err != nil {
				return err
			}
			ref := strings.TrimSpace(args[0])
			if !rt.DryRun() {
				if err := rt.CanConfirm("delete certificate " + ref); err != nil {
					return err
				}
			}
			profile, cert, err := certToDelete(ctx, rt, ref, certQuery{region: region, keyTypes: keyTypes, anyKey: true})
			if err != nil {
				return err
			}
			return deleteCert(ctx, rt, profile, cert)
		},
	}
	cmd.Flags().StringSliceVar(&keyTypes, "key-type", nil, "only these key algorithms, comma-separated, such as EC_prime256v1 (default: every one)")
	app.FlagValue(cmd.Flags(), "key-type", "types")
	cmd.Flags().StringVar(&region, "region", "", "look the domain up in this region only, in every enabled account of every profile")
	return cmd
}

// certToDelete finds the one certificate ref (a domain or an ARN) names and
// reads it live. Several certificates of a domain are never settled by
// which one is better: a terminal asks, scripts get exit code 5.
func certToDelete(ctx context.Context, rt *app.Runtime, ref string, q certQuery) (string, *platform.Certificate, error) {
	if strings.HasPrefix(ref, "arn:") {
		a, err := certARNArg(ref, q.region)
		if err != nil {
			return "", nil, err
		}
		return readCertARN(ctx, rt, ref, a)
	}
	domain, _, err := certDomainArg(ref)
	if err != nil {
		return "", nil, err
	}
	hits, err := findCerts(ctx, rt, domain, q)
	if err != nil {
		return "", nil, err
	}
	if q.region == "" {
		// The inventory says where to look; what is there is asked live,
		// so a certificate requested since the last sync is not missed.
		if hits, err = listedHits(ctx, rt, domain, q, hits); err != nil {
			return "", nil, err
		}
		if len(hits) == 0 {
			return "", nil, fmt.Errorf("%w: the certificate of domain %s the local inventory had is gone (pass --refresh to look in every region again)", platform.ErrNotFound, domain)
		}
	}
	// Two profiles of one account reach one certificate: the first serves.
	seen := map[string]bool{}
	hits = slices.DeleteFunc(hits, func(h certHit) bool {
		dup := seen[h.cert.ID]
		seen[h.cert.ID] = true
		return dup
	})
	slices.SortStableFunc(hits, func(a, b certHit) int { return compareCertificates(a.cert, b.cert) })
	amb := &app.AmbiguousError{What: "certificate of " + domain, Hint: "pass the ARN of the one to delete, or --key-type, --region, --account or --profile where they tell them apart"}
	for _, h := range hits {
		amb.Candidates = append(amb.Candidates, fmt.Sprintf("aws/%s/%s %s %s (%s)", h.profile, parentOf(h.account, h.cert.Region), h.cert.Status, normalizeKeyAlgorithm(h.cert.KeyAlgorithm), h.cert.ID))
	}
	h, err := app.OneOf(rt, amb, hits, func(h certHit) string {
		return certOptionLabel(h.cert, "aws/"+h.profile+"/"+parentOf(h.account, h.cert.Region))
	})
	if err != nil {
		return "", nil, err
	}
	cert, err := readCert(ctx, rt, h.profile, h.account, h.cert.Region, h.cert.ID)
	return h.profile, cert, err
}

// listedHits lists the account and region of each hit live and returns the
// certificates of domain there; a hit that is gone leaves the inventory.
func listedHits(ctx context.Context, rt *app.Runtime, domain string, q certQuery, hits []certHit) ([]certHit, error) {
	var out []certHit
	asked := map[string]bool{}
	for _, h := range hits {
		place := h.profile + "/" + parentOf(h.account, h.cert.Region)
		if asked[place] {
			continue
		}
		asked[place] = true
		kt, err := q.keyTypesOf(rt, h.profile)
		if err != nil {
			return nil, err
		}
		c, err := openAccount(ctx, rt, h.profile, h.account)
		if err != nil {
			return nil, err
		}
		certs, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: h.cert.Region, KeyTypes: kt})
		if err != nil {
			return nil, err
		}
		for _, cert := range certs {
			if certMatchesDomain(cert, domain) {
				storeCert(ctx, rt, h.profile, cert)
				out = append(out, certHit{profile: h.profile, account: h.account, cert: cert})
			}
		}
	}
	for _, h := range hits {
		if !slices.ContainsFunc(out, func(o certHit) bool { return o.profile == h.profile && o.cert.ID == h.cert.ID }) {
			dropCert(ctx, rt, h.profile, h.cert.ID)
		}
	}
	return out, nil
}

// certInUseErr refuses to delete a certificate that is in use. ACM goes on
// listing a distribution for a while after it was deleted or took another
// certificate, so the distributions are asked: one that does not use the
// certificate any more needs time, not another command.
func certInUseErr(ctx context.Context, c *client, arn string, users []string) error {
	var former []string
	for _, u := range users {
		ref, err := parseDistRef(u)
		if err != nil || ref.id == "" {
			continue
		}
		// What cannot be read counts as in use, as ACM says.
		r, err := c.getDistribution(ctx, ref.id)
		if errors.Is(err, platform.ErrNotFound) || err == nil && r.d.Certificate != arn {
			former = append(former, u)
		}
	}
	if len(users) > 0 && len(former) == len(users) {
		return fmt.Errorf("certificate %s was not deleted: nothing uses it any more, but ACM still lists %s, which takes a few minutes to end; run the delete again then", arn, strings.Join(former, ", "))
	}
	users = slices.DeleteFunc(slices.Clone(users), func(u string) bool { return slices.Contains(former, u) })
	what := "AWS does not say by what"
	if len(users) > 0 {
		what = strings.Join(users, ", ")
	}
	msg := fmt.Sprintf("certificate %s is in use and was not deleted: %s", arn, what)
	if cmds := distCertCommands(users, "<domain|arn>"); len(cmds) > 0 {
		msg += "; give it another certificate with: " + strings.Join(cmds, "; ")
	}
	if len(former) > 0 {
		msg += "; ACM still lists " + strings.Join(former, ", ") + " as well, which does not use it any more"
	}
	return errors.New(msg + " (ACM may list a former user for a few more minutes)")
}

func deleteCert(ctx context.Context, rt *app.Runtime, profile string, cert *platform.Certificate) error {
	a, _ := parseACMARN(cert.ID)
	c, err := openAccount(ctx, rt, profile, a.Account)
	if err != nil {
		return err
	}
	if len(cert.InUseBy) > 0 {
		return certInUseErr(ctx, c, cert.ID, cert.InUseBy)
	}
	hints := unusedValidation(ctx, rt, c, profile, cert)

	rt.Infof("certificate %s", cert.ID)
	rt.Infof("  names    %s", joinOrNone(certNames(*cert)))
	rt.Infof("  state    %s, %s, %s", cert.Status, cert.Type, normalizeKeyAlgorithm(cert.KeyAlgorithm))
	rt.Infof("  expires  %s", timeStr(cert.NotAfter))
	rt.Infof("  where    %s", placeOf(c, profile, cert.Region))
	if !rt.DryRun() {
		ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete the certificate of %s (%s)?", cert.Domain, cert.ID), false)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: cancelled; certificate %s was not deleted", platform.ErrNothingToDo, cert.ID)
		}
	}

	var plan platform.Plan
	plan.Add(platform.Step{Resource: "certificate/" + cert.Domain, Action: platform.Deleted, ID: cert.ID, Desc: cert.ID, Apply: func(ctx context.Context) (platform.Change, error) {
		err := c.deleteACMCertificate(ctx, cert.Region, cert.ID)
		if err != nil && acmInUse(err) {
			// Something took it since it was read.
			var users []string
			if now, derr := c.DescribeCertificate(ctx, cert.Region, cert.ID); derr == nil {
				users = now.InUseBy
			}
			return platform.Change{}, certInUseErr(ctx, c, cert.ID, users)
		}
		if err != nil && !errors.Is(err, platform.ErrNotFound) {
			return platform.Change{}, err
		}
		forgetCert(ctx, rt, cert.ID)
		return platform.Change{}, nil
	}})
	target := platform.Target{Platform: platform.AWS, Profile: profile, Account: a.Account, Region: cert.Region}
	if err := rt.Ensure(ctx, "aws.acm.certificate.delete", target, &plan); err != nil {
		return err
	}
	for _, h := range hints {
		rt.Infof("%s", h)
	}
	return nil
}

// forgetCert removes a certificate from the inventory, from the rows of
// every profile that reaches it.
func forgetCert(ctx context.Context, rt *app.Runtime, arn string) {
	db, err := rt.DB()
	if err != nil {
		return
	}
	rows, _ := db.List(ctx, inventory.Query{Platform: platform.AWS, Type: platform.ResCertificate})
	for _, r := range rows {
		if r.ID == arn {
			dropCert(ctx, rt, r.Profile, arn)
		}
	}
}

// unusedValidation returns the messages about the DNS validation records of
// cert that nothing needs once it is deleted. ACM makes one record per
// domain name and account, so every certificate of the account that has the
// name, in any region, renews through the same one: a record another
// certificate needs is not named. The certificates are brought up to date
// for that; when they cannot be, no record is named and a note says so.
func unusedValidation(ctx context.Context, rt *app.Runtime, c *client, profile string, cert *platform.Certificate) []string {
	views := validationViews(cert.Validation)
	if cert.Type != acmAmazonIssued || len(views) == 0 {
		return nil
	}
	inUse, err := certNamesInUse(ctx, rt, c, profile, cert)
	if err != nil {
		rt.Infof("whether another certificate needs the validation records of %s is not known, so they are not named: %v", cert.ID, err)
		return nil
	}
	var out []string
	for _, v := range views {
		base := validatedName(v.Domain)
		if inUse(base) {
			continue
		}
		name := platform.NormalizeDomain(v.Name)
		found := false
		ptrs, err := dnsPointers(ctx, rt, v.Value)
		if err != nil {
			rt.Infof("looking up the validation record %s: %v", name, err)
		}
		for _, p := range ptrs {
			if platform.NormalizeDomain(p.rec.Name) == name {
				found = true
				out = append(out, fmt.Sprintf("no other certificate uses the validation record %s %s (%s/%s); delete it with: %s", name, v.Type, p.platform, p.profile, p.command()))
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("no other certificate uses the validation record %s %s, which the local inventory does not have; if it is in DNS, delete it with: polyctl dns delete %s %s %s", name, v.Type, base, name, v.Type))
		}
	}
	return out
}

// validatedName is the domain name a validation record is for: a wildcard
// shares the record of its parent.
func validatedName(name string) string {
	return platform.NormalizeDomain(strings.TrimPrefix(strings.TrimSpace(name), "*."))
}

// certNamesInUse returns a test of whether a certificate of the account of
// cert, other than cert, is validated for a domain name. The region of cert
// is listed live, the other regions are those of the inventory, synced when
// it is due.
func certNamesInUse(ctx context.Context, rt *app.Runtime, c *client, profile string, cert *platform.Certificate) (func(base string) bool, error) {
	logins, err := awsAccounts(rt)
	if err != nil {
		return nil, err
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	for _, login := range logins {
		if login.Profile != profile {
			continue
		}
		st, err := db.GetState(ctx, inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResCertificate})
		if err != nil {
			return nil, err
		}
		if !st.Fresh(time.Now()) {
			if err := syncCerts(ctx, rt, login); err != nil {
				return nil, err
			}
		}
	}
	others, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: cert.Region, KeyTypes: acmSyncKeyTypes})
	if err != nil {
		return nil, err
	}
	own, _ := parseACMARN(cert.ID)
	rows, err := db.List(ctx, inventory.Query{Platform: platform.AWS, Type: platform.ResCertificate})
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		var ac acmCertificate
		if a, ok := parseACMARN(r.ID); ok && a.Account == own.Account && a.Region != cert.Region && r.Decode(&ac) == nil {
			others = append(others, ac.certificate())
		}
	}
	return func(base string) bool {
		return slices.ContainsFunc(others, func(o platform.Certificate) bool {
			// One that expired or failed is not renewed any more.
			if o.ID == cert.ID || o.Type != acmAmazonIssued || statusRank(o.Status) > 2 {
				return false
			}
			return len(o.Names) >= acmSummaryNames || slices.ContainsFunc(append([]string{o.Domain}, o.Names...), func(n string) bool { return validatedName(n) == base })
		})
	}, nil
}

// distCertCommands are the commands that give cert (an ARN, or a
// placeholder) to the CloudFront distributions among the users of a
// certificate.
func distCertCommands(inUseBy []string, cert string) []string {
	var out []string
	for _, arn := range inUseBy {
		if ref, err := parseDistRef(arn); err == nil && ref.id != "" {
			out = append(out, "polyctl aws cloudfront distribution update "+ref.id+" --certificate "+cert)
		}
	}
	return out
}
