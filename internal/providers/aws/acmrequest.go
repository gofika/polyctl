package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// ------------------------------------------------------------- request

// acmRequestReport is the output of certificate request.
type acmRequestReport struct {
	platform.Report   `yaml:",inline"`
	ARN               string              `json:"arn" yaml:"arn"`
	ValidationRecords []acmValidationView `json:"validation_records" yaml:"validation_records"`
}

func acmRequestCmd(rt *app.Runtime) *cobra.Command {
	var sans, tagArgs []string
	var keyAlgorithm, region string
	var wildcard bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "request <domain>",
		Short: "Request a public ACM certificate validated through DNS",
		Long: help(docACM,
			`Request a public certificate for <domain> from ACM, validated through
DNS. It covers *.<domain> and <domain>, unless you say otherwise.`,
			`The command waits until ACM has published the validation records, then
prints them with the "polyctl dns ensure" command that writes them. It
writes no DNS itself, and it does not wait until the certificate is
issued: watch that with "certificate get".`,
			`Names:
  --wildcard=false  request <domain> alone
  --san <name>      add another name (repeatable)`,
			`A certificate with the same names and key algorithm that is pending or
issued is reused: nothing is requested, and its records are shown again.`,
			certRegionHelp,
			`On a terminal, leave <domain> out to choose it from your domains.`,
			`Keep the validation records while the certificate is in use: ACM renews
it through them. On Cloudflare they must not be proxied.`),
		Example: `  # *.example.com and example.com, for CloudFront
  polyctl aws acm certificate request example.com --region us-east-1

  # show what would be requested, and request nothing
  polyctl aws acm certificate request example.com --dry-run

  # one name, and another name beside it
  polyctl aws acm certificate request www.example.com --wildcard=false \
    --san api.example.com`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				// The interactive flow: a domain of the index (DNS zones and
				// registered domains of every platform), or another one,
				// typed and checked.
				d, err := rt.PickDomain(ctx, app.DomainPick{Title: "Domain of the certificate", Arg: "<domain>", Required: true,
					Another: func() (string, error) {
						return rt.AskInput("<domain>", "Domain of the certificate", "", func(s string) error {
							_, _, err := certDomainArg(s)
							return inline(err)
						})
					}})
				if err != nil {
					return err
				}
				args = []string{d}
			}
			domain, starred, err := certDomainArg(args[0])
			if err != nil {
				return err
			}
			if region != "" && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1", region)
			}
			tags, err := parseACMTags(tagArgs)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// What is requested follows the defaults of the profile:
			// the key algorithm, and whether the certificate is a
			// wildcard one.
			specOf := func(profile string) (alg, primary string, names []string, err error) {
				settings, err := acmDefaults(rt, profile)
				if err != nil {
					return "", "", nil, err
				}
				alg = settings.keyAlgorithm
				if cmd.Flags().Changed("key-algorithm") {
					var ok bool
					if alg, ok = canonicalKeyAlgorithm(keyAlgorithm); !ok {
						return "", "", nil, app.UsageErrf("--key-algorithm %q: expected one of %s", keyAlgorithm, strings.Join(acmKeyAlgorithms, ", "))
					}
				}
				wild := settings.wildcard
				if cmd.Flags().Changed("wildcard") {
					wild = wildcard
				}
				if starred && cmd.Flags().Changed("wildcard") && !wildcard {
					return "", "", nil, app.UsageErrf("%s asks for a wildcard certificate, which contradicts --wildcard=false", args[0])
				}
				wild = wild || starred
				primary, names = domain, []string{}
				if wild {
					primary, names = "*."+domain, []string{domain}
				}
				implicit := append([]string{primary}, names...)
				for _, s := range sans {
					s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
					if err := checkCertName("--san", s); err != nil {
						return "", "", nil, err
					}
					if slices.Contains(implicit, s) {
						return "", "", nil, app.UsageErrf("--san %s is already a name of the certificate (%s)", s, strings.Join(implicit, ", "))
					}
					if !slices.Contains(names, s) {
						names = append(names, s)
					}
				}
				return alg, primary, names, nil
			}
			// A flag or a default that does not fit stops the command
			// before anything is read.
			profiles, err := rt.ListProfiles(platform.AWS)
			if err != nil {
				return err
			}
			for _, p := range profiles {
				if _, _, _, err := specOf(p); err != nil {
					return err
				}
			}
			regionFlag := region
			// An account holds an equivalent certificate: one of primary,
			// of alg, pending or issued.
			holding := func(alg, primary string) func(ctx context.Context, ac *client) (bool, error) {
				return func(ctx context.Context, ac *client) (bool, error) {
					certs, err := ac.ListCertificates(ctx, platform.CertificateFilter{Region: ac.regionOr(regionFlag), KeyTypes: []string{alg}, Statuses: []string{acmPendingValidation, acmIssued}})
					return slices.ContainsFunc(certs, func(e platform.Certificate) bool {
						return e.Type == acmAmazonIssued && strings.EqualFold(e.Domain, primary)
					}), err
				}
			}
			// The certificate is reused in the profile that has one, with
			// the defaults of that profile; a new one goes to the profile
			// a create goes to.
			profile, err := rt.ProfileEnsuring(ctx, platform.AWS, "certificate", domain, func(ctx context.Context) (bool, error) {
				p, err := rt.ProfileFor(platform.AWS)
				if err != nil {
					return false, err
				}
				alg, primary, _, err := specOf(p)
				if err != nil {
					return false, err
				}
				return heldInProfile(rt, holding(alg, primary))(ctx)
			})
			if err != nil {
				return err
			}
			alg, primary, names, err := specOf(profile)
			if err != nil {
				return err
			}
			c, err := openProfile(ctx, rt, profile)
			if err != nil {
				return err
			}
			// An equivalent certificate is reused in the account that has
			// one; a new one goes to the account a create goes to.
			if c, err = ensureAccount(ctx, rt, c, "certificate", primary, holding(alg, primary)); err != nil {
				return err
			}
			region = c.regionOr(region)
			target := platform.Target{Platform: platform.AWS, Profile: profile, Region: region, Domain: domain}
			resource := "certificate/" + domain
			desc := strings.Join(append([]string{primary}, names...), ", ") + "; " + alg + "; DNS"

			// Reuse an equivalent certificate. Every key type is listed: one
			// of another key algorithm is not reused, but named in a note.
			existing, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: region, KeyTypes: acmSyncKeyTypes, Statuses: []string{acmPendingValidation, acmIssued}})
			if err != nil {
				return err
			}
			want := nameSet(append([]string{primary}, names...)...)
			var same []platform.Certificate
			var others []string
			for _, e := range existing {
				if e.Type != acmAmazonIssued || !strings.EqualFold(e.Domain, primary) {
					continue
				}
				have := e.Names
				if e.NamesTruncated || len(have) == 0 {
					d, err := c.DescribeCertificate(ctx, region, e.ID)
					if err != nil {
						return err
					}
					have = d.Names
				}
				if slices.Equal(nameSet(append(have, e.Domain)...), want) && normalizeKeyAlgorithm(e.KeyAlgorithm) == alg {
					same = append(same, e)
				} else {
					others = append(others, fmt.Sprintf("%s (%s; %s)", e.ID, strings.Join(nameSet(append(have, e.Domain)...), ", "), normalizeKeyAlgorithm(e.KeyAlgorithm)))
				}
			}
			rep := acmRequestReport{Report: platform.Report{Target: target, DryRun: rt.DryRun()}, ValidationRecords: []acmValidationView{}}
			finish := func(err error) error {
				if rerr := rt.Render(rep, func() output.Grid { return app.ChangeGrid(rep.Changes) }); rerr != nil && err == nil {
					err = rerr
				}
				return err
			}
			addRecords := func(cert *platform.Certificate, action platform.Action) {
				rep.ValidationRecords = validationViews(cert.Validation)
				for _, v := range rep.ValidationRecords {
					rep.Changes = append(rep.Changes, platform.Change{Resource: resource + "/validation", Action: action, Detail: v.Name + " " + v.Type + " " + v.Value})
				}
			}
			if len(same) > 0 {
				best := pickCertificate(same)
				rep.ARN = best.ID
				rep.Changes = append(rep.Changes, platform.Change{Resource: resource, Action: platform.Unchanged, ID: best.ID,
					Detail: best.ID + " (" + best.Status + "; " + desc + ")"})
				cert, err := c.waitValidationRecords(ctx, region, best.ID, wait && best.Status == acmPendingValidation, timeout)
				if cert != nil {
					storeCert(ctx, rt, profile, *cert)
					addRecords(cert, platform.Unchanged)
					if err == nil && best.Status == acmPendingValidation {
						noteDNSEnsure(rt, domain, cert)
					}
				}
				if err != nil {
					err = fmt.Errorf("certificate %s exists: %w; read its records later with `polyctl aws acm certificate get %s --validation-records`", best.ID, err, best.ID)
				}
				return finish(err)
			}
			if len(others) > 0 {
				rt.Infof("note: %s already has certificate(s) with other names or key algorithm: %s; requesting a new one", primary, strings.Join(others, "; "))
			}
			if rt.DryRun() {
				rep.ARN = platform.Pending
				rep.Changes = append(rep.Changes,
					platform.Change{Resource: resource, Action: platform.WouldCreate, ID: platform.Pending, Detail: desc},
					platform.Change{Resource: resource + "/validation", Action: platform.Skipped, Detail: "validation record available after request (dry-run)"})
				rt.Infof("dry run: would create %s (%s)", resource, desc)
				return finish(nil)
			}
			allTags, err := keyPairTags(rt, profile)
			if err != nil {
				return err
			}
			if allTags == nil {
				allTags = map[string]string{}
			}
			for k, v := range tags {
				allTags[k] = v
			}
			arn, err := c.RequestCertificate(ctx, platform.CertificateRequest{Region: region, Domain: primary, SANs: names, KeyAlgorithm: alg,
				Token: newClientToken(), Tags: allTags})
			if err != nil {
				return err
			}
			rep.ARN = arn
			rep.Changes = append(rep.Changes, platform.Change{Resource: resource, Action: platform.Created, ID: arn, Detail: arn + " (" + desc + ")"})
			storeCert(ctx, rt, profile, platform.Certificate{ID: arn, Region: region, Domain: primary, Names: append([]string{primary}, names...),
				Status: acmPendingValidation, Type: acmAmazonIssued, KeyAlgorithm: alg})
			rt.Infof("requested certificate %s (%s) via aws/%s/%s", arn, desc, profile, region)
			cert, werr := c.waitValidationRecords(ctx, region, arn, wait, timeout)
			if cert != nil {
				storeCert(ctx, rt, profile, *cert)
				addRecords(cert, platform.Created)
			}
			if werr != nil {
				var te *platform.WaitTimeoutError
				if errors.As(werr, &te) {
					werr = fmt.Errorf("certificate %s was requested, but its validation records were not published within %s: %w; read them later with `polyctl aws acm certificate get %s --validation-records`", arn, timeout, werr, arn)
				} else {
					werr = fmt.Errorf("certificate %s was requested (it is kept): %w", arn, werr)
				}
				rep.Changes = append(rep.Changes, platform.Change{Resource: resource + "/validation", Action: platform.Failed, Detail: werr.Error()})
				return finish(werr)
			}
			if cert != nil {
				if !wait && !validationComplete(cert) {
					rt.Infof("note: the validation records are not published yet; read them with `polyctl aws acm certificate get %s --validation-records`", arn)
				}
				noteDNSEnsure(rt, domain, cert)
			}
			return finish(nil)
		},
	}
	cmd.Flags().BoolVar(&wildcard, "wildcard", true, "request *.<domain> and <domain>; --wildcard=false requests <domain> alone")
	cmd.Flags().StringArrayVar(&sans, "san", nil, "additional name of the certificate (repeatable)")
	app.FlagValue(cmd.Flags(), "san", "name")
	cmd.Flags().StringVar(&keyAlgorithm, "key-algorithm", acmDefaultKeyAlgorithm, "key algorithm, such as EC_secp384r1 or RSA_2048")
	cmd.Flags().StringArrayVar(&tagArgs, "tag", nil, "tag of the certificate, key=value (repeatable)")
	app.FlagValue(cmd.Flags(), "tag", "key=value")
	cmd.Flags().StringVar(&region, "region", "", certRegionFlag)
	app.AddWaitFlags(cmd, &wf, true, acmValidationTimeout)
	return cmd
}
