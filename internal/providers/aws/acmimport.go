package aws

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/cert"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// -------------------------------------------------------------- import

// acmImportReport is the output of certificate import.
type acmImportReport struct {
	platform.Report `yaml:",inline"`
	ARN             string `json:"arn" yaml:"arn"`
}

func acmImportCmd(rt *app.Runtime) *cobra.Command {
	var certFile, chainFile, keyFile, arn, region string
	var tagArgs []string
	var asNew, staging bool
	cmd := &cobra.Command{
		Use:   "import <domain>",
		Short: "Import a certificate into ACM, or replace an imported one",
		Long: help(docACM,
			`Import a certificate for <domain> into ACM: the one "polyctl cert ensure"
keeps in the local store, or the PEM files you name.`,
			`When the region has an imported certificate of the domain already, its
content is replaced and its ARN stays: the load balancers and CloudFront
distributions that use it need no change. Otherwise a new certificate
is imported.`,
			`Source:
  (no flag)     the certificate of the domain in the local store
  --cert-file   the certificate, alone or followed by its chain
  --key-file    its private key, not encrypted; goes with --cert-file
  --chain-file  the intermediate certificates, if --cert-file has none`,
			`Target:
  --arn <arn>  replace this imported certificate
  --new        import a new certificate, which gets a new ARN`,
			`On a terminal:
  Leave <domain> out to choose a certificate of the local store. If
  the domain has several imported certificates, you choose the target.

In scripts:
  Several imported certificates are exit code 5: pass --arn or --new.`,
			`A certificate with another key algorithm cannot replace one: pass --new.
An expired certificate is refused.`),
		Example: `  # the certificate of the local store, for CloudFront
  polyctl aws acm certificate import example.com --region us-east-1

  # PEM files, into a certificate you name
  polyctl aws acm certificate import example.com --cert-file fullchain.pem \
    --key-file privkey.pem --arn "$CERT_ARN"

  # show what would be imported, and import nothing
  polyctl aws acm certificate import example.com --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if (certFile == "") != (keyFile == "") {
				return app.UsageErrf("--cert-file and --key-file go together")
			}
			if chainFile != "" && certFile == "" {
				return app.UsageErrf("--chain-file needs --cert-file and --key-file")
			}
			if staging && certFile != "" {
				return app.UsageErrf("--staging reads the local store; it cannot be combined with --cert-file")
			}
			if asNew && arn != "" {
				return app.UsageErrf("--new and --arn contradict each other")
			}
			if region != "" && !validRegionName(region) {
				return app.UsageErrf("--region %q: expected a region name such as us-east-1", region)
			}
			var arnRef acmARN
			if arn != "" {
				var ok bool
				if arnRef, ok = parseACMARN(arn); !ok {
					return app.UsageErrf("--arn %q is not an ACM certificate ARN", arn)
				}
				if region != "" && region != arnRef.Region {
					return app.UsageErrf("--region %s differs from the region of --arn (%s)", region, arnRef.Region)
				}
				region = arnRef.Region
			}
			tags, err := parseACMTags(tagArgs)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				// The interactive flow: the domain, from the unexpired
				// certificates of the local store, or typed for the files
				// of --cert-file.
				d, err := askImportDomain(rt, certFile != "", staging)
				if err != nil {
					return err
				}
				args = []string{d}
			}
			var b *cert.Bundle
			var domain string
			if certFile != "" {
				d, _, err := certDomainArg(args[0])
				if err != nil {
					return err
				}
				domain = d
				leaf, err := os.ReadFile(certFile)
				if err != nil {
					return app.UsageErrf("--cert-file: %v", err)
				}
				if chainFile != "" {
					chain, err := os.ReadFile(chainFile)
					if err != nil {
						return app.UsageErrf("--chain-file: %v", err)
					}
					leaf = append(append(leaf, '\n'), chain...)
				}
				key, err := os.ReadFile(keyFile)
				if err != nil {
					return app.UsageErrf("--key-file: %v", err)
				}
				if b, err = cert.NewBundle(domain, leaf, key); err != nil {
					return fmt.Errorf("%w: --cert-file / --key-file: %v", platform.ErrInvalidInput, err)
				}
				if !b.Covers(domain) {
					return app.UsageErrf("the certificate of --cert-file does not cover %s (it names %s)", domain, strings.Join(b.Leaf.DNSNames, ", "))
				}
			} else {
				root, err := cert.RootDomain(args[0])
				if err != nil {
					return err
				}
				domain = root
				st, err := cert.OpenRuntimeStore(rt, staging)
				if err != nil {
					return err
				}
				if b, err = st.Load(root, false); err != nil {
					return err
				}
				if b == nil {
					return fmt.Errorf("%w: no certificate of %s in the store %s; run `polyctl cert ensure %s`, or pass --cert-file and --key-file", platform.ErrNotFound, root, st.Base, root)
				}
			}
			if !time.Now().Before(b.NotAfter) {
				return fmt.Errorf("the certificate of %s expired on %s: ACM imports a certificate only during its validity period", domain, b.NotAfter.Format(time.RFC3339))
			}
			alg, err := acmKeyAlgorithmOf(b.Leaf.PublicKey)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// An account holds a certificate imported before for the
			// domain, which is re-imported.
			regionFlag := region
			imported := func(ctx context.Context, ac *client) (bool, error) {
				certs, err := ac.ListCertificates(ctx, platform.CertificateFilter{Region: ac.regionOr(regionFlag), KeyTypes: acmSyncKeyTypes})
				return slices.ContainsFunc(certs, func(e platform.Certificate) bool {
					return e.Type == acmImported && e.Status != acmExpired && certMatchesDomain(e, domain)
				}), err
			}
			var profile string
			switch {
			case arn != "":
				profile, err = acmProfileForAccount(ctx, rt, arnRef.Account)
			case asNew:
				profile, err = rt.ProfileFor(platform.AWS)
			default:
				// The profile that holds it, else the one a create goes to.
				profile, err = rt.ProfileEnsuring(ctx, platform.AWS, "imported certificate", domain, heldInProfile(rt, imported))
			}
			if err != nil {
				return err
			}
			c, err := openAccount(ctx, rt, profile, arnRef.Account)
			if err != nil {
				return err
			}
			switch {
			case arn != "":
			case asNew:
				c, err = newAccount(ctx, rt, c, "the new certificate")
			default:
				// A certificate imported before for the domain is
				// re-imported in its account; a new one goes to the account
				// a create goes to.
				c, err = ensureAccount(ctx, rt, c, "imported certificate", domain, imported)
			}
			if err != nil {
				return err
			}
			region = c.regionOr(region)
			target := platform.Target{Platform: platform.AWS, Profile: profile, Account: c.ownerAccount(ctx), Region: region, Domain: domain}
			resource := "certificate/" + domain
			serial := b.Serial
			desc := fmt.Sprintf("serial %s, %s, expires %s", serial, alg, b.NotAfter.Format(time.RFC3339))

			// The certificate to re-import into, if any.
			var into *platform.Certificate
			switch {
			case arn != "":
				if into, err = c.DescribeCertificate(ctx, region, arn); err != nil {
					return err
				}
			case !asNew:
				certs, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: region, KeyTypes: acmSyncKeyTypes})
				if err != nil {
					return err
				}
				var cands []platform.Certificate
				for _, e := range certs {
					if e.Type == acmImported && e.Status != acmExpired && certMatchesDomain(e, domain) {
						cands = append(cands, e)
					}
				}
				if len(cands) > 1 {
					// A certificate that holds this serial already is
					// the one: the import is a no-op (two of them are
					// what a repeated import of a new certificate
					// left behind).
					for _, e := range cands {
						full, err := c.DescribeCertificate(ctx, region, e.ID)
						if errors.Is(err, platform.ErrNotFound) {
							continue
						}
						if err != nil {
							return err
						}
						if normalizeSerial(full.Serial) == normalizeSerial(serial) {
							into, cands = full, nil
							break
						}
					}
				}
				switch len(cands) {
				case 0:
				case 1:
					if into, err = c.DescribeCertificate(ctx, region, cands[0].ID); err != nil {
						return err
					}
				default:
					var names []string
					for _, e := range cands {
						names = append(names, fmt.Sprintf("%s (%s, expires %s)", e.ID, e.Domain, timeStr(e.NotAfter)))
					}
					amb := &app.AmbiguousError{What: "imported certificate of " + domain + " in " + region, Candidates: names,
						Hint: "pass --arn <arn> to choose, or --new to import another certificate"}
					// The interactive flow asks which one, or to import a
					// new certificate (--new): one more candidate, without
					// an ARN.
					pick, err := app.OneOfBy(rt, amb, append(cands[:len(cands):len(cands)], platform.Certificate{}),
						func(e platform.Certificate) string { return e.ID },
						func(e platform.Certificate) string {
							if e.ID == "" {
								return "Import as a new certificate (a new ARN)"
							}
							return reimportOptionLabel(e)
						})
					if err != nil {
						return err
					}
					if pick.ID != "" {
						if into, err = c.DescribeCertificate(ctx, region, pick.ID); err != nil {
							return err
						}
					}
				}
			}
			rep := acmImportReport{Report: platform.Report{Target: target, DryRun: rt.DryRun()}}
			finish := func(err error) error {
				if rerr := rt.Render(rep, func() output.Grid { return app.ChangeGrid(rep.Changes) }); rerr != nil && err == nil {
					err = rerr
				}
				return err
			}
			var ch platform.Change
			if into != nil {
				if into.Type != acmImported {
					return fmt.Errorf("certificate %s is %s: ACM renews it itself and its content cannot be replaced; import with --new instead", into.ID, into.Type)
				}
				have := normalizeKeyAlgorithm(into.KeyAlgorithm)
				if normalizeSerial(into.Serial) == normalizeSerial(serial) {
					rep.ARN = into.ID
					rep.Changes = append(rep.Changes, platform.Change{Resource: resource, Action: platform.Unchanged, ID: into.ID, Detail: into.ID + " (" + desc + ")"})
					storeCert(ctx, rt, profile, *into)
					return finish(nil)
				}
				if have != "" && have != alg {
					return fmt.Errorf("certificate %s holds a %s key and the new certificate a %s key: ACM cannot change the key algorithm of a certificate; import it with --new (the ARN changes: update where the old one is used)", into.ID, have, alg)
				}
				ch = platform.Change{Resource: resource, Action: platform.Updated, ID: into.ID, Detail: into.ID + " re-imported (" + desc + "; the ARN stays)"}
			} else {
				ch = platform.Change{Resource: resource, Action: platform.Created, ID: platform.Pending, Detail: desc}
			}
			if rt.DryRun() {
				ch.Action = ch.Action.DryRun()
				rep.ARN = ch.ID
				rep.Changes = append(rep.Changes, ch)
				rt.Infof("dry run: %s %s (%s)", ch.Action.Label(), resource, desc)
				return finish(nil)
			}
			imp := platform.CertificateImport{Region: region, Cert: b.CertPEM, Chain: b.ChainPEM, Key: b.PrivKeyPEM}
			if into != nil {
				imp.ARN = into.ID
			} else {
				all, err := keyPairTags(rt, profile)
				if err != nil {
					return err
				}
				imp.Tags = map[string]string{}
				for k, v := range all {
					imp.Tags[k] = v
				}
				imp.Tags["polyctl:domain"] = domain
				for k, v := range tags {
					imp.Tags[k] = v
				}
			}
			if into != nil && len(tags) > 0 {
				rt.Infof("note: --tag is ignored on a re-import (ACM keeps the tags the certificate has)")
			}
			got, err := c.ImportCertificate(ctx, imp)
			if err != nil {
				return err
			}
			ch.ID = got
			if into == nil {
				ch.Detail = got + " (" + desc + ")"
			}
			rep.ARN = got
			rep.Changes = append(rep.Changes, ch)
			after, werr := c.waitImported(ctx, region, got, serial)
			if after != nil {
				storeCert(ctx, rt, profile, *after)
			}
			if werr != nil {
				return finish(fmt.Errorf("certificate %s was imported, but reading it back failed: %w", got, werr))
			}
			rt.Infof("%s certificate %s (%s) via aws/%s/%s", ch.Action, got, desc, profile, region)
			return finish(nil)
		},
	}
	cmd.Flags().StringVar(&certFile, "cert-file", "", "PEM file of the certificate, alone or followed by its chain, instead of the local store")
	cmd.Flags().StringVar(&chainFile, "chain-file", "", "PEM file of the intermediate certificates (with --cert-file)")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "PEM file of the private key, not encrypted (with --cert-file)")
	cmd.Flags().StringVar(&arn, "arn", "", "replace this imported certificate, <arn>; its region is used")
	cmd.Flags().BoolVar(&asNew, "new", false, "import a new certificate even when the domain has an imported one")
	cmd.Flags().StringArrayVar(&tagArgs, "tag", nil, "tag of a new certificate, key=value (repeatable)")
	app.FlagValue(cmd.Flags(), "tag", "key=value")
	cmd.Flags().BoolVar(&staging, "staging", false, "use the local store of the Let's Encrypt staging CA")
	cmd.Flags().StringVar(&region, "region", "", certRegionFlag)
	return cmd
}

// askImportDomain asks for the <domain> of import in the interactive flow:
// with files (--cert-file) a domain, typed and checked; otherwise one of
// the unexpired certificates of the local store (an expired one cannot be
// imported; none is nothing to do).
func askImportDomain(rt *app.Runtime, files, staging bool) (string, error) {
	if files {
		return rt.AskInput("<domain>", "Domain of the certificate", "", func(s string) error {
			_, _, err := certDomainArg(s)
			return inline(err)
		})
	}
	st, err := cert.OpenRuntimeStore(rt, staging)
	if err != nil {
		return "", err
	}
	roots, err := st.List()
	if err != nil {
		return "", err
	}
	var opts []prompt.Option
	for _, root := range roots {
		b, err := st.Load(root, false)
		if err != nil || b == nil || !time.Now().Before(b.NotAfter) {
			continue
		}
		days := int(time.Until(b.NotAfter).Hours() / 24)
		opts = append(opts, prompt.Option{Label: prompt.Cells(root, b.KeyType, fmt.Sprintf("expires %s (%d days)", b.NotAfter.UTC().Format("2006-01-02"), days)), Value: root})
	}
	return rt.Choose(app.Choice{Title: "Certificate of the local store to import", Options: opts, Arg: "<domain>",
		Empty: app.NothingToDof("the store %s holds no unexpired certificate (run `polyctl cert ensure <domain>`, or pass --cert-file and --key-file)", st.Base)})
}

// reimportOptionLabel: "arn:...  example.com  expires 2027-03-01  in use".
// The candidates are the imported certificates of one domain in one region:
// the ARN is what tells them apart, so it comes first, where a label that
// is cut at its end keeps it.
func reimportOptionLabel(c platform.Certificate) string {
	use := ""
	if c.InUse {
		use = "in use"
	}
	return prompt.Cells(c.ID, c.Domain, "expires "+timeStr(c.NotAfter), use)
}
