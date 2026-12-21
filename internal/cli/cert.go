package cli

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
	"github.com/gofika/polyctl/internal/cert"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// DefaultCertTimeout is the default --timeout of `cert ensure`.
const DefaultCertTimeout = 15 * time.Minute

func newCertCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "Issue Let's Encrypt certificates and deploy them to the cloud",
		Long: `Issue Let's Encrypt certificates, keep them in a local store and put
them on your cloud load balancers and certificate stores. A certificate
covers a domain and its wildcard: example.com and *.example.com.

Start here:
  polyctl cert ensure example.com  issue the certificate, or renew it
  polyctl cert get example.com     show it, or print its PEM files
  polyctl cert deploy example.com  put it where the cloud serves it

Details: docs/commands.md#certificates`,
	}
	cmd.AddCommand(newCertEnsureCmd(rt), newCertGetCmd(rt), newCertDeployCmd(rt))
	return cmd
}

// The descriptions of the flags cert ensure and cert deploy share: what
// registering the account at the CA needs.
const (
	certEmailUsage = "e-mail address for the account at the CA, used to register it (default: cert.email)"
	certAgreeUsage = "agree to the CA's terms of service, needed to register the account (or cert.agree_tos)"
)

// newCertEnsureCmd is `cert ensure`.
func newCertEnsureCmd(rt *app.Runtime) *cobra.Command {
	var (
		days     int
		force    bool
		staging  bool
		email    string
		agreeTOS bool
		keyType  string
		timeout  time.Duration
	)
	cmd := &cobra.Command{
		Use:   "ensure <domain>",
		Short: "Issue the certificate of a domain, or renew it when it is due",
		Long: `Make sure the local store holds a Let's Encrypt certificate of
<domain> that is not about to expire. It is issued when there is none,
renewed when it has --days days left or fewer, and left alone
otherwise: the command suits a daily cron job.

The certificate covers the registered domain and its wildcard:
www.example.com gives the one of example.com and *.example.com.

What it does:
  - The CA checks the domain through DNS (DNS-01). polyctl writes the
    TXT record for it in the zone of the domain, in the account that
    hosts the zone, and deletes it afterwards.
  - The first run registers an account at the CA. That needs an e-mail
    address and your agreement to the CA's terms of service.
  - --dry-run reports what would be done and writes nothing.

On a terminal:
  The e-mail address and the agreement are asked for when they are
  missing.

In scripts:
  - For the first run pass --email and --agree-tos, or set cert.email
    and cert.agree_tos in config.yaml (exit code 2 without them).
  - Exit code 4: no account hosts the zone. Exit code 5: several do;
    choose one with --profile or --platform.

Details: docs/commands.md#cert-ensure`,
		Example: `  # issue the certificate, or renew it when it is due
  polyctl cert ensure example.com

  # the first run in a script: register the account at the CA
  polyctl cert ensure example.com --email ops@example.com --agree-tos

  # report what would be done, and write nothing
  polyctl cert ensure example.com --dry-run

  # try it with the Let's Encrypt staging CA first
  polyctl cert ensure example.com --staging`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			// DNS-01 needs a zone: the indexed zones are offered, each with
			// the state of its certificate in the store.
			args, err = domainArgs(cmd, rt, args, app.DomainPick{Title: "Domain to certify", Kinds: zoneKinds, Required: true,
				Label: func(d string, _ []inventory.IndexEntry) string { return certStoreLabel(rt, staging, d) }})
			if err != nil {
				return err
			}
			s := cfg.CertSettings()
			o := cert.EnsureOptions{
				Domain:   args[0],
				Days:     s.RenewDays,
				Force:    force,
				KeyType:  s.KeyType,
				Email:    s.Email,
				AgreeTOS: agreeTOS || s.AgreeTOS,
				ReuseKey: s.ReuseKey,
				DryRun:   rt.DryRun(),
				Offline:  rt.Flags.Offline,
			}
			if cmd.Flags().Changed("days") {
				o.Days = days
			}
			if cmd.Flags().Changed("key-type") {
				o.KeyType = keyType
			}
			if cmd.Flags().Changed("email") {
				o.Email = email
			}
			if timeout <= 0 {
				return usageErr("--timeout must be a positive duration, got %s", timeout)
			}
			env, err := cert.NewEnv(rt, staging)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			res, err := cert.Ensure(ctx, env, o)
			if err != nil && errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
				err = fmt.Errorf("cert ensure did not finish within --timeout %s: %w", timeout, err)
			}
			if res != nil && (err == nil || len(res.Changes) > 0) {
				if rerr := rt.Render(res, func() output.Grid { return app.ChangeGrid(res.Changes) }); rerr != nil && err == nil {
					err = rerr
				}
			}
			if err != nil && !o.DryRun && !errors.Is(err, app.ErrUsage) && !errors.Is(err, platform.ErrInvalidInput) &&
				!errors.Is(err, prompt.ErrNotInteractive) && !errors.Is(err, platform.ErrNothingToDo) {
				domain := args[0]
				if root, rerr := cert.RootDomain(domain); rerr == nil {
					domain = root
				}
				rt.NotifyFailure(cmd.Context(), app.Failure{Event: "cert.ensure.failed", Domain: domain, Error: err.Error()})
			}
			return err
		},
	}
	f := cmd.Flags()
	f.IntVar(&days, "days", 0, "renew at this many whole days left or fewer (default: cert.renew_days, or 30)")
	app.FlagValue(f, "days", "days")
	f.BoolVar(&force, "force", false, "issue a new certificate even when the current one is not due")
	f.BoolVar(&staging, "staging", false, "use the Let's Encrypt staging CA and its own store, for tests; never deployed")
	f.StringVar(&email, "email", "", certEmailUsage)
	f.BoolVar(&agreeTOS, "agree-tos", false, certAgreeUsage)
	f.StringVar(&keyType, "key-type", "", "private key type: "+strings.Join(cert.KeyTypes, "|")+" (default: cert.key_type, or ec256)")
	f.DurationVar(&timeout, "timeout", DefaultCertTimeout, "upper bound of the whole run, as a duration such as 10m")
	_ = cmd.RegisterFlagCompletionFunc("key-type", cobra.FixedCompletions(cert.KeyTypes, cobra.ShellCompDirectiveNoFileComp))
	addRouteFlags(rt, cmd)
	return cmd
}

// certView is the json / yaml shape of `cert get`.
type certView struct {
	Domain      string   `json:"domain" yaml:"domain"`
	Names       []string `json:"names" yaml:"names"`
	Subject     string   `json:"subject" yaml:"subject"`
	Issuer      string   `json:"issuer" yaml:"issuer"`
	Serial      string   `json:"serial" yaml:"serial"`
	NotBefore   string   `json:"not_before" yaml:"not_before"`
	NotAfter    string   `json:"not_after" yaml:"not_after"`
	DaysLeft    int      `json:"days_left" yaml:"days_left"`
	KeyType     string   `json:"key_type" yaml:"key_type"`
	Fingerprint string   `json:"fingerprint_sha256" yaml:"fingerprint_sha256"`
	Path        string   `json:"path" yaml:"path"`
}

// certPrintParts are the values of `cert get --print`.
var certPrintParts = []string{"fullchain", "cert", "chain", "privkey"}

// newCertGetCmd is `cert get`.
func newCertGetCmd(rt *app.Runtime) *cobra.Command {
	var print string
	var staging bool
	cmd := &cobra.Command{
		Use:   "get <domain>",
		Short: "Show the certificate of a domain, or print its PEM files",
		Long: `Show the certificate the local store holds for <domain>: its names,
subject, issuer, serial number, validity, key type, SHA-256 fingerprint
and directory. A name below the registered domain gives the same
certificate.

--print writes one PEM file to stdout instead, to redirect into a file:
fullchain, cert, chain or privkey. The private key is shown in no other
way; protect the file you write it to.

A domain without a certificate is an empty answer with a note and exit
code 0; with --print, which has no file to write, it is exit code 4.

Details: docs/commands.md#cert-get`,
		Example: `  polyctl cert get example.com

  # write the certificate with its chain to a file
  polyctl cert get www.example.com --print fullchain > fullchain.pem

  # write the private key to a file only you can read
  (umask 077; polyctl cert get example.com --print privkey > privkey.pem)`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			if print != "" && !slices.Contains(certPrintParts, print) {
				return usageErr("--print: %q is not one of %s", print, strings.Join(certPrintParts, ", "))
			}
			st, err := cert.OpenRuntimeStore(rt, staging)
			if err != nil {
				return err
			}
			if len(args) == 0 {
				opts, err := certStoreOptions(st)
				if err != nil {
					return err
				}
				d, err := rt.Choose(app.Choice{Title: "Certificate", Options: opts, Arg: "<domain>",
					Empty: app.NothingToDof("the store %s holds no certificate (run `polyctl cert ensure <domain>`)", st.Base)})
				if err != nil {
					return err
				}
				args = []string{d}
			}
			root, err := cert.RootDomain(args[0])
			if err != nil {
				return err
			}
			b, err := st.Load(root, false)
			if err != nil {
				return err
			}
			if b == nil {
				err := fmt.Errorf("%w: no certificate of %s in the store %s; run `polyctl cert ensure %s`", platform.ErrNotFound, root, st.Base, root)
				if print != "" {
					// What was asked for is a file, and an empty one is
					// not an answer.
					err = platform.Unanswered(err)
				}
				return err
			}
			if print != "" {
				data := map[string][]byte{"fullchain": b.FullchainPEM, "cert": b.CertPEM, "chain": b.ChainPEM, "privkey": b.PrivKeyPEM}[print]
				if _, err := rt.Stdout.Write(data); err != nil {
					return err
				}
				if print == "privkey" {
					rt.Infof("note: the private key of %s was written to stdout; keep the file it went to private (chmod 600)", root)
				}
				return nil
			}
			v := certView{
				Domain: b.Domain, Names: b.Names, Subject: b.Subject, Issuer: b.Issuer, Serial: b.Serial,
				NotBefore: b.NotBefore.Format(time.RFC3339), NotAfter: b.NotAfter.Format(time.RFC3339),
				DaysLeft: b.DaysLeft(time.Now()), KeyType: cert.KeyLabel(b.KeyType), Fingerprint: b.Fingerprint, Path: b.Path,
			}
			return rt.Render(v, func() output.Grid {
				return output.KV(
					"DOMAIN", v.Domain,
					"NAMES", strings.Join(v.Names, ", "),
					"SUBJECT", v.Subject,
					"ISSUER", v.Issuer,
					"SERIAL", v.Serial,
					"NOT BEFORE", v.NotBefore,
					"NOT AFTER", v.NotAfter,
					"DAYS LEFT", strconv.Itoa(v.DaysLeft),
					"KEY", v.KeyType,
					"SHA256", v.Fingerprint,
					"PATH", v.Path,
				)
			})
		},
	}
	cmd.Flags().StringVar(&print, "print", "", "write one PEM file to stdout instead: "+strings.Join(certPrintParts, "|"))
	cmd.Flags().BoolVar(&staging, "staging", false, "read the store of the Let's Encrypt staging CA")
	_ = cmd.RegisterFlagCompletionFunc("print", cobra.FixedCompletions(certPrintParts, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}
