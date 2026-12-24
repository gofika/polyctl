package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/cert"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// newCertDeployCmd is `cert deploy`.
// deployAll is the value of the "--all" option of the cert deploy picker.
const deployAll = "\x00all"

func newCertDeployCmd(rt *app.Runtime) *cobra.Command {
	var (
		days      int
		all       bool
		force     bool
		prune     bool
		regions   []string
		deployers []string
		wait      app.WaitFlags
		issueTO   time.Duration
		email     string
		agreeTOS  bool
	)
	cmd := &cobra.Command{
		Use:   "deploy (<domain> | --all)",
		Short: "Deploy the certificates of the local store to the cloud",
		Long: `Find the places in your cloud accounts that serve a certificate, and
put the certificate of the local store on the ones that need it. It is
issued or renewed first when it is due, as cert ensure does it.

With <domain>, the targets of that domain that do not hold the current
certificate of the store are updated; with --all, the targets of every
domain whose certificate has --days days left or fewer.

Deployers (--deployer, all by default):
  aliyun-alb  HTTPS listeners of Alibaba Cloud ALB
  gcp-lb      target HTTPS proxies of Google Cloud load balancers
  aws-acm     imported certificates of AWS ACM
  Certificates the platform manages itself are left alone.

What it changes:
  - Each target is handled on its own: a failure is reported, the run
    goes on and ends with a non-zero exit code. Run it again to finish.
  - --prune-expired also deletes the expired certificates that nothing
    uses any more, after a confirmation.
  - --dry-run reads everything and reports what would be done.

On a terminal:
  Without <domain> and --all you choose what to deploy from a list.

In scripts:
  - Pass <domain> or --all; --prune-expired needs --yes.
  - The first certificate registers an account at the CA: it needs
    --email and --agree-tos, or cert.email and cert.agree_tos in config.yaml.

Details: docs/commands.md#deploying-certificates`,
		Example: `  # put the current certificate of example.com on every target without it
  polyctl cert deploy example.com

  # from cron: renew and deploy what is due, delete what expired
  polyctl cert deploy --all --prune-expired --yes -o json

  # show what one deployer would do in the accounts of one profile
  polyctl cert deploy --all --profile acme --deployer aliyun-alb --dry-run`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usageErr("cert deploy takes one domain, got %d arguments", len(args))
			}
			return nil
		},
		ValidArgsFunction: completeDomains(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 0 && !all && rt.Interactive() {
				// The interactive flow offers every due certificate
				// (--all) first, then each certificate of the store.
				st, err := cert.OpenRuntimeStore(rt, false)
				if err != nil {
					return err
				}
				opts, err := certStoreOptions(st)
				if err != nil {
					return err
				}
				if len(opts) == 0 {
					return nothingToDo("the store %s holds no certificate to deploy (run `polyctl cert ensure <domain>`)", st.Base)
				}
				opts = append([]prompt.Option{{Label: "Every certificate that is due (--all)", Value: deployAll}}, opts...)
				v, err := rt.Choose(app.Choice{Title: "Deploy which certificate?", Options: opts, Default: deployAll, Arg: "<domain>"})
				if err != nil {
					return err
				}
				if v == deployAll {
					all = true
				} else {
					args = []string{v}
				}
			}
			switch {
			case len(args) == 0 && !all:
				return usageErr("name a domain or pass --all")
			case len(args) == 1 && all:
				return usageErr("a domain and --all contradict each other")
			}
			doWait, timeout, err := wait.Resolve(cmd)
			if err != nil {
				return err
			}
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			s := cfg.CertSettings()
			if issueTO <= 0 {
				return usageErr("--issue-timeout must be a positive duration, got %s", issueTO)
			}
			o := cert.DeployOptions{All: all, Days: s.RenewDays, Force: force, Prune: prune, DryRun: rt.DryRun(), NoWait: !doWait, Timeout: timeout,
				IssueTimeout: issueTO, NameTemplate: s.NameTemplate}
			if cmd.Flags().Changed("days") {
				if days < 0 {
					return usageErr("--days must not be negative, got %d", days)
				}
				o.Days = days
			}
			for _, r := range regions {
				if r = strings.TrimSpace(r); r != "" && !slices.Contains(o.Regions, r) {
					o.Regions = append(o.Regions, r)
				}
			}
			if o.Deployers, err = selectDeployers(rt, deployers); err != nil {
				return err
			}
			if err := checkSkipAccounts(s.SkipAccounts); err != nil {
				return err
			}
			if !all {
				if o.Domain, err = cert.RootDomain(args[0]); err != nil {
					return err
				}
			}
			if prune && !o.DryRun {
				if err := rt.CanConfirm("delete the expired certificates nothing uses (--prune-expired)"); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return fmt.Errorf("%w: certificate deployment needs the network", app.ErrOffline)
			}
			accounts, err := rt.Accounts()
			if err != nil {
				return err
			}
			acct := cert.EnsureOptions{Email: s.Email, AgreeTOS: agreeTOS || s.AgreeTOS}
			if cmd.Flags().Changed("email") {
				acct.Email = email
			}
			env, err := certDeployEnv(rt, cfg, accounts, acct)
			if err != nil {
				return err
			}
			rep, err := cert.Deploy(ctx, env, o)
			if rep != nil {
				if rerr := rt.Render(rep, func() output.Grid { return deployGrid(rep.Changes) }); rerr != nil && err == nil {
					err = rerr
				}
			}
			return err
		},
	}
	f := cmd.Flags()
	f.BoolVar(&all, "all", false, "update every target whose certificate has --days days left or fewer")
	f.IntVar(&days, "days", 0, "with --all, update at this many whole days left or fewer (default: cert.renew_days, or 30)")
	app.FlagValue(f, "days", "days")
	f.BoolVar(&force, "force", false, "update every matching target, whatever its certificate")
	f.StringArrayVar(&regions, "region", nil, "region to scan, repeatable, instead of the configured ones; global: GCP's global proxies")
	app.FlagValue(f, "region", "region")
	f.StringArrayVar(&deployers, "deployer", nil, "deployer to run, repeatable: "+strings.Join(platform.DeployerIDs(), "|")+" (default: all)")
	app.FlagValue(f, "deployer", "deployer")
	f.BoolVar(&prune, "prune-expired", false, "also delete the expired certificates nothing uses any more (asks; --yes in scripts)")
	f.StringVar(&email, "email", "", certEmailUsage)
	f.BoolVar(&agreeTOS, "agree-tos", false, certAgreeUsage)
	f.DurationVar(&issueTO, "issue-timeout", DefaultCertTimeout, "upper bound of issuing or renewing the certificate of one domain, such as 10m")
	app.AddWaitFlags(cmd, &wait, true, app.DefaultWaitTimeout)
	_ = cmd.RegisterFlagCompletionFunc("deployer", cobra.FixedCompletions(platform.DeployerIDs(), cobra.ShellCompDirectiveNoFileComp))
	addRouteFlags(rt, cmd)
	return cmd
}

// deployGrid is the table of a deployment: the one of a change report, with
// the account of each target where the login does not say it. The project
// of a Google Cloud target is in its name already.
func deployGrid(changes []platform.Change) output.Grid {
	g := app.ChangeGrid(changes)
	g.Headers = slices.Insert(g.Headers, 1, app.HeaderAccount)
	g.Optional = append(g.Optional, app.HeaderAccount)
	for i, c := range changes {
		label := platform.Owner{ID: c.Attrs["account"], Name: c.Attrs["account_name"]}.Full()
		g.Rows[i] = slices.Insert(g.Rows[i], 1, label)
	}
	return g
}

// selectDeployers returns the deployers of --deployer (every one when
// none is named), narrowed by --platform. An unknown id is a usage error; a
// platform without a deployer, or a deployer whose platform is not in this
// build, is not supported.
func selectDeployers(rt *app.Runtime, ids []string) ([]platform.CertDeployer, error) {
	var out []platform.CertDeployer
	if len(ids) == 0 {
		out = platform.Deployers()
	}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		d, ok := platform.GetDeployer(id)
		if !ok {
			return nil, usageErr("--deployer: unknown deployer %q (expected one of: %s)", id, strings.Join(platform.DeployerIDs(), ", "))
		}
		if !slices.ContainsFunc(out, func(x platform.CertDeployer) bool { return x.ID() == id }) {
			out = append(out, d)
		}
	}
	only, err := rt.RoutePlatform()
	if err != nil {
		return nil, err
	}
	if only != "" {
		var kept []platform.CertDeployer
		for _, d := range out {
			if d.Platform() == only {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			if len(ids) > 0 {
				return nil, usageErr("--platform %s and --deployer %s select no deployer", only, strings.Join(ids, ", "))
			}
			return nil, fmt.Errorf("%w: platform %s has no certificate deployer (deployers: %s)", platform.ErrNotSupported, only, strings.Join(platform.DeployerIDs(), ", "))
		}
		out = kept
	}
	for _, d := range out {
		if _, err := platform.Get(d.Platform()); err != nil {
			return nil, fmt.Errorf("%w: deployer %s: %v", platform.ErrNotSupported, d.ID(), err)
		}
	}
	return out, nil
}

// checkSkipAccounts validates cert.skip_accounts: "profile" or
// "profile:deployer" with a known deployer.
func checkSkipAccounts(entries []string) error {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		prof, dep, found := strings.Cut(e, ":")
		if prof == "" || found && dep == "" {
			return usageErr("cert.skip_accounts: %q is not \"profile\" or \"profile:deployer\"", e)
		}
		if found {
			if _, ok := platform.GetDeployer(dep); !ok {
				return usageErr("cert.skip_accounts: %q names the unknown deployer %q (expected one of: %s)", e, dep, strings.Join(platform.DeployerIDs(), ", "))
			}
		}
	}
	return nil
}

// certDeployEnv builds the environment of cert deploy from the runtime.
// acct holds the ACME account e-mail and terms agreement (--email,
// --agree-tos or the cert settings).
func certDeployEnv(rt *app.Runtime, cfg *config.Config, accounts []config.AccountRef, acct cert.EnsureOptions) (*cert.DeployEnv, error) {
	// The DNS account of a domain is routed among every account, whatever
	// --profile / --platform select for the deployment.
	routing, err := rt.Unselected()
	if err != nil {
		return nil, err
	}
	certEnv, err := cert.NewEnv(routing, false)
	if err != nil {
		return nil, err
	}
	askOnce(certEnv)
	s := cfg.CertSettings()
	base := cert.EnsureOptions{KeyType: s.KeyType, Email: acct.Email, AgreeTOS: acct.AgreeTOS, ReuseKey: s.ReuseKey, DryRun: rt.DryRun()}
	env := &cert.DeployEnv{
		Accounts:     accounts,
		SkipAccounts: s.SkipAccounts,
		Open: func(ctx context.Context, ref config.AccountRef) (platform.Client, error) {
			c, _, err := rt.Open(ctx, ref.Profile, ref.Platform)
			return c, err
		},
		Regions: func(ref config.AccountRef) []string {
			switch ref.Platform {
			case platform.AWS:
				return s.AWS.Regions
			case platform.Aliyun:
				return s.Aliyun.Regions
			}
			return nil
		},
		Ensure: func(ctx context.Context, root string, days int) (*cert.Result, error) {
			o := base
			o.Domain, o.Days = root, days
			res, err := cert.Ensure(ctx, certEnv, o)
			return res, deployDNSHint(err, root)
		},
		Stored: func(root string) *cert.Bundle {
			b, err := certEnv.Store.Load(root, false)
			if err != nil {
				return nil
			}
			return b
		},
		History: func(e cert.HistoryEntry) {
			if err := certEnv.Store.AppendHistory(e); err != nil {
				rt.Infof("warning: history.log: %v", err)
			}
		},
		Notify: rt.NotifyFailure,
		Written: func(ctx context.Context, ref config.AccountRef, c platform.Client) {
			p, err := rt.LoadProfile(ref.Profile, ref.Platform)
			if err == nil {
				_, err = rt.SyncClient(ctx, p, c, []platform.ResourceType{platform.ResCertificate})
			}
			if err != nil {
				rt.Verbosef("inventory: certificates of %s: %v", ref.Label(), err)
			}
		},
		Locate: rt.Locate,
		Infof:  rt.Infof,
	}
	if !rt.Flags.Yes {
		env.ConfirmPrune = func(ctx context.Context, resources []string) (bool, error) {
			rt.Infof("expired certificates nothing uses:")
			for _, r := range resources {
				rt.Infof("  %s", r)
			}
			return rt.Confirm(ctx, fmt.Sprintf("Delete %s?", output.Count(len(resources), "expired certificate", "expired certificates")), false)
		}
	}
	return env, nil
}

// askOnce makes the ACME registration questions of env asked once per run:
// cert deploy ensures one certificate per root domain, and each root that
// needs the account would otherwise ask again. The e-mail address given is
// reused, and a "no" to the terms (or leaving the e-mail prompt) answers
// the later roots the same way, so their targets are skipped too.
func askOnce(env *cert.Env) {
	if ask := env.AskEmail; ask != nil {
		var email string
		var stop error
		env.AskEmail = func(ctx context.Context) (string, error) {
			if email != "" || stop != nil {
				return email, stop
			}
			v, err := ask(ctx)
			switch {
			case err == nil:
				email = v
			case errors.Is(err, platform.ErrNothingToDo):
				stop = err
			}
			return v, err
		}
	}
	if confirm := env.ConfirmTOS; confirm != nil {
		declined := false
		env.ConfirmTOS = func(ctx context.Context, directory string) (bool, error) {
			if declined {
				return false, nil
			}
			ok, err := confirm(ctx, directory)
			declined = err == nil && !ok
			return ok, err
		}
	}
}

// deployDNSHint points an ambiguous DNS account of root at
// cert.dns_accounts: the --profile / --platform of cert deploy select the
// accounts it deploys to, not the DNS account.
func deployDNSHint(err error, root string) error {
	var amb *app.AmbiguousError
	if errors.As(err, &amb) {
		amb.Hint = fmt.Sprintf("set cert.dns_accounts: {%s: <platform>/<profile>} in the configuration to choose (--profile and --platform of cert deploy select the accounts it deploys to)", root)
	}
	return err
}
