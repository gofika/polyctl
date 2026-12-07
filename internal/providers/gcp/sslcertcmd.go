package gcp

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newSSLCertificateCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssl-certificate",
		Short: "Manage the self-managed SSL certificates of load balancers",
		Long: help(docCertificates,
			`Manage the SSL certificates you upload for load balancers. A regional
certificate serves the load balancers of its region, a global one the
global load balancers. Google-managed certificates are listed, never
changed.`,
			`Start here:
  polyctl gcp compute ssl-certificate list           list them, with expiry
  polyctl gcp compute ssl-certificate create <name>  upload a certificate
  polyctl gcp compute ssl-certificate update <name>  replace one in use`,
			`To put a certificate on a load balancer, use "load-balancer cert set".`),
	}
	cmd.AddCommand(sslCertListCmd(rt), sslCertCreateCmd(rt), sslCertUpdateCmd(rt), sslCertDeleteCmd(rt))
	return cmd
}

// scopeFlags are --region / --global.
type scopeFlags struct {
	region string
	global bool
}

func (f *scopeFlags) register(cmd *cobra.Command, what string) {
	cmd.Flags().StringVar(&f.region, "region", "", "region of a regional "+what)
	cmd.Flags().BoolVar(&f.global, "global", false, "a global "+what)
}

// registerList adds the two flags to a list command: plural is what it
// lists.
func (f *scopeFlags) registerList(cmd *cobra.Command, plural string) {
	cmd.Flags().StringVar(&f.region, "region", "", "only the "+plural+" of this region")
	cmd.Flags().BoolVar(&f.global, "global", false, "only the global "+plural)
}

// resolve returns the region ("" for global). required makes one of the
// two flags mandatory; otherwise neither means every scope (all true).
func (f *scopeFlags) resolve(required bool) (region string, all bool, err error) {
	f.region = strings.TrimSpace(f.region)
	switch {
	case f.global && f.region != "":
		return "", false, app.UsageErrf("--global and --region contradict each other")
	case f.global:
		return "", false, nil
	case f.region != "":
		return f.region, false, nil
	case required:
		return "", false, app.UsageErrf("pass --region <region> for a regional certificate or --global for a global one")
	}
	return "", true, nil
}

// readCertFiles reads --cert-file and --key-file; "@-" reads stdin (both
// "@-" read one text holding the chain and the key).
func readCertFiles(rt *app.Runtime, certFile, keyFile string) ([]byte, []byte, error) {
	var stdin []byte
	read := func(flag, path string) ([]byte, error) {
		if path == "@-" {
			if stdin == nil {
				b, err := io.ReadAll(rt.Stdin)
				if err != nil {
					return nil, app.UsageErrf("--%s @-: %v", flag, err)
				}
				stdin = b
			}
			return stdin, nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, app.UsageErrf("--%s: %v", flag, err)
		}
		return b, nil
	}
	c, err := read("cert-file", certFile)
	if err != nil {
		return nil, nil, err
	}
	k, err := read("key-file", keyFile)
	if err != nil {
		return nil, nil, err
	}
	return c, k, nil
}

// loadCertMaterial reads and checks the PEM files locally (exit code 2 on
// any problem, before any request).
func loadCertMaterial(rt *app.Runtime, certFile, keyFile string) (*platform.CertMaterial, error) {
	if certFile == "" || keyFile == "" {
		return nil, app.UsageErrf("--cert-file and --key-file are required (PEM files; @- reads stdin)")
	}
	c, k, err := readCertFiles(rt, certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return platform.ParseCertMaterial(c, k, instanceClock.Now())
}

func sslTarget(c *client, profile, region string) platform.Target {
	return platform.Target{Platform: platform.GCP, Profile: profile, Project: c.project, Region: region}
}

// storeSSLCert upserts a certificate into the inventory.
func storeSSLCert(ctx context.Context, rt *app.Runtime, c *client, profile string, sc *compute.SslCertificate) {
	db, err := rt.DB()
	if err != nil || sc == nil || !c.cacheable(ctx) {
		return
	}
	cfg, err := rt.Config()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResCertificate}
	if err := db.Upsert(ctx, set, c.certOf(sc).resource(), cfg.TTLFor(platform.ResCertificate)); err != nil {
		rt.Verbosef("inventory: %v", err)
	}
}

// dropSSLCert removes a certificate from the inventory.
func dropSSLCert(ctx context.Context, rt *app.Runtime, c *client, profile, region, name string) {
	if db, err := rt.DB(); err == nil {
		set := inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResCertificate}
		if err := db.Delete(ctx, set, platform.ResCertificate, certInventoryID(c.project, region, name)); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
}

// ---------------------------------------------------------------- list

// sslCertView is a row of ssl-certificate list.
type sslCertView struct {
	Name string `json:"name" yaml:"name"`
	// Project is the project of the certificate.
	Project           string   `json:"project,omitempty" yaml:"project,omitempty"`
	Scope             string   `json:"scope" yaml:"scope"`
	Region            string   `json:"region" yaml:"region"`
	Type              string   `json:"type" yaml:"type"`
	Domains           []string `json:"domains" yaml:"domains"`
	ExpireTime        string   `json:"expire_time" yaml:"expire_time"`
	DaysRemaining     *int     `json:"days_remaining" yaml:"days_remaining"`
	Description       string   `json:"description" yaml:"description"`
	CreationTimestamp string   `json:"creation_timestamp" yaml:"creation_timestamp"`
	UsedBy            []string `json:"used_by" yaml:"used_by"`
}

func sslCertListCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	var expiring int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the SSL certificates with their expiry and their proxies",
		Long: help(docCertificates,
			`List the SSL certificates of every enabled project, with their domains,
expiry (UTC), days left and the HTTPS proxies that use them.`,
			`A * after the name marks a self-managed certificate that no proxy uses,
such as an old one a replacement left behind: delete it by hand.`,
			`--region or --global lists one scope instead of all of them, and
--expiring-in <days> keeps the certificates with at most that many days
left.`,
			readLiveHelp),
		Example: `  polyctl gcp compute ssl-certificate list

  # what expires within 30 days, as JSON
  polyctl gcp compute ssl-certificate list --expiring-in 30 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			filter := cmd.Flags().Changed("expiring-in")
			if filter && expiring < 0 {
				return app.UsageErrf("--expiring-in must not be negative, got %d", expiring)
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			now := instanceClock.Now()
			// Every enabled project (--project: that one alone).
			type projectRows struct {
				project     string
				unreachable []string
				rows        []sslCertView
			}
			perProject, err := sweepProjects(ctx, c, func(ctx context.Context, c *client) ([]projectRows, error) {
				own := projectRows{project: c.project}
				var certs []*compute.SslCertificate
				var err error
				if all {
					if certs, own.unreachable, err = c.listAllCerts(ctx); err != nil {
						return nil, err
					}
				} else if certs, err = (certScope{c: c, region: region}).listCerts(ctx); err != nil {
					return nil, fmt.Errorf("%w (gcp/%s)", err, profile)
				}
				users, err := c.proxyUsers(ctx)
				if err != nil {
					return nil, err
				}
				for _, sc := range certs {
					inv := sslCertificateFrom(sc)
					v := sslCertView{Name: inv.Name, Project: c.project, Scope: inv.Scope, Region: inv.Region, Type: inv.Type, Domains: inv.Domains,
						ExpireTime: inv.ExpireTime, Description: inv.Description, CreationTimestamp: inv.CreationTimestamp,
						UsedBy: users[resourceKey(sc.SelfLink)]}
					if v.Domains == nil {
						v.Domains = []string{}
					}
					if v.UsedBy == nil {
						v.UsedBy = []string{}
					}
					if f := factsOf(sc); !f.Expire.IsZero() {
						d := daysLeft(f.Expire, now)
						v.DaysRemaining = &d
					}
					if filter && (v.DaysRemaining == nil || *v.DaysRemaining > expiring) {
						continue
					}
					own.rows = append(own.rows, v)
				}
				return []projectRows{own}, nil
			})
			if err != nil {
				return err
			}
			rows := []sslCertView{}
			orphans := 0
			for _, p := range perProject {
				if len(p.unreachable) > 0 {
					rt.Infof("warning: project %s: unreachable scopes: %s", p.project, strings.Join(p.unreachable, ", "))
				}
				for _, v := range p.rows {
					if v.Type == certSelfManaged && len(v.UsedBy) == 0 {
						orphans++
					}
				}
				rows = append(rows, p.rows...)
			}
			where := c.projectsLabel(ctx)
			if !all {
				where = (certScope{region: region}).label() + " certificates of " + where
			}
			title, said := "", []string(nil)
			switch {
			case len(rows) == 0 && filter:
				rt.Infof("note: no certificate expires within %d days in %s (gcp/%s)", expiring, where, profile)
			case len(rows) == 0:
				rt.Infof("note: no SSL certificates in %s (gcp/%s)", where, profile)
			default:
				title, said = c.listTitle(ctx, output.Count(len(rows), "certificate", "certificates"), profile)
				if !all {
					// The title names the scope of --region / --global.
					title = fmt.Sprintf("%s in %s via gcp/%s", output.Count(len(rows), "certificate", "certificates"), where, profile)
					said = append(said, headerRegion)
				}
			}
			if orphans > 0 {
				// The legend of the * mark follows the table.
				defer rt.Infof("* %d self-managed certificate(s) no target HTTPS proxy uses", orphans)
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", headerProject, headerRegion, "TYPE", "DOMAINS", "EXPIRES", "DAYS", "USED-BY"}, Empty: "no SSL certificates",
					Context: []string{headerProject, headerRegion}, Said: said, Optional: []string{"DOMAINS", "EXPIRES", "DAYS", "USED-BY"}}
				for _, v := range rows {
					name := v.Name
					if v.Type == certSelfManaged && len(v.UsedBy) == 0 {
						name += " *"
					}
					days, expires := "-", "-"
					if v.DaysRemaining != nil {
						days = strconv.Itoa(*v.DaysRemaining)
					}
					if v.ExpireTime != "" {
						expires = v.ExpireTime
					}
					g.Rows = append(g.Rows, []string{name, v.Project, regionCell(v.Region), v.Type, strings.Join(v.Domains, ","), expires, days, dash(strings.Join(v.UsedBy, ","))})
				}
				return g
			})
		}),
	}
	sf.registerList(cmd, "certificates")
	cmd.Flags().IntVar(&expiring, "expiring-in", 0, "only certificates with at most this many whole days left")
	return cmd
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---------------------------------------------------------------- create

func sslCertCreateCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	var certFile, keyFile, description string
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Upload a self-managed SSL certificate",
		Long: help(docCertificates,
			`Upload a certificate and its private key as a self-managed SSL
certificate named <name>, for the HTTPS proxies of load balancers.`,
			`What it needs:
  --cert-file  the PEM chain, leaf first (fullchain.pem)
  --key-file   the PEM private key, not encrypted
  --region     the region, for a regional certificate; --global for a
               global one
@- as a file reads stdin; one text may hold both.`,
			`polyctl checks the files before it uploads them: the key must belong to
the certificate, and the certificate must not have expired.`,
			`On a terminal:
  What is missing is asked for. The certificate can also be taken from
  the certificate store of "polyctl cert".`,
			`In scripts:
  The name, both files and --region or --global are required.`,
			`A certificate cannot be changed once it is uploaded: "ssl-certificate
update" replaces one.`),
		Example: `  # a regional certificate
  polyctl gcp compute ssl-certificate create web-example-com-cert-20261117 \
    --cert-file fullchain.pem --key-file privkey.pem --region us-central1

  # a global one; show the plan, upload nothing
  polyctl gcp compute ssl-certificate create web-example-com-cert-20261117 \
    --cert-file fullchain.pem --key-file privkey.pem --global --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			if name != "" || !rt.Interactive() {
				if err := checkCertName(name); err != nil {
					return err
				}
			}
			region, all, err := sf.resolve(!rt.Interactive())
			if err != nil {
				return err
			}
			if err := askCertFiles(rt, &certFile, &keyFile, ""); err != nil {
				return err
			}
			mat, err := loadCertMaterial(rt, certFile, keyFile)
			if err != nil {
				return err
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			if c, err = newProject(ctx, rt, c, "the new certificate"); err != nil {
				return err
			}
			if all {
				if region, err = pickCertScope(ctx, rt, c, profile); err != nil {
					return err
				}
			}
			s := certScope{c: c, region: region}
			if name == "" {
				if name, err = askCertName(ctx, rt, s, platform.CertDomain(mat.Names(), mat.Leaf.Subject.CommonName)); err != nil {
					return err
				}
			}
			existing, err := s.findCert(ctx, name)
			if err != nil {
				return fmt.Errorf("%w (gcp/%s)", err, profile)
			}
			if existing != nil {
				return fmt.Errorf("certificate %s already exists (%s, project %s, gcp/%s): certificates cannot be changed; use `polyctl gcp compute ssl-certificate update %s` to replace it", name, s.label(), c.project, profile, name)
			}
			domain := platform.CertDomain(mat.Names(), mat.Leaf.Subject.CommonName)
			if description == "" {
				description = "SSL certificate for " + domain
			}
			change := platform.Change{Resource: "ssl-certificate/" + name, Action: platform.Created, ID: s.certURL(name),
				Detail: fmt.Sprintf("%s, %s, expires %s", s.label(), strings.Join(mat.Names(), ","), mat.Leaf.NotAfter.UTC().Format("2006-01-02"))}
			if done, err := rt.WouldWrite(sslTarget(c, profile, region), change); done || err != nil {
				return err
			}
			if err := s.insertCert(ctx, name, description, mat); err != nil {
				return err
			}
			if sc, err := s.getCert(ctx, name); err == nil {
				storeSSLCert(ctx, rt, c, profile, sc)
			}
			rt.Infof("created certificate %s (%s) in project %s via gcp/%s", name, s.label(), c.project, profile)
			return rt.RenderReport(platform.Report{Target: sslTarget(c, profile, region), Changes: []platform.Change{change}})
		},
	}
	sf.register(cmd, "certificate")
	cmd.Flags().StringVar(&certFile, "cert-file", "", certFileFlag)
	cmd.Flags().StringVar(&keyFile, "key-file", "", keyFileFlag)
	cmd.Flags().StringVar(&description, "description", "", "description of the certificate (default: SSL certificate for <domain>)")
	return cmd
}

// ---------------------------------------------------------------- update

func sslCertUpdateCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	var certFile, keyFile string
	var keepOld bool
	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Replace an SSL certificate on every proxy that uses it",
		Long: help(docCertificates,
			`Replace a self-managed SSL certificate with a new one, on every HTTPS
proxy that uses it. Google Cloud cannot change a certificate in place, so
polyctl uploads the new one under a new name and switches the proxies.`,
			`What it changes:
  - A new certificate <domain>-cert-<YYYYMMDD> is uploaded, named after
    the domain of the new certificate, its dots written as hyphens.
  - Every HTTPS proxy that uses <name> is switched to it; the other
    certificates of a proxy stay.
  - <name> is deleted, unless you pass --keep-old.
A certificate that holds the new content already is reported unchanged.`,
			`--cert-file and --key-file are the new chain and key, as for
"ssl-certificate create". On a terminal, missing files are asked for.`,
			certArgHelp),
		Example: `  polyctl gcp compute ssl-certificate update web-example-com-cert-20260901 \
    --cert-file new-fullchain.pem --key-file new-privkey.pem

  # show the plan, change nothing
  polyctl gcp compute ssl-certificate update web-example-com-cert-20260901 \
    --cert-file new-fullchain.pem --key-file new-privkey.pem --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			var mat *platform.CertMaterial
			if !rt.Interactive() {
				// Checked before any request.
				if mat, err = loadCertMaterial(rt, certFile, keyFile); err != nil {
					return err
				}
			}
			c, profile, err := openCertHolder(ctx, rt, name, region, all)
			if err != nil {
				return err
			}
			if c, err = certProject(ctx, rt, c, profile, name, region, all); err != nil {
				return err
			}
			if name == "" || all {
				t, err := pickCert(ctx, rt, c, profile, name, func(sc *compute.SslCertificate, _ []string) bool { return sc.Type != certManaged },
					"Google-managed certificates are renewed by Google")
				if err != nil {
					return err
				}
				name, region = t.name, t.region
			}
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			s := certScope{c: c, region: region}
			target := sslTarget(c, profile, region)
			old, err := s.getCert(ctx, name)
			if err != nil {
				return fmt.Errorf("certificate %s (%s, gcp/%s): %w", name, s.label(), profile, err)
			}
			if old.Type == certManaged {
				return fmt.Errorf("certificate %s is Google-managed: Google renews it, and polyctl does not replace it", name)
			}
			oldFacts := factsOf(old)
			if mat == nil {
				if err := askCertFiles(rt, &certFile, &keyFile, oldFacts.Domain); err != nil {
					return err
				}
				if mat, err = loadCertMaterial(rt, certFile, keyFile); err != nil {
					return err
				}
			}
			if oldFacts.Fingerprint == mat.Fingerprint {
				rep := platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{{Resource: "ssl-certificate/" + name,
					Action: platform.Unchanged, ID: s.certURL(name), Detail: "already holds this certificate"}}}
				return rt.RenderReport(rep)
			}
			users, err := s.usersOf(ctx, name)
			if err != nil {
				return err
			}
			domain := platform.CertDomain(mat.Names(), mat.Leaf.Subject.CommonName)
			if domain == "" {
				domain = oldFacts.Domain
			}
			base, err := certBaseName(cfg, domain, instanceClock.Now())
			if err != nil {
				return err
			}
			rp, err := ReplaceProxyCertificate(ctx, replaceSpec{scope: s, proxies: users, domain: domain, mat: mat, baseName: base,
				description: "SSL certificate for " + domain, keepOld: keepOld, standalone: true, extraOld: []string{name},
				isOld: func(n string, _ certFacts) bool { return n == name }})
			if err != nil {
				return err
			}
			plan := &platform.Plan{Steps: append(rp.steps, rp.cleanup...)}
			rep, err := rt.RunPlan(ctx, target, plan)
			if !rep.DryRun {
				recordCertChanges(ctx, rt, profile, s, rep.Changes)
			}
			if rerr := rt.RenderReport(rep); rerr != nil && err == nil {
				err = rerr
			}
			return err
		},
	}
	sf.register(cmd, "certificate")
	cmd.Flags().StringVar(&certFile, "cert-file", "", certFileFlag)
	cmd.Flags().StringVar(&keyFile, "key-file", "", keyFileFlag)
	cmd.Flags().BoolVar(&keepOld, "keep-old", false, "keep the old certificate after the switch")
	return cmd
}

// recordCertChanges mirrors the certificate rows of a change report into
// the inventory: created ones are read and upserted, deleted ones removed.
func recordCertChanges(ctx context.Context, rt *app.Runtime, profile string, s certScope, changes []platform.Change) {
	for _, ch := range changes {
		name, ok := strings.CutPrefix(ch.Resource, "ssl-certificate/")
		if !ok {
			continue
		}
		switch ch.Action {
		case platform.Created:
			if sc, err := s.getCert(ctx, name); err == nil {
				storeSSLCert(ctx, rt, s.c, profile, sc)
			}
		case platform.Deleted:
			dropSSLCert(ctx, rt, s.c, profile, s.region, name)
		}
	}
}

// ---------------------------------------------------------------- delete

func sslCertDeleteCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete an SSL certificate that no proxy uses",
		Long: help(docCertificates,
			`Delete an SSL certificate. A certificate that an HTTPS proxy still uses
is refused: switch the proxy to another one first, with "ssl-certificate
update" or "load-balancer cert set".`,
			certArgHelp,
			confirmHelp("  The certificate is shown, and you confirm the deletion.")),
		Example: `  polyctl gcp compute ssl-certificate delete web-example-com-cert-20260901

  # in a script: no question, and the scope named
  polyctl gcp compute ssl-certificate delete web-example-com-cert-20260901 \
    --region us-central1 --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			c, profile, err := openCertHolder(ctx, rt, name, region, all)
			if err != nil {
				return err
			}
			if c, err = certProject(ctx, rt, c, profile, name, region, all); err != nil {
				return err
			}
			if name == "" || all {
				t, err := pickCert(ctx, rt, c, profile, name, func(_ *compute.SslCertificate, users []string) bool { return len(users) == 0 },
					"a target HTTPS proxy uses them")
				if err != nil {
					return err
				}
				name, region = t.name, t.region
			}
			s := certScope{c: c, region: region}
			sc, err := s.getCert(ctx, name)
			if err != nil {
				return fmt.Errorf("certificate %s (%s, gcp/%s): %w", name, s.label(), profile, err)
			}
			users, err := s.usersOf(ctx, name)
			if err != nil {
				return err
			}
			if len(users) > 0 {
				sort.Strings(users)
				return fmt.Errorf("certificate %s is used by target HTTPS proxy %s: switch the proxy to another certificate first", name, strings.Join(users, ", "))
			}
			f := factsOf(sc)
			expires := "-"
			if !f.Expire.IsZero() {
				expires = f.Expire.Format(time.RFC3339)
			}
			rt.Infof("certificate %s (gcp/%s, project %s)", name, profile, c.project)
			rt.Infof("  scope     %s", s.label())
			rt.Infof("  type      %s", sslCertificateFrom(sc).Type)
			rt.Infof("  domains   %s", strings.Join(f.Domains, ", "))
			rt.Infof("  expires   %s", expires)
			change := platform.Change{Resource: "ssl-certificate/" + name, Action: platform.Deleted, ID: s.certURL(name), Detail: s.label()}
			if done, err := rt.WouldWrite(sslTarget(c, profile, region), change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete certificate %s (%s, project %s)?", name, s.label(), c.project), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; certificate %s was not deleted", platform.ErrNothingToDo, name)
			}
			if err := s.deleteCert(ctx, name); err != nil {
				if isReason(err, reasonInUse) {
					return fmt.Errorf("certificate %s is used by %s: switch it to another certificate first", name, inUseBy(err))
				}
				return err
			}
			dropSSLCert(ctx, rt, c, profile, region, name)
			rt.Infof("deleted certificate %s in project %s via gcp/%s", name, c.project, profile)
			return rt.RenderReport(platform.Report{Target: sslTarget(c, profile, region), Changes: []platform.Change{change}})
		},
	}
	sf.register(cmd, "certificate")
	return cmd
}

// certProject settles the project of the certificate that update and
// delete act on, when several projects are enabled: a certificate named
// with its scope is looked for in each (locateProject), one named without
// a scope in every scope of each, and without a name the interactive flow
// asks for the project first, then offers its certificates.
func certProject(ctx context.Context, rt *app.Runtime, c *client, profile, name, region string, all bool) (*client, error) {
	switch {
	case name == "":
		return chooseListProject(ctx, rt, c, profile)
	}
	return locateProject(ctx, rt, c, profile, "certificate", name, certNamed(name, region, all))
}

// certNamed tells whether a project has the certificate name: in region
// (global when ""), or in any scope with all.
func certNamed(name, region string, all bool) func(ctx context.Context, pc *client) (bool, error) {
	if all {
		return func(ctx context.Context, pc *client) (bool, error) {
			certs, _, err := pc.listAllCerts(ctx)
			if err != nil {
				return false, err
			}
			return slices.ContainsFunc(certs, func(sc *compute.SslCertificate) bool { return sc.Name == name }), nil
		}
	}
	return func(ctx context.Context, pc *client) (bool, error) {
		_, err := (certScope{c: pc, region: region}).getCert(ctx, name)
		return notFoundIs(err)
	}
}

// openCertHolder is openGCP for a command on the certificate name: in the
// profile that holds it (openHolder, the inventory first).
func openCertHolder(ctx context.Context, rt *app.Runtime, name, region string, all bool) (*client, string, error) {
	return openHolder(ctx, rt, "certificate", name, certNamed(name, region, all), platform.ResCertificate)
}
