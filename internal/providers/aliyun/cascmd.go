package aliyun

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// casOnlyALBNote is printed with every reference check: other products
// that may use a CAS certificate cannot be checked.
const casOnlyALBNote = "note: only ALB listeners were checked for references"

func newCASCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cas",
		Short: "Manage the certificates uploaded to CAS",
		Long: help(docCAS,
			`Manage the certificates uploaded to Certificate Management Service
(CAS). An HTTPS listener of ALB uses such a certificate by its id.`,
			`Start here:
  polyctl aliyun cas certificate list           list the certificates
  polyctl aliyun cas certificate upload <name>  upload one`,
			`Stores:
  An account has two certificate stores, and a certificate uploaded to
  one is missing in the other. polyctl uses the Singapore store when
  the region of your login is cn-hongkong, else the central one;
  defaults.aliyun.cas_region in config.yaml names another.`),
	}
	cert := &cobra.Command{Use: "certificate", Short: "List, upload and delete uploaded certificates",
		Long: help(docCAS,
			`List, upload and delete the certificates you uploaded to CAS.
Certificates bought or issued in CAS are not shown.`)}
	cert.AddCommand(casListCmd(rt), casUploadCmd(rt), casDeleteCmd(rt))
	cmd.AddCommand(cert)
	return cmd
}

// casCertView is a row of `cas certificate list`.
type casCertView struct {
	// Account is the account of the certificate in a login of several
	// accounts.
	Account      string `json:"account,omitempty" yaml:"account,omitempty"`
	ID           string `json:"id" yaml:"id"`
	Name         string `json:"name" yaml:"name"`
	CommonName   string `json:"common_name" yaml:"common_name"`
	StartDate    string `json:"start_date" yaml:"start_date"`
	EndDate      string `json:"end_date" yaml:"end_date"`
	DaysToExpire int    `json:"days_to_expire" yaml:"days_to_expire"`
	Expired      bool   `json:"expired" yaml:"expired"`
	Fingerprint  string `json:"fingerprint_sha1" yaml:"fingerprint_sha1"`
	Sans         string `json:"sans" yaml:"sans"`
}

func casTarget(profile string, c *client) platform.Target {
	return c.at(profile, c.region)
}

func casResource(id string) string { return "cas/certificate/" + id }

// sortCAS orders certificates by end date, then name, then id.
func sortCAS(certs []casCertificate) {
	sort.SliceStable(certs, func(i, j int) bool {
		a, b := certs[i], certs[j]
		if a.EndDate != b.EndDate {
			return a.EndDate < b.EndDate
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
}

func casSet(profile string) inventory.Set {
	return inventory.Set{Platform: platform.Aliyun, Profile: profile, Type: platform.ResCertificate}
}

// storeCAS records an uploaded certificate in the inventory.
func storeCAS(ctx context.Context, rt *app.Runtime, profile string, ct casCertificate) {
	account, ok := storeAccount(ctx, rt, profile)
	if !ok {
		return
	}
	ct.Account = account
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, err := rt.Config()
	if err != nil {
		return
	}
	if err := db.Upsert(ctx, casSet(profile), ct.resource(), cfg.TTLFor(platform.ResCertificate)); err != nil {
		rt.Verbosef("inventory: %v", err)
	}
}

// dropCAS removes a deleted certificate from the inventory.
func dropCAS(ctx context.Context, rt *app.Runtime, profile, id string) {
	if db, err := rt.DB(); err == nil {
		if err := db.Delete(ctx, casSet(profile), platform.ResCertificate, id); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
}

func casListCmd(rt *app.Runtime) *cobra.Command {
	var name string
	var expired bool
	var within int
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the uploaded certificates with their expiry",
		Long: help(docCAS,
			`List the certificates uploaded to CAS, with their common name, their
start and end date (UTC) and the days left.`,
			inventoryHelp("certificates"),
			`Filters:
  --name            certificates whose name contains the text
  --expired         certificates that have expired
  --expires-within  certificates with at most that many days left,
                    expired ones included`,
			`A certificate counts as expired from 00:00 UTC of its end date.`),
		Example: `  polyctl aliyun cas certificate list

  # those that expire within 30 days, as JSON
  polyctl aliyun cas certificate list --expires-within 30 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			filterWithin := cmd.Flags().Changed("expires-within")
			if filterWithin && within < 0 {
				return app.UsageErrf("--expires-within must not be negative, got %d", within)
			}
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			rows, cached, err := accountRows(cmd.Context(), rt, prof, platform.ResCertificate, func(ctx context.Context, c *client) ([]platform.Resource, error) {
				return c.casResources(ctx, c.account)
			})
			if err != nil {
				return err
			}
			certs := make([]casCertificate, 0, len(rows))
			for _, r := range rows {
				var ct casCertificate
				if err := r.Decode(&ct); err != nil {
					return fmt.Errorf("decode cached certificate %s: %w", r.ID, err)
				}
				certs = append(certs, ct)
			}
			sortCAS(certs)
			now := casNow()
			views := []casCertView{}
			for _, ct := range certs {
				v := casCertView{Account: ct.Account, ID: ct.ID, Name: ct.Name, CommonName: ct.CommonName, StartDate: ct.StartDate, EndDate: ct.EndDate,
					DaysToExpire: ct.daysToExpire(now), Expired: ct.expired(now), Fingerprint: ct.Fingerprint, Sans: ct.Sans}
				switch {
				case name != "" && !strings.Contains(v.Name, name),
					expired && !v.Expired,
					filterWithin && v.DaysToExpire > within:
					continue
				}
				views = append(views, v)
			}
			counted := output.CountOrNo(len(views), "certificate", "certificates", "uploaded certificates"+casFilterNote(name, expired, filterWithin, within))
			note := ""
			if len(views) == 0 {
				note = "note: "
			}
			rt.Infof("%s%s", note, rt.ListTitle(counted, listAt(cmd.Context(), rt, prof, len(views)), cached))
			return rt.Render(views, func() output.Grid {
				g := output.Grid{Headers: []string{"ID", "NAME", "COMMON_NAME", "START", "END", "DAYS"}, Empty: "no certificates",
					Optional: []string{"NAME", "COMMON_NAME", "START", "END"}}
				accounts := make([]string, len(views))
				for i, v := range views {
					g.Rows = append(g.Rows, []string{v.ID, v.Name, v.CommonName, dashIfEmpty(v.StartDate), dashIfEmpty(v.EndDate), strconv.Itoa(v.DaysToExpire)})
					accounts[i] = v.Account
				}
				return viewOf(cmd.Context(), rt, prof).withAccounts(g, accounts)
			})
		}),
	}
	cmd.Flags().StringVar(&name, "name", "", "only the certificates whose name contains this text")
	cmd.Flags().BoolVar(&expired, "expired", false, "only the expired certificates")
	cmd.Flags().IntVar(&within, "expires-within", 0, "only the certificates with at most this many days left, expired ones included")
	return cmd
}

func casFilterNote(name string, expired, within bool, days int) string {
	var parts []string
	if name != "" {
		parts = append(parts, fmt.Sprintf("named like %q", name))
	}
	if expired {
		parts = append(parts, "expired")
	}
	if within {
		parts = append(parts, fmt.Sprintf("expiring within %d days", days))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// readCASMaterial reads --cert and --key ("-" reads stdin, for one of
// them) and checks them locally: a chain whose first certificate the
// unencrypted key belongs to. Every problem is a usage error (exit code
// 2), raised before any request.
func readCASMaterial(rt *app.Runtime, certFile, keyFile string) (*platform.CertMaterial, error) {
	switch {
	case certFile == "" || keyFile == "":
		return nil, app.UsageErrf("--cert and --key are required (PEM files; - reads stdin)")
	case certFile == "-" && keyFile == "-":
		return nil, app.UsageErrf("--cert and --key cannot both read stdin (-)")
	}
	read := func(flag, path string) ([]byte, error) {
		var b []byte
		var err error
		if path == "-" {
			b, err = io.ReadAll(rt.Stdin)
		} else {
			b, err = os.ReadFile(path)
		}
		if err != nil {
			return nil, app.UsageErrf("--%s: %v", flag, err)
		}
		return b, nil
	}
	c, err := read("cert", certFile)
	if err != nil {
		return nil, err
	}
	k, err := read("key", keyFile)
	if err != nil {
		return nil, err
	}
	return platform.ParseCertMaterial(c, k, casNow())
}

func casUploadCmd(rt *app.Runtime) *cobra.Command {
	var certFile, keyFile string
	cmd := &cobra.Command{
		Use:   "upload <name>",
		Short: "Upload a certificate, or reuse the one of that name",
		Long: help(docCAS,
			`Upload a certificate with its private key to CAS under <name>. ALB
listeners can use its id at once.`,
			`What it needs:
  --cert  the certificate chain, PEM, leaf first (fullchain.pem)
  --key   the private key, PEM, not encrypted (privkey.pem)
  "-" reads one of the two from stdin.`,
			`Names:
  CAS tells certificates apart by name only: when one of that name
  exists in an enabled account of a profile, it is reused as it is and
  nothing is uploaded. So put the
  expiry date in the name, upload_<domain>_<YYYY-MM-DD>: a renewed
  certificate then gets a new name.`,
			`On a terminal:
  Missing files are asked for, and a missing name too, with that name
  proposed.`,
			`In scripts:
  <name>, --cert and --key are required (exit code 2 without them).`,
			`The files are checked before anything is sent: a key that does not
belong to the certificate, or an expired certificate, is refused.`),
		Example: `  polyctl aliyun cas certificate upload upload_example.com_2027-02-01 \
    --cert fullchain.pem --key privkey.pem

  # check the files and show what would happen
  polyctl aliyun cas certificate upload upload_example.com_2027-02-01 \
    --cert fullchain.pem --key privkey.pem --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(app.Arg(args, 0))
			if len(args) > 0 && name == "" {
				return app.UsageErrf("the certificate name is empty")
			}
			if rt.Interactive() && (certFile == "" || keyFile == "") {
				if err := askCASFiles(rt, &certFile, &keyFile); err != nil {
					return err
				}
			}
			mat, err := readCASMaterial(rt, certFile, keyFile)
			if err != nil {
				return err
			}
			if name == "" {
				if name, err = askCASName(rt, mat); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// The profile and the account that hold a certificate of the
			// name, else those a new one goes to.
			sc, err := openEnsuring(ctx, rt, "", "certificate", name, func(ctx context.Context, s *ecsScope) error {
				ct, err := casByName(ctx, s.c, name)
				if err == nil && ct == nil {
					err = fmt.Errorf("%w: certificate %q in the CAS store of %s", platform.ErrNotFound, name, s.where())
				}
				return err
			}, platform.ResCertificate)
			if err != nil {
				return err
			}
			c, prof := sc.c, sc.profile
			target := casTarget(prof, c)
			end := mat.Leaf.NotAfter.UTC().Format("2006-01-02")
			existing, err := casByName(ctx, c, name)
			if err != nil {
				return err
			}
			if existing != nil {
				return casUnchanged(rt, target, *existing)
			}
			change := platform.Change{Resource: casResource(name), Action: platform.Created, ID: platform.Pending, Detail: "end " + end}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			id, err := c.uploadCASCertificate(ctx, name, string(mat.Fullchain), string(mat.PrivKey))
			if platform.HasErrorCode(err, casCodeNameRepeat) {
				// Uploaded meanwhile by someone else: reuse it.
				if again, lerr := casByName(ctx, c, name); lerr == nil && again != nil {
					return casUnchanged(rt, target, *again)
				}
				return fmt.Errorf("certificate name %q is taken in the CAS store, but no uploaded certificate of that name is listed: %w", name, err)
			}
			if err != nil {
				return err
			}
			s, _ := c.cas()
			storeCAS(ctx, rt, prof, casCertificate{ID: id, Name: name, CommonName: mat.Leaf.Subject.CommonName,
				StartDate: mat.Leaf.NotBefore.UTC().Format("2006-01-02"), EndDate: end, NotAfter: end,
				Fingerprint: casSHA1(mat), Sans: strings.Join(mat.Names(), ","), Endpoint: s.Endpoint, Account: c.account, Source: "cas"})
			change.ID = id
			rt.Infof("uploaded certificate %s (id %s) to %s%s", name, id, s.Endpoint, rt.Via(target))
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&certFile, "cert", "", "PEM file of the certificate chain, leaf first (fullchain.pem); - reads stdin")
	cmd.Flags().StringVar(&keyFile, "key", "", "PEM file of the unencrypted private key; - reads stdin")
	return cmd
}

// askCASFiles asks for the --cert and --key that upload misses in the
// interactive flow, as paths (~ expanded), each checked as it is typed:
// the chain must hold a PEM certificate, and the key must be an
// unencrypted PEM key of its first certificate. Standard input is the
// terminal here, so "-" is refused.
func askCASFiles(rt *app.Runtime, certFile, keyFile *string) error {
	readPath := func(v string) ([]byte, error) {
		v = strings.TrimSpace(v)
		switch v {
		case "":
			return nil, errors.New("a file path is required")
		case "-":
			return nil, errors.New("standard input is the terminal: give a file path")
		}
		return os.ReadFile(platform.ExpandHome(v))
	}
	var chain []byte
	if *certFile == "" {
		v, err := rt.AskInput("--cert", "Certificate chain file (PEM, leaf first: fullchain.pem)", "", func(v string) error {
			b, err := readPath(v)
			if err != nil {
				return err
			}
			if !strings.Contains(string(b), "-----BEGIN CERTIFICATE-----") {
				return errors.New("no PEM certificate in the file")
			}
			return nil
		})
		if err != nil {
			return err
		}
		*certFile = platform.ExpandHome(v)
	}
	if *certFile != "-" {
		chain, _ = os.ReadFile(*certFile)
	}
	if *keyFile == "" {
		v, err := rt.AskInput("--key", "Private key file (unencrypted PEM: privkey.pem)", "", func(v string) error {
			b, err := readPath(v)
			if err != nil {
				return err
			}
			if chain == nil {
				return nil
			}
			_, err = platform.ParseCertMaterial(chain, b, casNow())
			return inline(err)
		})
		if err != nil {
			return err
		}
		*keyFile = platform.ExpandHome(v)
	}
	return nil
}

// askCASName asks for the <name> of upload in the interactive flow, with
// upload_<root domain>_<YYYY-MM-DD of NotAfter> of the certificate proposed
// (when its first name has a registered domain).
func askCASName(rt *app.Runtime, mat *platform.CertMaterial) (string, error) {
	proposal := ""
	if names := mat.Names(); len(names) > 0 {
		if root, err := platform.RegisteredDomain(strings.TrimPrefix(names[0], "*.")); err == nil {
			proposal = casCertName(root, mat.Leaf.NotAfter)
		}
	}
	return rt.AskInput("<name>", "Name of the certificate (an uploaded certificate of the name is reused)", proposal, app.RequireValue("the name"))
}

// casByName returns the uploaded certificate of the name (exact match), or
// nil.
func casByName(ctx context.Context, c *client, name string) (*casCertificate, error) {
	certs, _, err := c.listCASCertificates(ctx)
	if err != nil {
		return nil, err
	}
	for _, ct := range certs {
		if ct.Name == name {
			return &ct, nil
		}
	}
	return nil, nil
}

func casUnchanged(rt *app.Runtime, target platform.Target, ct casCertificate) error {
	detail := "already uploaded"
	if ct.EndDate != "" {
		detail += ", end " + ct.EndDate
	}
	rep := platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{{Resource: casResource(ct.Name), Action: platform.Unchanged, ID: ct.ID, Detail: detail}}}
	return rt.RenderReport(rep)
}

func casDeleteCmd(rt *app.Runtime) *cobra.Command {
	var expired, force bool
	var regions []string
	cmd := &cobra.Command{
		Use:   "delete [<cert-id>]",
		Short: "Delete an uploaded certificate, or every expired one",
		Long: help(docCAS,
			`Delete the uploaded certificate <cert-id>, or with --expired every
uploaded certificate that has expired. "cas certificate list" shows
the ids.`,
			`A certificate in use:
  CAS deletes a certificate that a listener still uses without a word.
  So polyctl first reads the HTTPS and QUIC listeners of your ALB load
  balancers, and does not delete a certificate one of them uses.
  Other products are not checked. --force deletes without the check:
  listeners that use the certificate stop working.`,
			`On a terminal:
  Without <cert-id> or --expired, you choose what to delete from a
  list. The certificates are shown and you confirm the deletion.`,
			`In scripts:
  <cert-id> or --expired is required, and --yes (exit code 2 without
  them).`,
			`--region limits the regions whose listeners are read. --dry-run runs
the check and reports what would be deleted.`),
		Example: `  polyctl aliyun cas certificate delete 1234567

  # every expired certificate that no listener uses, without the question
  polyctl aliyun cas certificate delete --expired --yes

  # show what would be deleted, skipped or refused
  polyctl aliyun cas certificate delete --expired --dry-run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var id string
			switch {
			case expired && len(args) == 1:
				return app.UsageErrf("--expired deletes every expired certificate: pass either <cert-id> or --expired")
			case !expired && len(args) == 0 && !rt.Interactive():
				return app.UsageErrf("pass the id of the certificate to delete, or --expired")
			case len(args) == 1:
				id = strings.TrimSpace(args[0])
				if n, err := strconv.ParseInt(id, 10, 64); err != nil || n <= 0 {
					return app.UsageErrf("certificate id %q is not a positive integer", args[0])
				}
			}
			if !rt.DryRun() {
				what := "delete certificate " + id
				if expired {
					what = "delete the expired certificates"
				}
				if err := rt.CanConfirm(what); err != nil {
					return err
				}
			}
			// The profile and the account whose inventory holds the
			// certificate named.
			c, p, err := openHolding(ctx, rt, id, "the certificates to delete", platform.ResCertificate)
			if err != nil {
				return err
			}
			certs, s, err := c.listCASCertificates(ctx)
			if err != nil {
				return err
			}
			if !expired && id == "" {
				// The interactive flow: every expired certificate, or one
				// uploaded certificate.
				v, err := pickCASDelete(rt, certs)
				if err != nil {
					return err
				}
				if v == allExpiredValue {
					expired = true
				} else {
					id = v
				}
			}
			d := casDeleter{rt: rt, c: c, profile: p.Name, store: s, force: force, regions: regions}
			if expired {
				return d.expired(ctx, certs)
			}
			for _, ct := range certs {
				if ct.ID == id {
					return d.one(ctx, ct)
				}
			}
			return fmt.Errorf("%w: certificate %s is not in the CAS store %s of %s", platform.ErrNotFound, id, s.Endpoint, c.at(p.Name, ""))
		},
	}
	cmd.Flags().BoolVar(&expired, "expired", false, "delete every uploaded certificate that has expired, instead of <cert-id>")
	cmd.Flags().BoolVar(&force, "force", false, "delete without checking whether ALB listeners use the certificate")
	cmd.Flags().StringSliceVar(&regions, "region", nil, "regions whose ALB listeners are checked (default: every region of the account)")
	app.FlagValue(cmd.Flags(), "region", "regions")
	return cmd
}

// casDeleter deletes uploaded certificates after the reference check.
type casDeleter struct {
	rt      *app.Runtime
	c       *client
	profile string
	store   casScope
	force   bool
	regions []string
}

func (d *casDeleter) target() platform.Target { return casTarget(d.profile, d.c) }

// references reads the ALB listeners once for every certificate of the
// command; nil with --force.
func (d *casDeleter) references(ctx context.Context) (*casReferences, error) {
	if d.force {
		return nil, nil
	}
	regions, named, err := d.c.albRegions(ctx, d.regions)
	if err != nil {
		return nil, err
	}
	d.rt.Verbosef("checking the ALB listeners of %s", strings.Join(regions, ", "))
	refs, err := d.c.casCertificateReferences(ctx, regions, named)
	if err != nil {
		return nil, err
	}
	d.rt.Infof("%s", casOnlyALBNote)
	return refs, nil
}

func casLabel(ct casCertificate) string {
	label := ct.ID
	if ct.Name != "" {
		label += " (" + ct.Name
		if ct.EndDate != "" {
			label += ", end " + ct.EndDate
		}
		label += ")"
	}
	return label
}

func casRefList(refs []casReference) string {
	parts := make([]string, 0, len(refs))
	for _, r := range refs {
		parts = append(parts, r.String())
	}
	return strings.Join(parts, "; ")
}

func (d *casDeleter) deleteStep(ct casCertificate) platform.Step {
	return platform.Step{Resource: casResource(ct.ID), Action: platform.Deleted, ID: ct.ID, Desc: ct.Name,
		Apply: func(ctx context.Context) (platform.Change, error) {
			if err := d.c.deleteCASCertificate(ctx, ct.ID); err != nil {
				return platform.Change{ID: ct.ID}, err
			}
			dropCAS(ctx, d.rt, d.profile, ct.ID)
			return platform.Change{}, nil
		}}
}

func (d *casDeleter) one(ctx context.Context, ct casCertificate) error {
	refs, err := d.references(ctx)
	if err != nil {
		return err
	}
	if used := refs.of(ct.ID); len(used) > 0 {
		if d.rt.DryRun() {
			return d.rt.RenderReport(platform.Report{Target: d.target(), DryRun: true, Changes: []platform.Change{{Resource: casResource(ct.ID),
				Action: platform.Skipped, ID: ct.ID, Detail: "would refuse: used by " + casRefList(used)}}})
		}
		for _, r := range used {
			d.rt.Infof("cannot delete certificate %s: used by %s", ct.ID, r)
		}
		return fmt.Errorf("certificate %s is used by %s: put another certificate there first, or pass --force to delete it anyway", ct.ID, output.Count(len(used), "ALB listener", "ALB listeners"))
	}
	d.rt.Infof("certificate %s in %s%s", casLabel(ct), d.store.Endpoint, d.rt.Via(d.target()))
	change := platform.Change{Resource: casResource(ct.ID), Action: platform.Deleted, ID: ct.ID, Detail: ct.Name}
	if done, err := d.rt.WouldWrite(d.target(), change); done || err != nil {
		return err
	}
	question := fmt.Sprintf("Delete certificate %s from %s?", casLabel(ct), d.store.Endpoint)
	if d.force {
		question = fmt.Sprintf("Delete certificate %s from %s without checking ALB listeners? Listeners that use it stop working", casLabel(ct), d.store.Endpoint)
	}
	ok, err := d.rt.Confirm(ctx, question, false)
	if err != nil {
		return err
	}
	if !ok {
		return platform.Declinedf("certificate %s was not deleted", ct.ID)
	}
	plan := platform.Plan{Steps: []platform.Step{d.deleteStep(ct)}}
	rep, err := d.rt.RunPlan(ctx, d.target(), &plan)
	if err != nil {
		return err
	}
	d.rt.Infof("deleted certificate %s%s", casLabel(ct), d.rt.Via(d.target()))
	return d.rt.RenderReport(rep)
}

func (d *casDeleter) expired(ctx context.Context, certs []casCertificate) error {
	now := casNow()
	var old []casCertificate
	for _, ct := range certs {
		if ct.expired(now) {
			old = append(old, ct)
		}
	}
	sortCAS(old)
	if len(old) == 0 {
		d.rt.Infof("note: no expired uploaded certificates in %s%s", d.store.Endpoint, d.rt.Via(d.target()))
		return d.rt.RenderReport(platform.Report{Target: d.target(), DryRun: d.rt.DryRun()})
	}
	refs, err := d.references(ctx)
	if err != nil {
		return err
	}
	plan := platform.Plan{ContinueOnError: true}
	var doomed []casCertificate
	for _, ct := range old {
		if used := refs.of(ct.ID); len(used) > 0 {
			plan.Add(platform.Step{Resource: casResource(ct.ID), Action: platform.Skipped, ID: ct.ID, Desc: "used by " + casRefList(used)})
			continue
		}
		doomed = append(doomed, ct)
		plan.Add(d.deleteStep(ct))
	}
	if len(doomed) > 0 && !d.rt.DryRun() {
		d.rt.Infof("expired certificates to delete from %s%s:", d.store.Endpoint, d.rt.Via(d.target()))
		for _, ct := range doomed {
			d.rt.Infof("  %s", casLabel(ct))
		}
		question := fmt.Sprintf("Delete %s?", output.Count(len(doomed), "expired certificate", "expired certificates"))
		if d.force {
			question = fmt.Sprintf("Delete %s without checking ALB listeners?", output.Count(len(doomed), "expired certificate", "expired certificates"))
		}
		ok, err := d.rt.Confirm(ctx, question, false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("no certificate was deleted")
		}
	}
	rep, err := d.rt.RunPlan(ctx, d.target(), &plan)
	sum := platform.Summarize(rep.Changes)
	rep.Summary = &sum
	if rerr := d.rt.RenderReport(rep); rerr != nil && err == nil {
		err = rerr
	}
	var pe *platform.PartialError
	if errors.As(err, &pe) {
		return fmt.Errorf("%d of %s failed; first error: %v", pe.Failed, output.Count(len(doomed), "expired certificate deletion", "expired certificate deletions"), pe.First)
	}
	return err
}

// casSHA1 is the SHA-1 fingerprint of the leaf as CAS writes it:
// upper-case hexadecimal without colons.
func casSHA1(m *platform.CertMaterial) string {
	sum := sha1.Sum(m.Leaf.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
