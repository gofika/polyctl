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
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func cloudfrontCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cloudfront",
		Short: "Manage CloudFront distributions and invalidations, list policies",
		Long: help(docCloudFront,
			`Manage the distributions of Amazon CloudFront and their invalidations,
and list the policies of their cache behaviors. CloudFront is global: its
commands have no --region.`,
			`Start here:
  polyctl aws cloudfront distribution list              list them
  polyctl aws cloudfront distribution get <name>        show one
  polyctl aws cloudfront distribution create --origin <host> --alias <domain>
  polyctl aws cloudfront invalidation create <name> '/*'  empty its caches
  polyctl aws cloudfront policy list                    list the policies`),
	}
	dist := &cobra.Command{
		Use:   "distribution",
		Short: "Create, change, delete, list and show CloudFront distributions",
		Long: help(docCloudFront,
			`Create, change, enable, disable, delete, list and show CloudFront
distributions. A change takes minutes to reach every edge location.`,
			distRefHelp,
			`A name that several distributions have is asked about on a terminal. In
scripts it is exit code 5: pass --profile, --account or the id.`),
	}
	dist.AddCommand(distListCmd(rt), distGetCmd(rt), distCreateCmd(rt), distUpdateCmd(rt), distStateCmd(rt, true), distStateCmd(rt, false), distDeleteCmd(rt))
	cmd.AddCommand(dist, cfInvalidationCmd(rt), cfPolicyCmd(rt))
	return cmd
}

// completeDist completes the <name> of a distribution command.
func completeDist(rt *app.Runtime) app.CompletionFunc {
	return app.CompleteNames(rt, platform.AWS, platform.ResDistribution, func(ctx context.Context, r inventory.Resource) bool {
		d, ok := distOf(r)
		return ok && keepAccount(ctx, rt, r.Profile, d.Account)
	})
}

// --------------------------------------------------------------- views

// distView is a distribution of `cloudfront distribution list`.
type distView struct {
	ID      string     `json:"id" yaml:"id"`
	Profile string     `json:"profile" yaml:"profile"`
	ARN     string     `json:"arn" yaml:"arn"`
	Domain  string     `json:"domain" yaml:"domain"`
	Aliases []string   `json:"aliases" yaml:"aliases"`
	Enabled bool       `json:"enabled" yaml:"enabled"`
	Status  string     `json:"status" yaml:"status"`
	Staging bool       `json:"staging" yaml:"staging"`
	Origins []cfOrigin `json:"origins" yaml:"origins"`
	// Certificate is the ARN of the ACM certificate, "" for an IAM one and
	// for the certificate of *.cloudfront.net.
	Certificate  string     `json:"certificate_arn" yaml:"certificate_arn"`
	PriceClass   string     `json:"price_class" yaml:"price_class"`
	WebACL       string     `json:"web_acl" yaml:"web_acl"`
	Comment      string     `json:"comment" yaml:"comment"`
	LastModified *time.Time `json:"last_modified" yaml:"last_modified"`
	// Account is the AWS account of the distribution, when known.
	Account string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
}

// distDetail is the output of `cloudfront distribution get`.
type distDetail struct {
	distView        `yaml:",inline"`
	OriginGroups    []cfOriginGroup `json:"origin_groups" yaml:"origin_groups"`
	DefaultBehavior cfBehavior      `json:"default_behavior" yaml:"default_behavior"`
	Behaviors       []cfBehavior    `json:"behaviors" yaml:"behaviors"`
	IAMCertificate  string          `json:"iam_certificate_id,omitempty" yaml:"iam_certificate_id,omitempty"`
	MinTLS          string          `json:"min_tls" yaml:"min_tls"`
	HTTPVersion     string          `json:"http_version" yaml:"http_version"`
	IPv6            bool            `json:"ipv6" yaml:"ipv6"`
	// RootObject and Logging are null when they are not known: the local
	// inventory has them only of a distribution get has read.
	RootObject *string    `json:"default_root_object" yaml:"default_root_object"`
	Logging    *cfLogging `json:"logging" yaml:"logging"`
}

func distViewOf(profile string, d distribution) distView {
	return distView{ID: d.ID, Profile: profile, ARN: d.ARN, Domain: d.Domain, Aliases: append([]string{}, d.Aliases...), Enabled: d.Enabled,
		Status: d.Status, Staging: d.Staging, Origins: append([]cfOrigin{}, d.Origins...), Certificate: d.Certificate, PriceClass: d.PriceClass,
		WebACL: d.WebACL, Comment: d.Comment, LastModified: timePtr(&d.LastModified), Account: d.Account}
}

func distDetailOf(profile string, d distribution) distDetail {
	out := distDetail{distView: distViewOf(profile, d), OriginGroups: append([]cfOriginGroup{}, d.Groups...), DefaultBehavior: d.Default,
		Behaviors: append([]cfBehavior{}, d.Others...), IAMCertificate: d.IAMCertificate, MinTLS: d.MinTLS, HTTPVersion: d.HTTPVersion, IPv6: d.IPv6}
	if d.Detailed {
		out.RootObject, out.Logging = &d.RootObject, &d.Logging
	}
	return out
}

// moreCell is the first value of a list, and how many more there are:
// "www.example.com (+2)", "" for none.
func moreCell(vs []string) string {
	switch len(vs) {
	case 0:
		return ""
	case 1:
		return vs[0]
	}
	return fmt.Sprintf("%s (+%d)", vs[0], len(vs)-1)
}

// originCell is the host of the origin the default behavior uses (of the
// primary one, for an origin group), and how many more origins there are.
func originCell(d distribution) string {
	main := d.Default.Origin
	for _, g := range d.Groups {
		if g.ID == main && len(g.Members) > 0 {
			main = g.Members[0]
		}
	}
	var hosts []string
	for _, o := range d.Origins {
		if o.ID == main {
			hosts = append([]string{o.Host}, hosts...)
		} else {
			hosts = append(hosts, o.Host)
		}
	}
	return moreCell(hosts)
}

func distListGrid(ds []distribution) output.Grid {
	g := output.Grid{Headers: []string{"ALIASES", "DOMAIN", "STATE", "STATUS", "ORIGIN", "ID"}, Empty: "no CloudFront distributions", Optional: []string{"ALIASES"}}
	for _, d := range ds {
		g.Rows = append(g.Rows, []string{dashIfEmpty(moreCell(d.Aliases)), d.Domain, d.state(), d.Status, dashIfEmpty(originCell(d)), d.ID})
	}
	return g
}

// nameOrID is a policy or an origin access control as it is shown: its
// name, or its id when the name is not known.
func nameOrID(name, id string) string {
	if name != "" {
		return name
	}
	return id
}

// originText is the target of an origin in the detail view:
// "https-only  site-lb.example.com/app", "s3  b.s3.us-east-1.amazonaws.com
// (origin access control polyctl-acme-static)".
func originText(o cfOrigin) string {
	s := o.Protocol + "  " + o.Host + o.Path
	switch {
	case o.OAC != "":
		s += " (origin access control " + nameOrID(o.OACName, o.OAC) + ")"
	case o.LegacyIdentity != "":
		s += " (" + o.LegacyIdentity + ")"
	case o.VPCOrigin != "":
		s += " (VPC origin " + o.VPCOrigin + ")"
	}
	return s
}

// behaviorRows adds the rows of one cache behavior to the detail view.
func behaviorRows(g *output.Grid, title string, b cfBehavior) {
	cache := nameOrID(b.CachePolicy, b.CachePolicyID)
	if cache == "" {
		cache = "none (legacy cache settings)"
	}
	g.Rows = append(g.Rows,
		[]string{"  " + title, "-> " + b.Origin},
		[]string{"    viewer protocol", b.ViewerProtocol},
		[]string{"    cache policy", cache},
		[]string{"    origin request policy", orNone(nameOrID(b.OriginRequestPolicy, b.OriginRequestPolicyID))})
	if b.ResponseHeadersID != "" {
		g.Rows = append(g.Rows, []string{"    response headers policy", b.ResponseHeadersID})
	}
	if len(b.Methods) > 0 {
		g.Rows = append(g.Rows, []string{"    methods", strings.Join(b.Methods, ", ")})
	}
}

func distDetailGrid(d distDetail) output.Grid {
	cert := d.Certificate
	switch {
	case cert != "":
	case d.IAMCertificate != "":
		cert = "IAM certificate " + d.IAMCertificate
	default:
		cert = "*.cloudfront.net (default)"
	}
	root, logging := "not in the local inventory", "not in the local inventory"
	if d.RootObject != nil {
		root = orNone(*d.RootObject)
	}
	if l := d.Logging; l != nil {
		logging = "off"
		if l.Enabled {
			logging = l.Bucket + "/" + l.Prefix
		}
	}
	state := "disabled"
	if d.Enabled {
		state = "enabled"
	}
	g := output.Grid{Rows: [][]string{
		{"ID", d.ID},
		{"DOMAIN", d.Domain},
		{"ALIASES", joinOrNone(d.Aliases)},
		{"STATE", state},
		{"STATUS", d.Status},
		{"PROFILE", d.Profile},
	}}
	row := func(k, v string) { g.Rows = append(g.Rows, []string{k, v}) }
	if d.Account != "" {
		row("ACCOUNT", d.Account)
	}
	row("ARN", d.ARN)
	if d.Staging {
		row("STAGING", "true")
	}
	row("CERTIFICATE", cert)
	row("MIN TLS", dashIfEmpty(d.MinTLS))
	row("PRICE CLASS", dashIfEmpty(d.PriceClass))
	row("HTTP VERSION", dashIfEmpty(d.HTTPVersion))
	row("IPV6", strconv.FormatBool(d.IPv6))
	row("WAF", orNone(d.WebACL))
	row("LOGGING", logging)
	row("DEFAULT ROOT OBJECT", root)
	row("COMMENT", dashIfEmpty(d.Comment))
	row("LAST MODIFIED", timeStr(d.LastModified))
	g.Rows = append(g.Rows, []string{"ORIGINS"})
	for _, o := range d.Origins {
		row("  "+o.ID, originText(o))
	}
	if len(d.OriginGroups) > 0 {
		g.Rows = append(g.Rows, []string{"ORIGIN GROUPS"})
		for _, og := range d.OriginGroups {
			row("  "+og.ID, strings.Join(og.Members, ", "))
		}
	}
	g.Rows = append(g.Rows, []string{"BEHAVIORS"})
	for _, b := range d.Behaviors {
		behaviorRows(&g, b.Path, b)
	}
	behaviorRows(&g, "default (*)", d.DefaultBehavior)
	return g
}

// ---------------------------------------------------------------- list

func distListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the CloudFront distributions",
		Long: help(docCloudFront,
			`List the CloudFront distributions of every account, with their aliases,
domain, state and origin. STATUS is InProgress while CloudFront brings a
change to its edge locations, then Deployed.`,
			app.InventoryHelp("distributions", "AWS")),
		Example: `  polyctl aws cloudfront distribution list

  # as AWS has them now, such as the status after a change
  polyctl aws cloudfront distribution list --refresh

  # the domain and the aliases of each, as JSON
  polyctl aws cloudfront distribution list -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			ds, cached, err := listedDists(ctx, rt, profile)
			if err != nil {
				return err
			}
			slices.SortFunc(ds, func(a, b distribution) int { return strings.Compare(a.name()+"|"+a.ID, b.name()+"|"+b.ID) })
			where := globalPlace(ctx, rt, nil, profile, len(ds))
			title := rt.ListTitle(output.CountOrNo(len(ds), distWhat, distWhat+"s", distWhat+"s"), where, cached)
			out := make([]distView, len(ds))
			accounts := make([]string, len(ds))
			for i, d := range ds {
				out[i], accounts[i] = distViewOf(profile, d), d.Account
			}
			return rt.RenderTitled(title, out, func() output.Grid {
				return viewOf(ctx, rt, profile, "").withAccounts(distListGrid(ds), accounts)
			})
		}),
	}
}

// listedDists are the distributions a list shows of a profile: those of
// the inventory in the scope of the call, read from AWS first when stale;
// live those of a disabled account --account names, which the inventory
// does not hold.
func listedDists(ctx context.Context, rt *app.Runtime, profile string) (ds []distribution, cached bool, err error) {
	if pinnedDisabled(ctx, rt, profile) {
		if rt.Flags.Offline {
			return nil, false, app.ErrOffline
		}
		c, err := openProfile(ctx, rt, profile)
		if err != nil {
			return nil, false, err
		}
		ds, err := c.listDistributions(ctx)
		for i := range ds {
			ds[i].Account = c.ownerAccount(ctx)
		}
		return ds, false, err
	}
	rows, cached, err := rt.EnsureSet(ctx, distSet(profile), func(ctx context.Context) ([]platform.Resource, error) {
		c, err := openLogin(ctx, rt)
		if err != nil {
			return nil, err
		}
		return c.Sync(ctx, platform.ResDistribution)
	})
	if err != nil {
		if rt.Flags.Offline && errors.Is(err, inventory.ErrNeverSynced) {
			return nil, false, fmt.Errorf("%w: %v", app.ErrOffline, err)
		}
		return nil, false, err
	}
	for _, r := range rows {
		if d, ok := distOf(r); ok && keepAccount(ctx, rt, profile, d.Account) {
			ds = append(ds, d)
		}
	}
	return ds, cached, nil
}

// ----------------------------------------------------------------- get

func distGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Show one CloudFront distribution",
		Long: help(docCloudFront,
			`Show a CloudFront distribution: its aliases, certificate, origins and
cache behaviors, with the names of their policies, and its price class,
WAF and logging.`,
			readLiveHelp,
			distArgHelp),
		Example: `  polyctl aws cloudfront distribution get www.example.com

  # by its CloudFront domain, as JSON
  polyctl aws cloudfront distribution get d111111abcdef8.cloudfront.net -o json`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDist(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name, profile, err := distArg(ctx, rt, args, distWhat, nil)
			if err != nil {
				return err
			}
			var d distribution
			if rt.Flags.Offline {
				ref, err := parseDistRef(name)
				if err != nil {
					return err
				}
				h, err := findDist(ctx, rt, ref, profile)
				if err != nil {
					return err
				}
				rt.Infof("%s %s %s%s", distWhat, h.d.ID, rowAt(ctx, rt, h.profile, h.d.Account, "").Via(), rt.CacheNoteOf(ctx, inventory.Set{Platform: platform.AWS, Profile: h.profile, Type: platform.ResDistribution}))
				d, profile = h.d, h.profile
			} else {
				l, err := resolveDist(ctx, rt, name, profile)
				if err != nil {
					return err
				}
				l.c.nameParts(ctx, &l.d, rt.Infof)
				d, profile = l.d, l.profile
				// The inventory then has the names too.
				l.store(ctx, rt)
			}
			v := distDetailOf(profile, d)
			return rt.Render(v, func() output.Grid { return distDetailGrid(v) })
		},
	}
}
