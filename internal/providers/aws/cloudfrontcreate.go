package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// The managed policies of a new distribution, by name.
const (
	cfNoCache       = "Managed-CachingDisabled"
	cfCacheObjects  = "Managed-CachingOptimized"
	cfSendAll       = "Managed-AllViewer"
	cfSendAllNoHost = "Managed-AllViewerExceptHostHeader"
)

// distCreation is a distribution create once its flags are resolved.
type distCreation struct {
	c       *client
	profile string
	f       *distFlags
	target  cfTarget
	s       *distSettings
	// disabled and stated are --disabled and whether it was given.
	disabled, stated bool
	// tags are those of a new distribution, asked those of --tag.
	tags, asked map[string]string
	// token is the caller reference: the same command in the same account
	// has the same one, so a repeated create finds what the first one made.
	token string
	// again are the flags of a command that changes one that exists
	// (sameLogin).
	again string
}

func (n *distCreation) aliases() []string {
	if n.s.aliases == nil {
		return nil
	}
	return *n.s.aliases
}

// name is how the new distribution is called in the report.
func (n *distCreation) name() string {
	if a := n.aliases(); len(a) > 0 {
		return a[0]
	}
	return n.target.host
}

// config is the configuration of the new distribution: what was asked for,
// and for the rest the defaults that fit the origin.
func (n *distCreation) config() (*cftypes.DistributionConfig, error) {
	t := n.target
	o := cftypes.Origin{Id: awssdk.String(t.host), DomainName: awssdk.String(t.host), OriginPath: awssdk.String("")}
	methods := cftypes.Method("").Values()
	if t.bucket != "" {
		o.S3OriginConfig, o.OriginAccessControlId = &cftypes.S3OriginConfig{OriginAccessIdentity: awssdk.String("")}, n.s.oac.id
	} else {
		o.CustomOriginConfig = customOrigin(t.protocol)
	}
	if t.bucket != "" || t.website {
		// The bucket policy lets CloudFront read objects, and a website
		// endpoint answers nothing else.
		methods = []cftypes.Method{cftypes.MethodGet, cftypes.MethodHead, cftypes.MethodOptions}
	}
	cached := []cftypes.Method{cftypes.MethodGet, cftypes.MethodHead}
	cfg := &cftypes.DistributionConfig{
		CallerReference: awssdk.String(n.token), Comment: awssdk.String(""), Enabled: awssdk.Bool(!n.disabled),
		HttpVersion: cftypes.HttpVersionHttp2and3, IsIPV6Enabled: awssdk.Bool(true), PriceClass: cftypes.PriceClassPriceClassAll,
		Origins: &cftypes.Origins{Quantity: awssdk.Int32(1), Items: []cftypes.Origin{o}},
		DefaultCacheBehavior: &cftypes.DefaultCacheBehavior{TargetOriginId: o.Id, ViewerProtocolPolicy: cftypes.ViewerProtocolPolicyRedirectToHttps, Compress: awssdk.Bool(true),
			AllowedMethods: &cftypes.AllowedMethods{Quantity: awssdk.Int32(int32(len(methods))), Items: methods,
				CachedMethods: &cftypes.CachedMethods{Quantity: awssdk.Int32(int32(len(cached))), Items: cached}}},
	}
	if n.s.certificate == nil {
		cfg.ViewerCertificate = &cftypes.ViewerCertificate{CloudFrontDefaultCertificate: awssdk.Bool(true)}
	}
	s := *n.s
	s.originID, s.origin = t.host, nil
	if _, err := s.apply(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// defaultPolicies fills in the policies that were not named: objects of a
// bucket are cached; what a server or a load balancer answers is not, and
// it gets the whole request of the viewer, so a distribution put in front
// of an application changes nothing it does.
func (n *distCreation) defaultPolicies(ctx context.Context) error {
	cache, send := cfNoCache, cfSendAll
	switch {
	case n.target.bucket != "" || n.target.website:
		cache, send = cfCacheObjects, ""
	case n.target.ownHost:
		send = cfSendAllNoHost
	}
	def := func(kind, name string, to **cfPolicy) error {
		if *to != nil || name == "" {
			return nil
		}
		all, err := n.c.policies(ctx, kind)
		if err != nil {
			return err
		}
		p, err := findPolicy(all, kind, name)
		*to = &p
		return err
	}
	if err := def(cfCachePolicy, cache, &n.s.cachePolicy); err != nil {
		return err
	}
	return def(cfOriginRequestPolicy, send, &n.s.originPolicy)
}

// againPrefix begins the caller reference of a create whose token belongs
// to a distribution deleted since.
func (n *distCreation) againPrefix() string { return n.token[:32] + "-" }

// made reports whether a caller reference is one of this command.
func (n *distCreation) made(ref string) bool {
	return ref == n.token || strings.HasPrefix(ref, n.againPrefix())
}

// existing finds the distribution an earlier run of the same create made,
// or nil: one that has an alias asked for, or the caller reference of this
// command. Only a read of a distribution tells its reference, so without
// all just those with the origin asked for are read; all reads every one,
// as the origin may have been changed since. One with other settings is an
// error that names the command to change it.
func (n *distCreation) existing(ctx context.Context, all bool) (*locatedDist, error) {
	ds, err := n.c.listDistributions(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		shared := slices.ContainsFunc(d.Aliases, func(a string) bool { return slices.Contains(n.aliases(), platform.NormalizeDomain(a)) })
		if !shared && !all && !slices.ContainsFunc(d.Origins, func(o cfOrigin) bool { return o.Host == n.target.host }) {
			continue
		}
		r, err := n.c.getDistribution(ctx, d.ID)
		if errors.Is(err, platform.ErrNotFound) {
			// Deleted since it was listed.
			continue
		}
		if err != nil {
			return nil, err
		}
		if !shared && !n.made(awssdk.ToString(r.cfg.CallerReference)) {
			continue
		}
		diff, err := n.differs(r)
		if err != nil {
			return nil, err
		}
		if diff != "" {
			err := fmt.Errorf("distribution %s (%s) exists already with other settings (%s); change it with `polyctl aws cloudfront distribution update %s`", r.d.name(), r.d.ID, diff, r.d.ID+n.again)
			if !shared {
				// The comment is a part of the reference.
				err = fmt.Errorf("%w, or create another one with a --comment of its own", err)
			}
			return nil, err
		}
		return &locatedDist{cfRead: r, c: n.c, profile: n.profile}, nil
	}
	return nil, nil
}

// differs says in what the distribution read differs from what was asked
// for, "" when in nothing. Only the settings given count: the defaults may
// have been changed since.
func (n *distCreation) differs(r *cfRead) (string, error) {
	if len(r.d.Origins) != 1 || r.d.Origins[0].Host != n.target.host {
		return "another origin", nil
	}
	s := *n.s
	s.originID, s.origin = r.d.Origins[0].ID, nil
	if !n.f.given["cache-policy"] {
		s.cachePolicy = nil
	}
	if !n.f.given["origin-request-policy"] {
		s.originPolicy = nil
	}
	if !n.f.given["certificate"] {
		s.certificate = nil
	}
	if n.stated {
		s.enabled = awssdk.Bool(!n.disabled)
	}
	cs, err := s.apply(r.cfg)
	if err != nil {
		return "", err
	}
	var out []string
	for _, c := range cs {
		if c.changes() {
			out = append(out, fmt.Sprintf("%s is %s", c.key, orNone(c.from)))
		}
	}
	return strings.Join(out, "; "), nil
}

// create creates the distribution. When CloudFront knows the caller
// reference, either a first attempt whose answer was lost made it, or an
// earlier run whose distribution has been changed since (an error of
// existing), or deleted: its reference cannot be used again.
func (n *distCreation) create(ctx context.Context) (*locatedDist, error) {
	cfg, err := n.config()
	if err != nil {
		return nil, err
	}
	r, err := n.c.createDistribution(ctx, cfg, n.tags)
	if platform.HasErrorCode(err, "DistributionAlreadyExists", "CNAMEAlreadyExists") {
		if l, ferr := n.existing(ctx, platform.HasErrorCode(err, "DistributionAlreadyExists")); ferr != nil || l != nil {
			return l, ferr
		}
		if platform.HasErrorCode(err, "DistributionAlreadyExists") {
			cfg.CallerReference = awssdk.String(n.againPrefix() + newClientToken())
			r, err = n.c.createDistribution(ctx, cfg, n.tags)
		}
	}
	if err != nil {
		return nil, cfAliasErr(err)
	}
	return &locatedDist{cfRead: r, c: n.c, profile: n.profile}, nil
}

// tagStep gives the distribution the tags it lacks of those asked for. No
// other command sets them, so a repeated create does.
func (l *locatedDist) tagStep(ctx context.Context, resource string, asked map[string]string) (platform.Step, error) {
	have, err := l.c.distributionTags(ctx, l.d.ARN)
	if err != nil {
		return platform.Step{}, err
	}
	missing := map[string]string{}
	var all, set []string
	for _, k := range slices.Sorted(maps.Keys(asked)) {
		all = append(all, k+"="+asked[k])
		if v, ok := have[k]; !ok || v != asked[k] {
			missing[k] = asked[k]
			set = append(set, k+"="+asked[k])
		}
	}
	s := platform.Step{Resource: resource + "/tags", ID: l.d.ID, Desc: strings.Join(all, ", ")}
	if len(missing) > 0 {
		s.Action, s.Desc = platform.Updated, "set "+strings.Join(set, ", ")
		s.Apply = func(ctx context.Context) (platform.Change, error) {
			return platform.Change{}, l.c.tagDistribution(ctx, l.d.ARN, missing)
		}
	}
	return s, nil
}

// aliasDNS are the commands that point the aliases at the distribution, and
// notes for the names no command of polyctl can point there.
func aliasDNS(ctx context.Context, rt *app.Runtime, d distribution) (commands, notes []string) {
	db, err := rt.DB()
	if err != nil {
		return nil, nil
	}
	for _, a := range d.Aliases {
		typ, on := "CNAME", ""
		// A zone of the alias itself makes it the apex, where most
		// platforms take no CNAME.
		zones, err := db.LookupDomain(ctx, []string{a}, platform.ResZone)
		if err != nil {
			return commands, notes
		}
		if len(zones) > 0 {
			on = string(zones[0].Platform)
			writes := platform.WritableRecordTypes(zones[0].Platform)
			switch {
			case zones[0].Platform == platform.Cloudflare:
			case slices.Contains(writes, "ALIAS"):
				typ = "ALIAS"
			case slices.Contains(writes, "ANAME"):
				typ = "ANAME"
			default:
				typ = ""
			}
		}
		if typ == "" {
			note := fmt.Sprintf("%s is the apex of its zone on %s, which takes no CNAME there", a, on)
			if zones[0].Platform == platform.AWS {
				note += ": set an alias A and AAAA record to " + d.Domain + " in the Route 53 console"
			} else {
				note += ": use a name below it, such as www." + a
			}
			notes = append(notes, note)
			continue
		}
		commands = append(commands, fmt.Sprintf("polyctl dns ensure %s %s %s %s", shellquote.Arg(strings.TrimPrefix(a, "*.")), shellquote.Arg(a), typ, d.Domain))
	}
	return commands, notes
}

// noteCreated prints what is left to do outside CloudFront.
func (n *distCreation) noteCreated(ctx context.Context, rt *app.Runtime, d distribution) {
	rt.Infof("distribution %s: https://%s", d.ID, d.Domain)
	commands, notes := aliasDNS(ctx, rt, d)
	for _, c := range commands {
		rt.Infof("point the alias at it with: %s", c)
	}
	for _, s := range notes {
		rt.Infof("%s", s)
	}
	if n.target.bucket != "" {
		noteBucketPolicy(rt, n.target.bucket, bucketPolicyFor(n.target.bucket, d.ID, d.ARN))
	}
}

func distCreateCmd(rt *app.Runtime) *cobra.Command {
	var f distFlags
	var tagArgs []string
	var disabled bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a CloudFront distribution in front of an origin",
		Long: help(docCloudFront,
			`Create a CloudFront distribution in front of one origin. --origin is a
host, the name of an internet-facing load balancer, or the endpoint of an
S3 bucket (<bucket>.s3.<region>.amazonaws.com).`,
			`Each --alias needs a certificate of us-east-1. Without --certificate the
best issued one that covers them all is taken: P-384, then RSA.`,
			`A host or load balancer gets every request as the viewer sent it, and
nothing is cached; a bucket is cached and stays private: CloudFront signs
its requests. --cache-policy and --origin-request-policy choose others.`,
			`The same command run again finds the distribution it made and reports it
unchanged, so an interrupted create is repeated safely.`,
			`The commands for the DNS records of the aliases are printed, and for a
bucket the statement its policy needs. The command waits until the
distribution is deployed, some minutes; --no-wait returns at once.`,
			`On a terminal a missing --origin is asked for.`),
		Example: `  # in front of a load balancer, with your own domain
  polyctl aws cloudfront distribution create --origin site-lb \
    --alias www.example.com

  # a static site in an S3 bucket
  polyctl aws cloudfront distribution create --alias static.example.com \
    --origin static-example.s3.us-east-1.amazonaws.com \
    --default-root-object index.html`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := f.read(cmd); err != nil {
				return err
			}
			if f.given["min-tls"] && !f.given["certificate"] && len(f.aliases) == 0 {
				return app.UsageErrf("--min-tls needs --alias or --certificate: with the certificate of *.cloudfront.net CloudFront always accepts TLSv1")
			}
			tags, err := parseACMTags(tagArgs)
			if err != nil {
				return err
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			if f.origin == "" {
				if f.origin, err = askOrigin(ctx, rt, true); err != nil {
					return err
				}
			}
			n, err := newDistCreation(ctx, rt, &f, tags)
			if err != nil {
				return err
			}
			n.disabled, n.stated = disabled, cmd.Flags().Changed("disabled")
			return n.run(ctx, rt, wait, timeout)
		},
	}
	f.register(cmd)
	cmd.Flags().BoolVar(&disabled, "disabled", false, "create it without serving requests yet; \"distribution enable\" starts that")
	cmd.Flags().StringArrayVar(&tagArgs, "tag", nil, "tag of the distribution, as key=value (repeatable)")
	app.FlagValue(cmd.Flags(), "tag", "key=value")
	app.AddWaitFlags(cmd, &wf, true, cfDeployTimeout)
	return cmd
}

// newDistCreation resolves the flags: the origin, the account (the one of
// the certificate for an ARN, else that of any create), the certificate
// and the policies.
func newDistCreation(ctx context.Context, rt *app.Runtime, f *distFlags, tags map[string]string) (*distCreation, error) {
	n := &distCreation{f: f, asked: tags}
	var err error
	if n.target, err = resolveOrigin(ctx, rt, f.origin, cfDefaultPorts); err != nil {
		return nil, err
	}
	if !f.given["origin-protocol"] {
		n.target.noteProtocol(rt, cfDefaultPorts)
	}
	if n.target.bucket != "" && f.given["origin-protocol"] {
		return nil, app.UsageErrf("--origin-protocol applies to a custom origin; CloudFront reaches an S3 bucket over HTTPS")
	}
	if a, ok := parseACMARN(f.certificate); ok {
		if n.profile, err = profileReaching(ctx, rt, a.Account); err != nil {
			return nil, err
		}
		if n.c, err = openAccount(ctx, rt, n.profile, a.Account); err != nil {
			return nil, err
		}
	} else {
		if n.profile, err = rt.ProfileFor(platform.AWS); err != nil {
			return nil, err
		}
		if n.c, err = openProfile(ctx, rt, n.profile); err != nil {
			return nil, err
		}
		if n.c, err = newAccount(ctx, rt, n.c, "the new distribution"); err != nil {
			return nil, err
		}
	}
	n.again = n.c.sameLogin(ctx, rt)
	if n.s, err = f.settings(ctx, n.c); err != nil {
		return nil, err
	}
	switch {
	case f.given["certificate"]:
		n.s.certificate, err = namedCertificate(ctx, rt, n.c, f.certificate, n.aliases())
	case len(n.aliases()) > 0:
		n.s.certificate, err = findCertificate(ctx, rt, n.c, n.aliases())
	}
	if err != nil {
		return nil, err
	}
	if n.target.bucket != "" {
		if n.s.oac, err = n.c.accessControlFor(ctx, n.target.bucket); err != nil {
			return nil, err
		}
	}
	if err := n.defaultPolicies(ctx); err != nil {
		return nil, err
	}
	all, err := elbTagsFor(rt, n.profile)
	if err != nil {
		return nil, err
	}
	for k, v := range tags {
		all[k] = v
	}
	n.tags = all
	return n, nil
}

func (n *distCreation) run(ctx context.Context, rt *app.Runtime, wait bool, timeout time.Duration) error {
	spec := map[string]string{}
	for k, v := range map[string]string{"origin-protocol": n.f.originProtocol, "origin-path": n.f.originPath, "certificate": n.f.certificate, "min-tls": n.f.minTLS,
		"cache-policy": n.f.cachePolicy, "origin-request-policy": n.f.originPolicy, "viewer-protocol": n.f.viewerProtocol, "price-class": n.f.priceClass,
		"default-root-object": n.f.rootObject, "comment": n.f.comment} {
		if n.f.given[k] {
			spec[k] = v
		}
	}
	aliases := slices.Sorted(slices.Values(n.aliases()))
	account := n.c.ownerAccount(ctx)
	n.token = platform.ClientToken("cloudfront-distribution", account, n.target.host, aliases, spec, n.disabled)
	resource := "distribution/" + n.name()

	l, err := n.existing(ctx, false)
	if err == nil && l == nil && rt.Flags.DryRun {
		// CloudFront refuses the caller reference of one whose origin was
		// changed since, which a dry run does not get to hear.
		l, err = n.existing(ctx, true)
	}
	if err != nil {
		return err
	}
	var plan platform.Plan
	if l != nil {
		l.store(ctx, rt)
		plan.Add(platform.Step{Resource: resource, ID: l.d.ID, Desc: l.d.Domain + ", " + l.d.state()})
		if len(n.asked) > 0 {
			step, err := l.tagStep(ctx, resource, n.asked)
			if err != nil {
				return err
			}
			plan.Add(step)
		}
		if wait {
			plan.Add(l.deployStep(rt, n.name(), false, timeout))
		}
	} else {
		if n.s.oac != nil {
			plan.Add(n.s.oac.step(n.c))
		}
		l = &locatedDist{cfRead: &cfRead{}, c: n.c, profile: n.profile}
		l.d.Account = account
		plan.Add(platform.Step{Resource: resource, Action: platform.Created, Desc: n.describe(), Attrs: n.attrs(),
			Apply: func(ctx context.Context) (platform.Change, error) {
				made, err := n.create(ctx)
				if err != nil {
					return platform.Change{}, err
				}
				*l = *made
				l.store(ctx, rt)
				n.noteCreated(ctx, rt, l.d)
				return platform.Change{ID: l.d.ID, Detail: l.d.Domain + "; " + n.describe()}, nil
			}})
		if wait {
			step := l.deployStep(rt, n.name(), true, timeout)
			// The id is known only after the step before.
			step.ID = ""
			plan.Add(step)
		}
	}
	found := l.d.ID != ""
	err = runDistPlan(ctx, rt, "aws.cloudfront.distribution.create", l.target(), &plan, func(rep *distReport) {
		if l.d.ID == "" {
			return
		}
		v := distViewOf(n.profile, l.d)
		rep.Distribution = &v
		rep.DNS, _ = aliasDNS(ctx, rt, l.d)
		if n.target.bucket != "" {
			st := bucketPolicyFor(n.target.bucket, l.d.ID, l.d.ARN)
			rep.BucketPolicy = &st
		}
	})
	if err == nil && found {
		n.noteCreated(ctx, rt, l.d)
	}
	return err
}

// describe sums the new distribution up for the report.
func (n *distCreation) describe() string {
	s := "origin " + n.target.host + ", aliases " + joinOrNone(n.aliases())
	if n.disabled {
		s += ", disabled"
	}
	return s
}

// attrs are the settings chosen for the new distribution.
func (n *distCreation) attrs() map[string]string {
	m := map[string]string{"cache_policy": n.s.cachePolicy.Name}
	if p := n.s.originPolicy; p != nil && p.ID != "" {
		m["origin_request_policy"] = p.Name
	}
	if n.s.certificate != nil {
		m["certificate"] = n.s.certificate.ID
	}
	return m
}
