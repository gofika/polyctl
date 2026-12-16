package aws

import (
	"context"
	"fmt"
	"hash/fnv"
	"regexp"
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

// cfCertRegion is the region whose ACM certificates CloudFront uses.
const cfCertRegion = "us-east-1"

// cfDefaultMinTLS is the security policy of a distribution that gets its
// first certificate of its own: CloudFront would fall back to TLSv1.
const cfDefaultMinTLS = cftypes.MinimumProtocolVersionTLSv122021

// cfConflictRetries bounds how often a write is made again after somebody
// else changed the distribution.
const cfConflictRetries = 5

// ------------------------------------------------------------- origins

// cfTarget is what an --origin names.
type cfTarget struct {
	host string
	// bucket is the S3 bucket of a bucket endpoint, "" for a custom origin.
	bucket string
	// website says the host is the website endpoint of a bucket, which
	// speaks HTTP only.
	website bool
	// ownHost says the origin needs its own name as the Host header (API
	// Gateway, a Lambda function URL).
	ownHost bool
	// protocol is how CloudFront connects to a custom origin by default.
	protocol cftypes.OriginProtocolPolicy
	// only is the one protocol the origin speaks, "" when it may speak
	// both: a website endpoint HTTP, a load balancer that of its listeners.
	only cftypes.OriginProtocolPolicy
	// lb is the name of the load balancer the origin is, when it is one.
	lb string
}

// cfPorts are the ports CloudFront connects to a custom origin on.
type cfPorts struct{ http, https int32 }

var cfDefaultPorts = cfPorts{http: 80, https: 443}

// portsOf are the ports of origin id, the usual ones when it has none of
// its own.
func portsOf(cfg *cftypes.DistributionConfig, id string) cfPorts {
	if cfg.Origins != nil {
		for _, o := range cfg.Origins.Items {
			if c := o.CustomOriginConfig; c != nil && awssdk.ToString(o.Id) == id && c.HTTPPort != nil && c.HTTPSPort != nil {
				return cfPorts{http: *c.HTTPPort, https: *c.HTTPSPort}
			}
		}
	}
	return cfDefaultPorts
}

var (
	s3WebsiteHost = regexp.MustCompile(`^.+\.s3-website[.-][a-z0-9-]+\.amazonaws\.com(\.cn)?$`)
	s3BucketHost  = regexp.MustCompile(`^(.+)\.s3([.-](dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com(\.cn)?$`)
	awsOwnHost    = regexp.MustCompile(`(\.execute-api\.[a-z0-9-]+\.amazonaws\.com(\.cn)?|\.lambda-url\.[a-z0-9-]+\.on\.aws)$`)
)

// signedHosts are the custom origins CloudFront can sign its requests to,
// by the type of their origin access control.
var signedHosts = map[cftypes.OriginAccessControlOriginTypes]*regexp.Regexp{
	cftypes.OriginAccessControlOriginTypesLambda:         regexp.MustCompile(`\.lambda-url\.[a-z0-9-]+\.on\.aws$`),
	cftypes.OriginAccessControlOriginTypesMediastore:     regexp.MustCompile(`\.data\.mediastore\.[a-z0-9-]+\.amazonaws\.com$`),
	cftypes.OriginAccessControlOriginTypesMediapackagev2: regexp.MustCompile(`\.mediapackagev2\.[a-z0-9-]+\.amazonaws\.com$`),
}

// sameAccessControl reports whether the origin access control of a custom
// origin still fits when its host changes: CloudFront refuses one whose
// type is not that of the host.
func sameAccessControl(from, to string) bool {
	for _, re := range signedHosts {
		if re.MatchString(platform.NormalizeDomain(from)) {
			return re.MatchString(to)
		}
	}
	return false
}

// parseOrigin reads the host of an origin.
func parseOrigin(flag, v string) (cfTarget, error) {
	host := platform.NormalizeDomain(v)
	if err := checkCertName(flag, host); err != nil {
		return cfTarget{}, err
	}
	if strings.HasPrefix(host, "*.") {
		return cfTarget{}, app.UsageErrf("%s %q: an origin is one host, not a wildcard", flag, v)
	}
	if strings.Contains(host, ".s3-accesspoint.") || strings.Contains(host, ".accesspoint.s3-global.") {
		return cfTarget{}, fmt.Errorf("%w: %s %s is an S3 access point; use the endpoint of the bucket, or set the origin up in the AWS console", platform.ErrNotSupported, flag, host)
	}
	t := cfTarget{host: host, protocol: cftypes.OriginProtocolPolicyHttpsOnly}
	if s3WebsiteHost.MatchString(host) {
		t.website, t.protocol, t.only = true, cftypes.OriginProtocolPolicyHttpOnly, cftypes.OriginProtocolPolicyHttpOnly
	} else if m := s3BucketHost.FindStringSubmatch(host); m != nil {
		t.bucket = m[1]
	} else {
		t.ownHost = awsOwnHost.MatchString(host)
	}
	return t, nil
}

// resolveOrigin is parseOrigin for an --origin that may also be the name
// or the ARN of a load balancer, which stands for its DNS name. Such an
// origin is reached over the protocol its listeners on ports speak.
func resolveOrigin(ctx context.Context, rt *app.Runtime, v string, ports cfPorts) (cfTarget, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return cfTarget{}, app.UsageErrf("--origin is empty")
	}
	if strings.Contains(v, ".") && !isELBARN(v, "loadbalancer") {
		return parseOrigin("--origin", v)
	}
	var s *lbScope
	var lb *platform.LoadBalancer
	err := rt.KeepingProfile(platform.AWS, func() (err error) {
		s, lb, err = resolveLB(ctx, rt, v, "")
		return err
	})
	if err != nil {
		return cfTarget{}, fmt.Errorf("--origin %s (an origin is a host, or the name of a load balancer): %w", v, err)
	}
	if lb.Scheme == "internal" {
		return cfTarget{}, fmt.Errorf("%w: load balancer %s is internal: CloudFront reaches it only through a VPC origin, which polyctl does not set up", platform.ErrNotSupported, lb.Name)
	}
	t, err := parseOrigin("--origin", lb.DNSName)
	if err != nil {
		return cfTarget{}, err
	}
	ls, err := s.c.ListListeners(ctx, s.region, lb.ID)
	if err != nil {
		return cfTarget{}, err
	}
	has := func(port int32) bool {
		return slices.ContainsFunc(ls, func(l platform.LBListener) bool { return l.Port == port })
	}
	t.lb = lb.Name
	switch http, https := has(ports.http), has(ports.https); {
	case http && !https:
		t.protocol, t.only = cftypes.OriginProtocolPolicyHttpOnly, cftypes.OriginProtocolPolicyHttpOnly
	case https && !http:
		t.only = cftypes.OriginProtocolPolicyHttpsOnly
	}
	return t, nil
}

// noteProtocol says why CloudFront connects to a load balancer with HTTP
// when no --origin-protocol asked for it.
func (t cfTarget) noteProtocol(rt *app.Runtime, ports cfPorts) {
	if t.lb != "" && t.only == cftypes.OriginProtocolPolicyHttpOnly {
		rt.Infof("load balancer %s listens on port %d and not on %d: CloudFront connects to it with HTTP", t.lb, ports.http, ports.https)
	}
}

// customOrigin is the configuration of a custom origin.
func customOrigin(p cftypes.OriginProtocolPolicy) *cftypes.CustomOriginConfig {
	return &cftypes.CustomOriginConfig{HTTPPort: awssdk.Int32(80), HTTPSPort: awssdk.Int32(443), OriginProtocolPolicy: p,
		OriginSslProtocols: &cftypes.OriginSslProtocols{Quantity: awssdk.Int32(1), Items: []cftypes.SslProtocol{cftypes.SslProtocolTLSv12}}}
}

// oacName is the name of the origin access control of a bucket. CloudFront
// takes 64 characters, less than the longest bucket name needs.
func oacName(bucket string) string {
	name := platform.ManagedName(bucket, "oac")
	if len(name) <= 64 {
		return name
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(bucket))
	return platform.ManagedName(fmt.Sprintf("%s-%08x", bucket[:64-len(platform.ManagedName("", "oac"))-9], h.Sum32()), "oac")
}

// findS3AccessControl returns the id of the origin access control name, ""
// when there is none. One of that name that does not sign the requests to
// S3 is an error.
func (c *client) findS3AccessControl(ctx context.Context, name string) (string, error) {
	all, err := c.originAccessControls(ctx)
	if err != nil {
		return "", err
	}
	for _, o := range all {
		if awssdk.ToString(o.Name) != name {
			continue
		}
		if o.OriginAccessControlOriginType != cftypes.OriginAccessControlOriginTypesS3 || o.SigningBehavior != cftypes.OriginAccessControlSigningBehaviorsAlways {
			return "", fmt.Errorf("origin access control %s (%s) does not always sign requests to S3 (type %s, signing %s): correct or delete it in the AWS console, then run the command again",
				name, awssdk.ToString(o.Id), o.OriginAccessControlOriginType, o.SigningBehavior)
		}
		return awssdk.ToString(o.Id), nil
	}
	return "", nil
}

// cfAccessControl is the origin access control a command gives an S3
// origin. The configuration to write holds id, the pointer: creating the
// access control fills it in.
type cfAccessControl struct {
	name string
	id   *string
	// exists says it was there already.
	exists bool
}

func (c *client) accessControlFor(ctx context.Context, bucket string) (*cfAccessControl, error) {
	a := &cfAccessControl{name: oacName(bucket), id: awssdk.String(platform.Pending)}
	id, err := c.findS3AccessControl(ctx, a.name)
	if err != nil {
		return nil, err
	}
	if id != "" {
		a.exists, *a.id = true, id
	}
	return a, nil
}

// step is the plan step that creates the access control.
func (a *cfAccessControl) step(c *client) platform.Step {
	s := platform.Step{Resource: "origin-access-control/" + a.name, Desc: "signs the requests to the S3 bucket"}
	if a.exists {
		s.ID = *a.id
		return s
	}
	s.Action = platform.Created
	s.Apply = func(ctx context.Context) (platform.Change, error) {
		id, err := c.createS3AccessControl(ctx, a.name)
		if platform.HasErrorCode(err, "OriginAccessControlAlreadyExists") {
			// Made meanwhile, or by a first attempt whose answer was lost.
			if found, ferr := c.findS3AccessControl(ctx, a.name); ferr != nil || found != "" {
				id, err = found, ferr
			}
		}
		if err != nil {
			return platform.Change{}, err
		}
		*a.id = id
		return platform.Change{ID: id}, nil
	}
	return s
}

// bucketStatement is the statement the policy of the bucket needs for the
// distribution to read it.
type bucketStatement struct {
	Sid       string                       `json:"Sid" yaml:"Sid"`
	Effect    string                       `json:"Effect" yaml:"Effect"`
	Principal map[string]string            `json:"Principal" yaml:"Principal"`
	Action    string                       `json:"Action" yaml:"Action"`
	Resource  string                       `json:"Resource" yaml:"Resource"`
	Condition map[string]map[string]string `json:"Condition,omitempty" yaml:"Condition,omitempty"`
}

// bucketPolicyFor is the statement for distribution id, of the partition of
// its ARN.
func bucketPolicyFor(bucket, id, arn string) bucketStatement {
	partition := "aws"
	if p := strings.Split(arn, ":"); len(p) > 1 && p[1] != "" {
		partition = p[1]
	}
	return bucketStatement{Sid: "AllowCloudFront" + id, Effect: "Allow", Principal: map[string]string{"Service": "cloudfront.amazonaws.com"},
		Action: "s3:GetObject", Resource: "arn:" + partition + ":s3:::" + bucket + "/*",
		Condition: map[string]map[string]string{"StringEquals": {"AWS:SourceArn": arn}}}
}

// bucketPolicyForIdentity is bucketPolicyFor for an origin that still has
// an origin access identity ("origin-access-identity/cloudfront/<id>"),
// which the policy names instead of the distribution.
func bucketPolicyForIdentity(bucket, id, arn, identity string) bucketStatement {
	st := bucketPolicyFor(bucket, id, arn)
	partition := strings.Split(st.Resource, ":")[1]
	st.Principal = map[string]string{"AWS": "arn:" + partition + ":iam::cloudfront:user/CloudFront Origin Access Identity " + identity[strings.LastIndex(identity, "/")+1:]}
	st.Condition = nil
	return st
}

// -------------------------------------------------------- certificates

// cfKeyRank orders the keys of certificates for CloudFront, the better one
// first: P-384, RSA, then P-256, of which an Amazon-issued one is last
// (p256Blocked). ok is false for a key CloudFront does not take.
func cfKeyRank(c platform.Certificate) (rank int, ok bool) {
	switch normalizeKeyAlgorithm(c.KeyAlgorithm) {
	case "EC_secp384r1":
		return 0, true
	case "RSA_2048", "RSA_3072", "RSA_4096":
		return 1, true
	case "EC_prime256v1":
		if p256Blocked(c) {
			return 3, true
		}
		return 2, true
	case "RSA_1024":
		return 4, true
	}
	return 0, false
}

// p256Blocked reports whether Chrome blocks the certificate from
// 2027-03-15: ACM signs its P-256 certificates with P-256 CAs.
func p256Blocked(c platform.Certificate) bool {
	return c.Type == acmAmazonIssued && normalizeKeyAlgorithm(c.KeyAlgorithm) == "EC_prime256v1"
}

// certCovers reports whether a name of the certificate is alias, or a
// wildcard of its level: what CloudFront asks of an alias.
func certCovers(c platform.Certificate, alias string) bool {
	_, parent, _ := strings.Cut(alias, ".")
	return slices.ContainsFunc(certNames(c), func(n string) bool {
		return n == alias || !strings.HasPrefix(alias, "*.") && n == "*."+parent
	})
}

// uncovered are the aliases no name of the certificate covers.
func uncovered(c platform.Certificate, aliases []string) []string {
	var out []string
	for _, a := range aliases {
		if !certCovers(c, a) {
			out = append(out, a)
		}
	}
	return out
}

// cfCertificates lists the issued certificates CloudFront can use for
// aliases, with every name, the best first.
func (c *client) cfCertificates(ctx context.Context, aliases []string) ([]platform.Certificate, error) {
	all, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: cfCertRegion, KeyTypes: acmSyncKeyTypes, Statuses: []string{acmIssued}})
	if err != nil {
		return nil, err
	}
	var out []platform.Certificate
	for _, cert := range all {
		if _, ok := cfKeyRank(cert); !ok {
			continue
		}
		if len(uncovered(cert, aliases)) > 0 && cert.NamesTruncated {
			d, err := c.DescribeCertificate(ctx, cfCertRegion, cert.ID)
			if err != nil {
				return nil, err
			}
			cert = *d
		}
		if len(uncovered(cert, aliases)) == 0 {
			out = append(out, cert)
		}
	}
	slices.SortFunc(out, func(a, b platform.Certificate) int {
		ra, _ := cfKeyRank(a)
		rb, _ := cfKeyRank(b)
		if ra != rb {
			return ra - rb
		}
		return compareCertificates(a, b)
	})
	return out, nil
}

// requestHint is the command that requests a certificate for names in the
// account of c: CloudFront uses only those of the account of the
// distribution.
func (c *client) requestHint(ctx context.Context, rt *app.Runtime, names []string) string {
	return requestCommand(names) + c.sameAccount(ctx, rt)
}

func requestCommand(names []string) string {
	args := []string{"polyctl", "aws", "acm", "certificate", "request", names[0], "--region", cfCertRegion}
	// A wildcard brings its parent with it, which --san then refuses.
	parent, wildcard := strings.CutPrefix(names[0], "*.")
	if !wildcard {
		args = append(args, "--wildcard=false")
	}
	for _, n := range names[1:] {
		if !wildcard || n != parent {
			args = append(args, "--san", n)
		}
	}
	return shellquote.Join(args...)
}

// certNames are all the names of a certificate.
func certNames(c platform.Certificate) []string {
	return nameSet(append([]string{c.Domain}, c.Names...)...)
}

// certPlace is where the certificates CloudFront takes for a distribution
// of the account of c are.
func (c *client) certPlace() string {
	profile := ""
	if c.cov != nil {
		profile = c.cov.profile
	}
	return c.at(profile, cfCertRegion).String()
}

// findCertificate is the certificate for aliases when none is named.
func findCertificate(ctx context.Context, rt *app.Runtime, c *client, aliases []string) (*platform.Certificate, error) {
	cs, err := c.cfCertificates(ctx, aliases)
	if err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("%w: no issued certificate in %s covers %s; request one with `%s`, or name one with --certificate",
			platform.ErrNotFound, c.certPlace(), strings.Join(aliases, ", "), c.requestHint(ctx, rt, aliases))
	}
	c.noteCertificate(ctx, rt, cs[0], true)
	return &cs[0], nil
}

// namedCertificate is the certificate --certificate names, by its domain or
// its ARN; it must be issued and cover aliases.
func namedCertificate(ctx context.Context, rt *app.Runtime, c *client, ref string, aliases []string) (*platform.Certificate, error) {
	var found []platform.Certificate
	if strings.HasPrefix(ref, "arn:") {
		cert, err := c.DescribeCertificate(ctx, cfCertRegion, ref)
		if err != nil {
			return nil, err
		}
		found = []platform.Certificate{*cert}
	} else {
		domain, _, err := certDomainArg(ref)
		if err != nil {
			return nil, err
		}
		all, err := c.ListCertificates(ctx, platform.CertificateFilter{Region: cfCertRegion, KeyTypes: acmSyncKeyTypes})
		if err != nil {
			return nil, err
		}
		for _, cert := range all {
			if cert.NamesTruncated {
				d, err := c.DescribeCertificate(ctx, cfCertRegion, cert.ID)
				if err != nil {
					return nil, err
				}
				cert = *d
			}
			if slices.ContainsFunc(certNames(cert), func(n string) bool {
				return certMatchesDomain(platform.Certificate{Domain: n}, domain)
			}) {
				found = append(found, cert)
			}
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("%w: no certificate for %s in %s (CloudFront uses only those of that region and the account of the distribution); request one with `%s`",
				platform.ErrNotFound, domain, c.certPlace(), c.requestHint(ctx, rt, []string{domain}))
		}
	}
	// The usable ones first, the best of them in front.
	key := func(c platform.Certificate) int {
		r, ok := cfKeyRank(c)
		if !ok {
			r = 10
		}
		if c.Status != acmIssued {
			r += 20
		}
		return r
	}
	slices.SortFunc(found, func(a, b platform.Certificate) int {
		if d := key(a) - key(b); d != 0 {
			return d
		}
		return compareCertificates(a, b)
	})
	for _, cert := range found {
		if _, ok := cfKeyRank(cert); ok && cert.Status == acmIssued && len(uncovered(cert, aliases)) == 0 {
			c.noteCertificate(ctx, rt, cert, !strings.HasPrefix(ref, "arn:"))
			return &cert, nil
		}
	}
	best := found[0]
	if best.Status != acmIssued {
		return nil, fmt.Errorf("certificate %s (%s) is %s: CloudFront needs an issued one", best.ID, best.Domain, best.Status)
	}
	if _, ok := cfKeyRank(best); !ok {
		return nil, fmt.Errorf("%w: CloudFront does not take the key of certificate %s (%s): it takes RSA, P-256 and P-384", platform.ErrNotSupported, best.ID, normalizeKeyAlgorithm(best.KeyAlgorithm))
	}
	missing := uncovered(best, aliases)
	return nil, fmt.Errorf("certificate %s (%s) does not cover %s; request one that does with `%s`",
		best.ID, strings.Join(certNames(best), ", "), strings.Join(missing, ", "), c.requestHint(ctx, rt, aliases))
}

// noteCertificate says which certificate was chosen, and warns about one
// Chrome is going to block.
func (c *client) noteCertificate(ctx context.Context, rt *app.Runtime, cert platform.Certificate, chosen bool) {
	if chosen {
		rt.Infof("certificate %s (%s, %s)", cert.ID, cert.Domain, normalizeKeyAlgorithm(cert.KeyAlgorithm))
	}
	if p256Blocked(cert) {
		rt.Infof("warning: certificate %s is an Amazon-issued P-256 one, which Chrome blocks from 2027-03-15; request a P-384 one with `%s --key-algorithm EC_secp384r1%s`",
			cert.ID, requestCommand(certNames(cert)), c.sameAccount(ctx, rt))
	}
}

// ------------------------------------------------------------ policies

// findPolicy is the policy of kind that ref names: its id, or its name,
// where the name of a managed one may lack its "Managed-".
func findPolicy(policies []cfPolicy, kind, ref string) (cfPolicy, error) {
	for _, match := range []func(p cfPolicy) bool{
		func(p cfPolicy) bool { return p.ID == ref || p.Name == ref },
		func(p cfPolicy) bool { return strings.EqualFold(p.Name, ref) },
		func(p cfPolicy) bool { return p.Managed && strings.EqualFold(p.Name, "Managed-"+ref) },
	} {
		if i := slices.IndexFunc(policies, func(p cfPolicy) bool { return p.Type == kind && match(p) }); i >= 0 {
			return policies[i], nil
		}
	}
	return cfPolicy{}, fmt.Errorf("%w: %s policy %q; `polyctl aws cloudfront policy list --type %s` lists them", platform.ErrNotFound, strings.ReplaceAll(kind, "-", " "), ref, kind)
}

// ------------------------------------------------------------ settings

// distSettings are the settings a command gives a distribution; nil ones
// are left alone.
type distSettings struct {
	enabled *bool
	// aliases replaces the aliases; the other two change the ones there.
	aliases                   *[]string
	addAliases, removeAliases []string
	certificate               *platform.Certificate
	minTLS                    *string
	originID                  string
	origin                    *cfTarget
	oac                       *cfAccessControl
	// bucketPolicy is the statement the bucket the origin moves to needs.
	bucketPolicy               *bucketStatement
	originProtocol, originPath *string
	cachePolicy, originPolicy  *cfPolicy
	viewerProtocol, priceClass *string
	rootObject, comment        *string
	// policyNames shows the policies that were set by name.
	policyNames map[string]string
}

// distChange is what one setting changes.
type distChange struct {
	key, from, to string
}

func (c distChange) changes() bool { return c.from != c.to }

// aliasesAfter are the aliases of a distribution that has have.
func (s *distSettings) aliasesAfter(have []string) []string {
	if s.aliases != nil {
		return *s.aliases
	}
	out := slices.DeleteFunc(slices.Clone(have), func(a string) bool { return slices.Contains(s.removeAliases, platform.NormalizeDomain(a)) })
	for _, a := range s.addAliases {
		if !slices.ContainsFunc(out, func(h string) bool { return platform.NormalizeDomain(h) == a }) {
			out = append(out, a)
		}
	}
	return out
}

// apply puts the settings into the configuration of a distribution and
// says what changes. Everything else in cfg stays as it was read, fields
// polyctl knows nothing about included.
func (s *distSettings) apply(cfg *cftypes.DistributionConfig) ([]distChange, error) {
	var out []distChange
	set := func(key, from, to string, write func()) {
		out = append(out, distChange{key: key, from: from, to: to})
		if from != to {
			write()
		}
	}
	text := func(key string, field **string, v *string) {
		if v != nil {
			set(key, awssdk.ToString(*field), *v, func() { *field = v })
		}
	}
	state := func(on bool) string { return distribution{Enabled: on}.state() }
	if s.enabled != nil {
		set("state", state(awssdk.ToBool(cfg.Enabled)), state(*s.enabled), func() { cfg.Enabled = s.enabled })
	}
	if s.aliases != nil || len(s.addAliases)+len(s.removeAliases) > 0 {
		var have []string
		if cfg.Aliases != nil {
			have = cfg.Aliases.Items
		}
		want := s.aliasesAfter(have)
		from, to := strings.Join(have, ", "), strings.Join(want, ", ")
		if sameSet(have, want) {
			to = from
		}
		set("aliases", from, to, func() {
			cfg.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(int32(len(want))), Items: want}
		})
	}
	if err := s.applyCertificate(cfg, set); err != nil {
		return nil, err
	}
	if err := s.applyOrigin(cfg, set); err != nil {
		return nil, err
	}
	if err := s.applyBehavior(cfg, set); err != nil {
		return nil, err
	}
	if s.priceClass != nil {
		set("price-class", string(cfg.PriceClass), *s.priceClass, func() { cfg.PriceClass = cftypes.PriceClass(*s.priceClass) })
	}
	text("default-root-object", &cfg.DefaultRootObject, s.rootObject)
	text("comment", &cfg.Comment, s.comment)
	return out, nil
}

type setFunc func(key, from, to string, write func())

func (s *distSettings) applyCertificate(cfg *cftypes.DistributionConfig, set setFunc) error {
	if s.certificate == nil && s.minTLS == nil {
		return nil
	}
	v := &cftypes.ViewerCertificate{}
	if cfg.ViewerCertificate != nil {
		*v = *cfg.ViewerCertificate
	}
	own := func() bool {
		return awssdk.ToString(v.ACMCertificateArn) != "" || awssdk.ToString(v.IAMCertificateId) != ""
	}
	if s.certificate != nil {
		from := awssdk.ToString(v.ACMCertificateArn)
		if id := awssdk.ToString(v.IAMCertificateId); from == "" && id != "" {
			from = "IAM certificate " + id
		} else if from == "" {
			from = "*.cloudfront.net"
		}
		set("certificate", from, s.certificate.ID, func() {
			if !own() {
				v.SSLSupportMethod, v.MinimumProtocolVersion = cftypes.SSLSupportMethodSniOnly, cfDefaultMinTLS
			}
			v.ACMCertificateArn, v.IAMCertificateId, v.CloudFrontDefaultCertificate = awssdk.String(s.certificate.ID), nil, awssdk.Bool(false)
			// Two older fields name the certificate too; a read has them,
			// and they would contradict the new one.
			v.Certificate, v.CertificateSource = nil, ""
			cfg.ViewerCertificate = v
		})
	}
	if s.minTLS != nil {
		if !own() {
			return app.UsageErrf("--min-tls needs a certificate of your own: with the one of *.cloudfront.net CloudFront always accepts TLSv1")
		}
		set("min-tls", string(v.MinimumProtocolVersion), *s.minTLS, func() {
			v.MinimumProtocolVersion = cftypes.MinimumProtocolVersion(*s.minTLS)
			cfg.ViewerCertificate = v
		})
	}
	return nil
}

// needsAccessControl reports whether the origin, pointed to t, needs an
// origin access control: a bucket origin that has none, and no older
// origin access identity either.
func needsAccessControl(o cfOrigin, t cfTarget) bool {
	return t.bucket != "" && o.Host != t.host && (o.Protocol != "s3" || o.OAC == "" && o.LegacyIdentity == "")
}

func (s *distSettings) applyOrigin(cfg *cftypes.DistributionConfig, set setFunc) error {
	if s.origin == nil && s.originProtocol == nil && s.originPath == nil {
		return nil
	}
	i := -1
	if cfg.Origins != nil {
		i = slices.IndexFunc(cfg.Origins.Items, func(o cftypes.Origin) bool { return awssdk.ToString(o.Id) == s.originID })
	}
	if i < 0 {
		return fmt.Errorf("%w: origin %s of the distribution", platform.ErrNotFound, s.originID)
	}
	o, have, key := &cfg.Origins.Items[i], originFrom(cfg.Origins.Items[i]), "origin/"+s.originID
	protocol := func(p cftypes.OriginProtocolPolicy) {
		set(key+"/protocol", string(o.CustomOriginConfig.OriginProtocolPolicy), string(p), func() {
			c := *o.CustomOriginConfig
			c.OriginProtocolPolicy = p
			o.CustomOriginConfig = &c
		})
	}
	if t := s.origin; t != nil {
		set(key+"/host", have.Host, t.host, func() {
			o.DomainName = awssdk.String(t.host)
			if t.bucket == "" {
				if o.CustomOriginConfig == nil {
					o.S3OriginConfig, o.OriginAccessControlId, o.CustomOriginConfig = nil, awssdk.String(""), customOrigin(t.protocol)
				} else if awssdk.ToString(o.OriginAccessControlId) != "" && !sameAccessControl(have.Host, t.host) {
					o.OriginAccessControlId = awssdk.String("")
				}
				return
			}
			if needsAccessControl(have, *t) && s.oac != nil {
				o.OriginAccessControlId = s.oac.id
			}
			if o.S3OriginConfig == nil {
				o.CustomOriginConfig, o.S3OriginConfig = nil, &cftypes.S3OriginConfig{OriginAccessIdentity: awssdk.String("")}
			}
		})
		// The protocol of the origin before does not reach one that speaks
		// only the other.
		if c := o.CustomOriginConfig; c != nil && s.originProtocol == nil && t.only != "" && c.OriginProtocolPolicy != t.only {
			protocol(t.only)
		}
	}
	if s.originProtocol != nil {
		if o.CustomOriginConfig == nil {
			return app.UsageErrf("--origin-protocol applies to a custom origin; CloudFront reaches an S3 bucket over HTTPS")
		}
		protocol(cftypes.OriginProtocolPolicy(*s.originProtocol))
	}
	if s.originPath != nil {
		set(key+"/path", have.Path, *s.originPath, func() { o.OriginPath = s.originPath })
	}
	return nil
}

// applyBehavior changes the default cache behavior.
func (s *distSettings) applyBehavior(cfg *cftypes.DistributionConfig, set setFunc) error {
	if s.cachePolicy == nil && s.originPolicy == nil && s.viewerProtocol == nil {
		return nil
	}
	b := cfg.DefaultCacheBehavior
	if b == nil {
		return fmt.Errorf("the distribution has no default cache behavior")
	}
	name := func(id *string) string { return nameOrID(s.policyNames[awssdk.ToString(id)], awssdk.ToString(id)) }
	if p := s.cachePolicy; p != nil {
		from := name(b.CachePolicyId)
		if from == "" {
			from = "legacy cache settings"
		}
		set("cache-policy", from, p.Name, func() {
			b.CachePolicyId = awssdk.String(p.ID)
			// A cache policy replaces the older settings, which CloudFront
			// refuses beside one.
			b.ForwardedValues, b.MinTTL, b.DefaultTTL, b.MaxTTL = nil, nil, nil, nil
		})
	}
	if p := s.originPolicy; p != nil {
		if p.ID != "" && awssdk.ToString(b.CachePolicyId) == "" {
			return app.UsageErrf("the default cache behavior has the legacy cache settings, which an origin request policy cannot join: pass --cache-policy too")
		}
		set("origin-request-policy", name(b.OriginRequestPolicyId), p.Name, func() {
			b.OriginRequestPolicyId = nil
			if p.ID != "" {
				b.OriginRequestPolicyId = awssdk.String(p.ID)
			}
		})
	}
	if s.viewerProtocol != nil {
		set("viewer-protocol", string(b.ViewerProtocolPolicy), *s.viewerProtocol, func() { b.ViewerProtocolPolicy = cftypes.ViewerProtocolPolicy(*s.viewerProtocol) })
	}
	return nil
}

func anyChange(cs []distChange) bool { return slices.ContainsFunc(cs, distChange.changes) }

// ---------------------------------------------------------------- write

// cfStale reports whether a write was refused because the distribution
// changed after it was read.
func cfStale(err error) bool {
	return platform.HasErrorCode(err, "PreconditionFailed", "InvalidIfMatchVersion")
}

// cfAliasErr adds what to do about an alias that another distribution has.
func cfAliasErr(err error) error {
	if platform.HasErrorCode(err, "CNAMEAlreadyExists") {
		return fmt.Errorf("an alias belongs to another distribution, perhaps of another AWS account: remove it there first (`polyctl aws cloudfront distribution update <name> --remove-alias <alias>`): %w", err)
	}
	return err
}

// write updates the distribution with the configuration the settings were
// applied to. When somebody changed it since it was read, it is read again,
// the settings are applied to what it is now, and the update is repeated.
func (l *locatedDist) write(ctx context.Context, rt *app.Runtime, s *distSettings) error {
	for attempt := 0; ; attempt++ {
		r, err := l.c.updateDistribution(ctx, l.d.ID, l.etag, l.cfg)
		if err == nil {
			l.cfRead = r
			l.store(ctx, rt)
			return nil
		}
		if !cfStale(err) || attempt >= cfConflictRetries {
			return cfAliasErr(err)
		}
		rt.Infof("distribution %s changed meanwhile; reading it again...", l.d.ID)
		if l.cfRead, err = l.c.getDistribution(ctx, l.d.ID); err != nil {
			return err
		}
		changes, err := s.apply(l.cfg)
		if err != nil {
			return err
		}
		if !anyChange(changes) {
			l.store(ctx, rt)
			return nil
		}
	}
}

// waitDeployed waits until the last change of the distribution is at every
// edge location. A read right after a change can still answer the state
// before it, which the time of the last change tells apart.
func (l *locatedDist) waitDeployed(ctx context.Context, rt *app.Runtime, name string, timeout time.Duration) error {
	rt.Infof("waiting for distribution %s to be deployed (up to %s)...", name, timeout)
	changed := l.d.LastModified
	err := platform.WaitUntil(ctx, platform.WaitOptions{Resource: "distribution/" + name, Want: cfDeployed, Timeout: timeout, Interval: cfDeployPoll, Clock: cfClock},
		func(ctx context.Context) (platform.WaitState, string, error) {
			r, err := l.c.getDistribution(ctx, l.d.ID)
			if err != nil {
				return platform.KeepWaiting, "", err
			}
			if r.d.LastModified.Before(changed) {
				return platform.KeepWaiting, "InProgress", nil
			}
			l.cfRead = r
			if r.d.Status == cfDeployed {
				return platform.WaitDone, cfDeployed, nil
			}
			return platform.KeepWaiting, r.d.Status, nil
		})
	l.store(ctx, rt)
	return err
}

func (l *locatedDist) target() platform.Target {
	t := l.c.reportAt(context.Background(), l.profile, "")
	if t.Account == "" {
		t.Account = l.d.Account
	}
	return t
}

// changeSteps are the steps of a plan that makes the changes with one
// write: the first one writes them all, the others report theirs.
func changeSteps(resource, id string, cs []distChange, write func(ctx context.Context) error) []platform.Step {
	var out []platform.Step
	for _, c := range cs {
		s := platform.Step{Resource: resource + "/" + c.key, ID: id, Desc: orNone(c.to)}
		if c.changes() {
			s.Action, s.Desc = platform.Updated, orNone(c.from)+" -> "+orNone(c.to)
			if write != nil {
				apply := write
				s.Apply = func(ctx context.Context) (platform.Change, error) { return platform.Change{}, apply(ctx) }
				write = nil
			}
		}
		out = append(out, s)
	}
	return out
}

// deployStep waits until the distribution is deployed; changed says an
// earlier step of the plan changes it.
func (l *locatedDist) deployStep(rt *app.Runtime, name string, changed bool, timeout time.Duration) platform.Step {
	return platform.Step{Resource: "distribution/" + name + "/deployment", Action: platform.Updated, Desc: "InProgress -> " + cfDeployed, ID: l.d.ID,
		Check: func(ctx context.Context) (platform.Change, bool, error) {
			return platform.Change{Detail: cfDeployed}, !changed && l.d.Status == cfDeployed, nil
		},
		Apply: func(ctx context.Context) (platform.Change, error) {
			return platform.Change{}, l.waitDeployed(ctx, rt, name, timeout)
		}}
}

// --------------------------------------------------------------- flags

// distFlags are the setting flags create and update share.
type distFlags struct {
	origin, originProtocol, originPath string
	aliases                            []string
	certificate, minTLS                string
	cachePolicy, originPolicy          string
	viewerProtocol, priceClass         string
	rootObject, comment                string
	given                              map[string]bool
}

// distFlagNames are the flags of distFlags, in the order of the help.
var distFlagNames = []string{"origin", "origin-protocol", "origin-path", "alias", "certificate", "min-tls", "cache-policy", "origin-request-policy",
	"viewer-protocol", "price-class", "default-root-object", "comment"}

var (
	originProtocols = enumNames(cftypes.OriginProtocolPolicy("").Values())
	viewerProtocols = enumNames(cftypes.ViewerProtocolPolicy("").Values())
	minTLSPolicies  = enumNames(cftypes.MinimumProtocolVersion("").Values())
	priceClasses    = []string{"all", "200", "100"}
)

func enumNames[T ~string](vs []T) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = string(v)
	}
	return out
}

func (f *distFlags) register(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.origin, "origin", "", "host CloudFront fetches from, a load balancer, or the endpoint of an S3 bucket")
	app.FlagValue(fl, "origin", "host")
	fl.StringVar(&f.originProtocol, "origin-protocol", "", "how to connect to a custom origin: "+strings.Join(originProtocols, "|"))
	fl.StringVar(&f.originPath, "origin-path", "", "path put before that of every request to the origin, such as /app")
	fl.StringArrayVar(&f.aliases, "alias", nil, "domain name the distribution serves (repeatable)")
	app.FlagValue(fl, "alias", "domain")
	fl.StringVar(&f.certificate, "certificate", "", "ACM certificate of us-east-1 for the aliases, by domain or ARN")
	app.FlagValue(fl, "certificate", "domain|arn")
	fl.StringVar(&f.minTLS, "min-tls", "", "oldest TLS and ciphers viewers may use, such as TLSv1.2_2021")
	fl.StringVar(&f.cachePolicy, "cache-policy", "", "cache policy of the default behavior, by name or id")
	app.FlagValue(fl, "cache-policy", "name")
	fl.StringVar(&f.originPolicy, "origin-request-policy", "", "origin request policy of the default behavior, by name or id, or none")
	app.FlagValue(fl, "origin-request-policy", "name")
	fl.StringVar(&f.viewerProtocol, "viewer-protocol", "", "protocols viewers may use: "+strings.Join(viewerProtocols, "|"))
	fl.StringVar(&f.priceClass, "price-class", "", "edge locations that serve the distribution: "+strings.Join(priceClasses, "|"))
	fl.StringVar(&f.rootObject, "default-root-object", "", "object served for the root URL, such as index.html")
	fl.StringVar(&f.comment, "comment", "", "note of at most 128 characters kept with the distribution")
}

// read notes which flags were given and checks their values, without
// asking AWS.
func (f *distFlags) read(cmd *cobra.Command) error {
	f.given = map[string]bool{}
	for _, n := range distFlagNames {
		f.given[n] = cmd.Flags().Changed(n)
	}
	return f.check()
}

func (f *distFlags) check() error {
	var err error
	if f.given["alias"] {
		if f.aliases, err = checkAliases("--alias", f.aliases); err != nil {
			return err
		}
	}
	if f.given["certificate"] {
		if err := checkCertificateRef(f.certificate); err != nil {
			return err
		}
	}
	for _, e := range []struct {
		flag  string
		v     *string
		valid []string
	}{{"origin-protocol", &f.originProtocol, originProtocols}, {"viewer-protocol", &f.viewerProtocol, viewerProtocols}, {"min-tls", &f.minTLS, minTLSPolicies}} {
		if f.given[e.flag] {
			if *e.v, err = oneOf(e.flag, *e.v, e.valid); err != nil {
				return err
			}
		}
	}
	if f.given["price-class"] {
		v, err := oneOf("price-class", strings.TrimPrefix(strings.ToLower(strings.TrimSpace(f.priceClass)), "priceclass_"), priceClasses)
		if err != nil {
			return err
		}
		f.priceClass = map[string]string{"all": "PriceClass_All", "200": "PriceClass_200", "100": "PriceClass_100"}[v]
	}
	if f.given["origin-path"] {
		if p := strings.Trim(strings.TrimSpace(f.originPath), "/"); p == "" {
			f.originPath = ""
		} else {
			f.originPath = "/" + p
		}
		if len(f.originPath) > 255 || strings.ContainsAny(f.originPath, " *?#") {
			return app.UsageErrf("--origin-path %q: expected a path of at most 255 characters, such as /app", f.originPath)
		}
	}
	if f.given["default-root-object"] {
		// CloudFront takes the name without the slash of its URL.
		f.rootObject = strings.TrimPrefix(strings.TrimSpace(f.rootObject), "/")
		if len(f.rootObject) > 255 {
			return app.UsageErrf("--default-root-object is longer than 255 characters")
		}
	}
	if f.given["comment"] && len([]rune(f.comment)) > 128 {
		return app.UsageErrf("--comment is longer than 128 characters")
	}
	for _, p := range []struct{ flag, v string }{{"cache-policy", f.cachePolicy}, {"origin-request-policy", f.originPolicy}, {"origin", f.origin}} {
		if f.given[p.flag] && strings.TrimSpace(p.v) == "" {
			return app.UsageErrf("--%s is empty", p.flag)
		}
	}
	return nil
}

// checkAliases checks and normalises alias names, without repeats.
func checkAliases(flag string, names []string) ([]string, error) {
	out := []string{}
	for _, a := range names {
		n := platform.NormalizeDomain(a)
		if err := checkCertName(flag, n); err != nil {
			return nil, err
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// checkCertificateRef checks a --certificate: a domain name, or the ARN of
// a certificate of us-east-1.
func checkCertificateRef(ref string) error {
	if !strings.HasPrefix(ref, "arn:") {
		_, _, err := certDomainArg(ref)
		return err
	}
	a, ok := parseACMARN(ref)
	if !ok {
		return app.UsageErrf("--certificate %q is not the ARN of an ACM certificate", ref)
	}
	if a.Region != cfCertRegion {
		return app.UsageErrf("--certificate %s is in %s: CloudFront uses only the certificates of %s", ref, a.Region, cfCertRegion)
	}
	return nil
}

// settings resolves the flags that need no distribution: the policies are
// looked up in the account of c, plain values are taken as they are.
func (f *distFlags) settings(ctx context.Context, c *client) (*distSettings, error) {
	s := &distSettings{policyNames: map[string]string{}}
	ptr := func(flag string, v string, to **string) {
		if f.given[flag] {
			*to = &v
		}
	}
	ptr("origin-protocol", f.originProtocol, &s.originProtocol)
	ptr("origin-path", f.originPath, &s.originPath)
	ptr("min-tls", f.minTLS, &s.minTLS)
	ptr("viewer-protocol", f.viewerProtocol, &s.viewerProtocol)
	ptr("price-class", f.priceClass, &s.priceClass)
	ptr("default-root-object", f.rootObject, &s.rootObject)
	ptr("comment", f.comment, &s.comment)
	if f.given["alias"] {
		s.aliases = &f.aliases
	}
	policy := func(flag, kind, ref string, to **cfPolicy) error {
		if !f.given[flag] {
			return nil
		}
		all, err := c.policies(ctx, kind)
		if err != nil {
			return err
		}
		for _, p := range all {
			s.policyNames[p.ID] = p.Name
		}
		if kind == cfOriginRequestPolicy && strings.EqualFold(ref, "none") {
			*to = &cfPolicy{}
			return nil
		}
		p, err := findPolicy(all, kind, ref)
		*to = &p
		return err
	}
	if err := policy("cache-policy", cfCachePolicy, f.cachePolicy, &s.cachePolicy); err != nil {
		return nil, err
	}
	if err := policy("origin-request-policy", cfOriginRequestPolicy, f.originPolicy, &s.originPolicy); err != nil {
		return nil, err
	}
	return s, nil
}
