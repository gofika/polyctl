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
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/platform"
)

// cloudfrontAPI is the part of the CloudFront API polyctl uses. Every
// update and delete of a distribution needs the ETag of its last read
// (IfMatch): a stale one is PreconditionFailed.
type cloudfrontAPI interface {
	ListDistributions(ctx context.Context, in *cloudfront.ListDistributionsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error)
	GetDistribution(ctx context.Context, in *cloudfront.GetDistributionInput, optFns ...func(*cloudfront.Options)) (*cloudfront.GetDistributionOutput, error)
	CreateDistributionWithTags(ctx context.Context, in *cloudfront.CreateDistributionWithTagsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.CreateDistributionWithTagsOutput, error)
	UpdateDistribution(ctx context.Context, in *cloudfront.UpdateDistributionInput, optFns ...func(*cloudfront.Options)) (*cloudfront.UpdateDistributionOutput, error)
	DeleteDistribution(ctx context.Context, in *cloudfront.DeleteDistributionInput, optFns ...func(*cloudfront.Options)) (*cloudfront.DeleteDistributionOutput, error)

	ListDistributionTenants(ctx context.Context, in *cloudfront.ListDistributionTenantsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListDistributionTenantsOutput, error)
	ListTagsForResource(ctx context.Context, in *cloudfront.ListTagsForResourceInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListTagsForResourceOutput, error)
	TagResource(ctx context.Context, in *cloudfront.TagResourceInput, optFns ...func(*cloudfront.Options)) (*cloudfront.TagResourceOutput, error)

	ListCachePolicies(ctx context.Context, in *cloudfront.ListCachePoliciesInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListCachePoliciesOutput, error)
	ListOriginRequestPolicies(ctx context.Context, in *cloudfront.ListOriginRequestPoliciesInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListOriginRequestPoliciesOutput, error)
	ListOriginAccessControls(ctx context.Context, in *cloudfront.ListOriginAccessControlsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListOriginAccessControlsOutput, error)
	CreateOriginAccessControl(ctx context.Context, in *cloudfront.CreateOriginAccessControlInput, optFns ...func(*cloudfront.Options)) (*cloudfront.CreateOriginAccessControlOutput, error)

	ListInvalidations(ctx context.Context, in *cloudfront.ListInvalidationsInput, optFns ...func(*cloudfront.Options)) (*cloudfront.ListInvalidationsOutput, error)
	GetInvalidation(ctx context.Context, in *cloudfront.GetInvalidationInput, optFns ...func(*cloudfront.Options)) (*cloudfront.GetInvalidationOutput, error)
	CreateInvalidation(ctx context.Context, in *cloudfront.CreateInvalidationInput, optFns ...func(*cloudfront.Options)) (*cloudfront.CreateInvalidationOutput, error)
}

// newCloudFront creates the CloudFront client; tests replace it with a
// fake. CloudFront is global: whatever the region of cfg, the SDK calls
// its one endpoint and signs for us-east-1 (for the partition of the
// region).
var newCloudFront = func(cfg awssdk.Config) cloudfrontAPI { return cloudfront.NewFromConfig(cfg) }

// The waits of CloudFront: a change of a distribution takes minutes to
// reach every edge location, an invalidation usually seconds.
const (
	cfDeployTimeout    = 30 * time.Minute
	cfDeployPoll       = 15 * time.Second
	cfInvalidationPoll = 5 * time.Second
)

// cfClock is the clock of these waits; tests replace it.
var cfClock platform.Clock = platform.RealClock

// States of a distribution and of an invalidation.
const (
	cfDeployed  = "Deployed"
	cfCompleted = "Completed"
)

// cfErr wraps an error of the CloudFront call action: something that does
// not exist (NoSuchDistribution, NoSuchInvalidation, ...) is ErrNotFound, a
// denial names the IAM actions (iam, when the one of the call is not all it
// takes), and the rest keeps the general exit code with the AWS code and
// message.
func cfErr(action string, err error, iam ...string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	where := "cloudfront:" + action
	if strings.HasPrefix(platform.ErrorCode(err), "NoSuch") {
		return fmt.Errorf("%w: %s: %w", platform.ErrNotFound, where, err)
	}
	m := mapErr(err)
	if errors.Is(m, platform.ErrUnauthorized) {
		need := "action " + where
		if len(iam) > 0 {
			need = "actions cloudfront:" + strings.Join(iam, " and cloudfront:")
		}
		return fmt.Errorf("%s (the credentials need the IAM %s): %w", where, need, m)
	}
	return fmt.Errorf("%s: %w", where, m)
}

// ------------------------------------------------------- distributions

// distribution is a CloudFront distribution as the inventory keeps it.
type distribution struct {
	ID          string          `json:"id"`
	ARN         string          `json:"arn"`
	Domain      string          `json:"domain"`
	Aliases     []string        `json:"aliases,omitempty"`
	Enabled     bool            `json:"enabled"`
	Status      string          `json:"status"`
	Staging     bool            `json:"staging,omitempty"`
	Comment     string          `json:"comment,omitempty"`
	Origins     []cfOrigin      `json:"origins"`
	Groups      []cfOriginGroup `json:"origin_groups,omitempty"`
	Default     cfBehavior      `json:"default_behavior"`
	Others      []cfBehavior    `json:"behaviors,omitempty"`
	PriceClass  string          `json:"price_class,omitempty"`
	HTTPVersion string          `json:"http_version,omitempty"`
	IPv6        bool            `json:"ipv6,omitempty"`
	// Certificate is the ARN of the ACM certificate, IAMCertificate the id
	// of an IAM one; both are "" with the certificate of
	// *.cloudfront.net.
	Certificate    string    `json:"certificate,omitempty"`
	IAMCertificate string    `json:"iam_certificate,omitempty"`
	MinTLS         string    `json:"min_tls,omitempty"`
	WebACL         string    `json:"web_acl,omitempty"`
	LastModified   time.Time `json:"last_modified"`
	// Detailed says the configuration was read too (GetDistribution): a
	// list of distributions lacks RootObject and Logging.
	Detailed   bool      `json:"detailed,omitempty"`
	RootObject string    `json:"default_root_object,omitempty"`
	Logging    cfLogging `json:"logging,omitzero"`
	Account    string    `json:"account,omitempty"`
}

// cfOrigin is an origin of a distribution.
type cfOrigin struct {
	ID   string `json:"id" yaml:"id"`
	Host string `json:"host" yaml:"host"`
	// Protocol is how CloudFront connects to a custom or VPC origin
	// (http-only, https-only, match-viewer); "s3" is an S3 bucket origin
	// and "vpc" a VPC origin, which have no such setting here.
	Protocol string `json:"protocol" yaml:"protocol"`
	Path     string `json:"path" yaml:"path"`
	// OAC is the id of the origin access control and OACName its name,
	// when known; LegacyIdentity is the older origin access identity.
	OAC            string `json:"origin_access_control_id" yaml:"origin_access_control_id"`
	OACName        string `json:"origin_access_control,omitempty" yaml:"origin_access_control,omitempty"`
	LegacyIdentity string `json:"origin_access_identity,omitempty" yaml:"origin_access_identity,omitempty"`
	VPCOrigin      string `json:"vpc_origin_id,omitempty" yaml:"vpc_origin_id,omitempty"`
}

// cfOriginGroup is an origin group: its members, the primary first.
type cfOriginGroup struct {
	ID      string   `json:"id" yaml:"id"`
	Members []string `json:"members" yaml:"members"`
}

// cfBehavior is a cache behavior. Without a cache policy id it has the
// legacy cache settings (ForwardedValues and TTLs). The names of the
// policies are filled in by get.
type cfBehavior struct {
	// Path is the path pattern, "*" for the default behavior.
	Path                  string   `json:"path" yaml:"path"`
	Origin                string   `json:"origin" yaml:"origin"`
	ViewerProtocol        string   `json:"viewer_protocol" yaml:"viewer_protocol"`
	Methods               []string `json:"allowed_methods" yaml:"allowed_methods"`
	Compress              bool     `json:"compress" yaml:"compress"`
	CachePolicy           string   `json:"cache_policy" yaml:"cache_policy"`
	CachePolicyID         string   `json:"cache_policy_id" yaml:"cache_policy_id"`
	OriginRequestPolicy   string   `json:"origin_request_policy" yaml:"origin_request_policy"`
	OriginRequestPolicyID string   `json:"origin_request_policy_id" yaml:"origin_request_policy_id"`
	ResponseHeadersID     string   `json:"response_headers_policy_id" yaml:"response_headers_policy_id"`
}

// cfLogging is the standard logging (legacy) of a distribution.
type cfLogging struct {
	Enabled bool   `json:"enabled" yaml:"enabled"`
	Bucket  string `json:"bucket" yaml:"bucket"`
	Prefix  string `json:"prefix" yaml:"prefix"`
	Cookies bool   `json:"include_cookies" yaml:"include_cookies"`
}

// name is how a distribution is shown: its first alias, else its
// CloudFront domain.
func (d distribution) name() string {
	if len(d.Aliases) > 0 {
		return d.Aliases[0]
	}
	return d.Domain
}

// state is "enabled" or "disabled".
func (d distribution) state() string {
	if d.Enabled {
		return "enabled"
	}
	return "disabled"
}

// resource is the inventory row of the distribution.
func (d distribution) resource() platform.Resource {
	return platform.Resource{Type: platform.ResDistribution, ID: d.ID, Name: d.name(), ParentID: d.Account, Data: d}
}

// distFromSummary converts an item of ListDistributions.
func distFromSummary(s cftypes.DistributionSummary) distribution {
	return distFrom(s.Id, s.ARN, s.DomainName, s.Status, s.LastModifiedTime, &cftypes.DistributionConfig{
		Aliases: s.Aliases, CacheBehaviors: s.CacheBehaviors, Comment: s.Comment, DefaultCacheBehavior: s.DefaultCacheBehavior,
		Enabled: s.Enabled, HttpVersion: s.HttpVersion, IsIPV6Enabled: s.IsIPV6Enabled, OriginGroups: s.OriginGroups,
		Origins: s.Origins, PriceClass: s.PriceClass, Staging: s.Staging, ViewerCertificate: s.ViewerCertificate, WebACLId: s.WebACLId})
}

// distFromRead converts the answer of GetDistribution, with its
// configuration.
func distFromRead(r cftypes.Distribution) distribution {
	cfg := r.DistributionConfig
	if cfg == nil {
		cfg = &cftypes.DistributionConfig{}
	}
	d := distFrom(r.Id, r.ARN, r.DomainName, r.Status, r.LastModifiedTime, cfg)
	d.Detailed = true
	d.RootObject = awssdk.ToString(cfg.DefaultRootObject)
	if l := cfg.Logging; l != nil {
		d.Logging = cfLogging{Enabled: awssdk.ToBool(l.Enabled), Bucket: awssdk.ToString(l.Bucket), Prefix: awssdk.ToString(l.Prefix), Cookies: awssdk.ToBool(l.IncludeCookies)}
	}
	return d
}

func distFrom(id, arn, domain, status *string, modified *time.Time, cfg *cftypes.DistributionConfig) distribution {
	d := distribution{ID: awssdk.ToString(id), ARN: awssdk.ToString(arn), Domain: awssdk.ToString(domain), Status: awssdk.ToString(status),
		Enabled: awssdk.ToBool(cfg.Enabled), Staging: awssdk.ToBool(cfg.Staging), Comment: awssdk.ToString(cfg.Comment),
		PriceClass: string(cfg.PriceClass), HTTPVersion: string(cfg.HttpVersion), IPv6: awssdk.ToBool(cfg.IsIPV6Enabled),
		WebACL: awssdk.ToString(cfg.WebACLId), LastModified: awssdk.ToTime(modified).UTC()}
	if cfg.Aliases != nil {
		d.Aliases = slices.Clone(cfg.Aliases.Items)
	}
	if cfg.Origins != nil {
		for _, o := range cfg.Origins.Items {
			d.Origins = append(d.Origins, originFrom(o))
		}
	}
	if cfg.OriginGroups != nil {
		for _, g := range cfg.OriginGroups.Items {
			og := cfOriginGroup{ID: awssdk.ToString(g.Id), Members: []string{}}
			if g.Members != nil {
				for _, m := range g.Members.Items {
					og.Members = append(og.Members, awssdk.ToString(m.OriginId))
				}
			}
			d.Groups = append(d.Groups, og)
		}
	}
	if b := cfg.DefaultCacheBehavior; b != nil {
		d.Default = cfBehavior{Path: "*", Origin: awssdk.ToString(b.TargetOriginId), ViewerProtocol: string(b.ViewerProtocolPolicy),
			Methods: methodNames(b.AllowedMethods), Compress: awssdk.ToBool(b.Compress), CachePolicyID: awssdk.ToString(b.CachePolicyId),
			OriginRequestPolicyID: awssdk.ToString(b.OriginRequestPolicyId), ResponseHeadersID: awssdk.ToString(b.ResponseHeadersPolicyId)}
	}
	if cfg.CacheBehaviors != nil {
		for _, b := range cfg.CacheBehaviors.Items {
			d.Others = append(d.Others, cfBehavior{Path: awssdk.ToString(b.PathPattern), Origin: awssdk.ToString(b.TargetOriginId),
				ViewerProtocol: string(b.ViewerProtocolPolicy), Methods: methodNames(b.AllowedMethods), Compress: awssdk.ToBool(b.Compress),
				CachePolicyID: awssdk.ToString(b.CachePolicyId), OriginRequestPolicyID: awssdk.ToString(b.OriginRequestPolicyId),
				ResponseHeadersID: awssdk.ToString(b.ResponseHeadersPolicyId)})
		}
	}
	if v := cfg.ViewerCertificate; v != nil {
		d.Certificate, d.IAMCertificate = awssdk.ToString(v.ACMCertificateArn), awssdk.ToString(v.IAMCertificateId)
		d.MinTLS = string(v.MinimumProtocolVersion)
	}
	return d
}

func originFrom(o cftypes.Origin) cfOrigin {
	out := cfOrigin{ID: awssdk.ToString(o.Id), Host: awssdk.ToString(o.DomainName), Path: awssdk.ToString(o.OriginPath), OAC: awssdk.ToString(o.OriginAccessControlId)}
	switch {
	case o.CustomOriginConfig != nil:
		out.Protocol = string(o.CustomOriginConfig.OriginProtocolPolicy)
	case o.VpcOriginConfig != nil:
		out.Protocol, out.VPCOrigin = "vpc", awssdk.ToString(o.VpcOriginConfig.VpcOriginId)
	default:
		out.Protocol = "s3"
		if o.S3OriginConfig != nil {
			out.LegacyIdentity = awssdk.ToString(o.S3OriginConfig.OriginAccessIdentity)
		}
	}
	return out
}

func methodNames(m *cftypes.AllowedMethods) []string {
	out := []string{}
	if m != nil {
		for _, v := range m.Items {
			out = append(out, string(v))
		}
	}
	return out
}

// listDistributions lists the distributions of the client's account, every
// page.
func (c *client) listDistributions(ctx context.Context) ([]distribution, error) {
	out := []distribution{}
	pg := cloudfront.NewListDistributionsPaginator(c.cf, &cloudfront.ListDistributionsInput{})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, cfErr("ListDistributions", err)
		}
		if page.DistributionList == nil {
			break
		}
		for _, s := range page.DistributionList.Items {
			out = append(out, distFromSummary(s))
		}
	}
	return out, nil
}

// distributionResources lists the distributions of the client's account as
// inventory rows.
func (c *client) distributionResources(ctx context.Context) ([]platform.Resource, error) {
	ds, err := c.listDistributions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Resource, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.resource())
	}
	return out, nil
}

// cfRead is a distribution as GetDistribution answers it: the
// configuration an update sends back changed, and the ETag it needs.
type cfRead struct {
	d    distribution
	cfg  *cftypes.DistributionConfig
	etag string
}

// getDistribution reads one distribution by id.
func (c *client) getDistribution(ctx context.Context, id string) (*cfRead, error) {
	out, err := c.cf.GetDistribution(ctx, &cloudfront.GetDistributionInput{Id: awssdk.String(id)})
	if err != nil {
		return nil, cfErr("GetDistribution", err)
	}
	if out.Distribution == nil {
		return nil, fmt.Errorf("%w: cloudfront:GetDistribution: distribution %s", platform.ErrNotFound, id)
	}
	return c.readOf(ctx, out.Distribution, out.ETag), nil
}

// readOf converts a distribution a write answers.
func (c *client) readOf(ctx context.Context, d *cftypes.Distribution, etag *string) *cfRead {
	r := &cfRead{etag: awssdk.ToString(etag), cfg: d.DistributionConfig, d: distFromRead(*d)}
	r.d.Account = c.ownerAccount(ctx)
	return r
}

// updateDistribution replaces the configuration of a distribution whose
// last read had etag; a change made since then is PreconditionFailed.
func (c *client) updateDistribution(ctx context.Context, id, etag string, cfg *cftypes.DistributionConfig) (*cfRead, error) {
	out, err := c.cf.UpdateDistribution(ctx, &cloudfront.UpdateDistributionInput{Id: awssdk.String(id), IfMatch: awssdk.String(etag), DistributionConfig: cfg})
	if err != nil {
		return nil, cfErr("UpdateDistribution", err)
	}
	if out.Distribution == nil {
		return c.getDistribution(ctx, id)
	}
	return c.readOf(ctx, out.Distribution, out.ETag), nil
}

// createDistribution creates a distribution. CloudFront refuses a second
// one with the same caller reference, so the call can be repeated.
func (c *client) createDistribution(ctx context.Context, cfg *cftypes.DistributionConfig, tags map[string]string) (*cfRead, error) {
	in := &cloudfront.CreateDistributionWithTagsInput{DistributionConfigWithTags: &cftypes.DistributionConfigWithTags{DistributionConfig: cfg, Tags: cfTags(tags)}}
	out, err := c.cf.CreateDistributionWithTags(ctx, in)
	if err != nil {
		return nil, cfErr("CreateDistributionWithTags", err, "CreateDistribution", "TagResource")
	}
	if out.Distribution == nil {
		return nil, errors.New("cloudfront:CreateDistributionWithTags answered without the distribution")
	}
	return c.readOf(ctx, out.Distribution, out.ETag), nil
}

func cfTags(tags map[string]string) *cftypes.Tags {
	out := &cftypes.Tags{Items: []cftypes.Tag{}}
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		out.Items = append(out.Items, cftypes.Tag{Key: awssdk.String(k), Value: awssdk.String(tags[k])})
	}
	return out
}

// distributionTags reads the tags of a distribution by its ARN.
func (c *client) distributionTags(ctx context.Context, arn string) (map[string]string, error) {
	out, err := c.cf.ListTagsForResource(ctx, &cloudfront.ListTagsForResourceInput{Resource: awssdk.String(arn)})
	if err != nil {
		return nil, cfErr("ListTagsForResource", err)
	}
	tags := map[string]string{}
	if out.Tags != nil {
		for _, t := range out.Tags.Items {
			tags[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
		}
	}
	return tags, nil
}

// tagDistribution adds tags to a distribution; its others stay.
func (c *client) tagDistribution(ctx context.Context, arn string, tags map[string]string) error {
	_, err := c.cf.TagResource(ctx, &cloudfront.TagResourceInput{Resource: awssdk.String(arn), Tags: cfTags(tags)})
	return cfErr("TagResource", err)
}

// deleteDistribution deletes a disabled and deployed distribution.
func (c *client) deleteDistribution(ctx context.Context, id, etag string) error {
	_, err := c.cf.DeleteDistribution(ctx, &cloudfront.DeleteDistributionInput{Id: awssdk.String(id), IfMatch: awssdk.String(etag)})
	return cfErr("DeleteDistribution", err)
}

// ------------------------------------------------------------ policies

// The kinds of CloudFront policies polyctl knows.
const (
	cfCachePolicy         = "cache"
	cfOriginRequestPolicy = "origin-request"
)

// cfPolicy is a cache or origin request policy. The TTLs, in seconds, are
// those of a cache policy.
type cfPolicy struct {
	ID         string
	Name       string
	Type       string
	Managed    bool
	Comment    string
	MinTTL     *int64
	DefaultTTL *int64
	MaxTTL     *int64
	// Account is the account of a custom policy; a managed one is the
	// same in every account.
	Account string
}

// cachePolicies lists the cache policies, the managed ones too.
func (c *client) cachePolicies(ctx context.Context) ([]cfPolicy, error) {
	var out []cfPolicy
	in := &cloudfront.ListCachePoliciesInput{}
	for {
		page, err := c.cf.ListCachePolicies(ctx, in)
		if err != nil {
			return nil, cfErr("ListCachePolicies", err)
		}
		if page.CachePolicyList == nil {
			return out, nil
		}
		for _, s := range page.CachePolicyList.Items {
			if s.CachePolicy == nil || s.CachePolicy.CachePolicyConfig == nil {
				continue
			}
			cfg := s.CachePolicy.CachePolicyConfig
			out = append(out, cfPolicy{ID: awssdk.ToString(s.CachePolicy.Id), Name: awssdk.ToString(cfg.Name), Type: cfCachePolicy,
				Managed: s.Type == cftypes.CachePolicyTypeManaged, Comment: awssdk.ToString(cfg.Comment),
				MinTTL: cfg.MinTTL, DefaultTTL: cfg.DefaultTTL, MaxTTL: cfg.MaxTTL})
		}
		if in.Marker = page.CachePolicyList.NextMarker; awssdk.ToString(in.Marker) == "" {
			return out, nil
		}
	}
}

// originRequestPolicies lists the origin request policies, the managed
// ones too.
func (c *client) originRequestPolicies(ctx context.Context) ([]cfPolicy, error) {
	var out []cfPolicy
	in := &cloudfront.ListOriginRequestPoliciesInput{}
	for {
		page, err := c.cf.ListOriginRequestPolicies(ctx, in)
		if err != nil {
			return nil, cfErr("ListOriginRequestPolicies", err)
		}
		if page.OriginRequestPolicyList == nil {
			return out, nil
		}
		for _, s := range page.OriginRequestPolicyList.Items {
			if s.OriginRequestPolicy == nil || s.OriginRequestPolicy.OriginRequestPolicyConfig == nil {
				continue
			}
			cfg := s.OriginRequestPolicy.OriginRequestPolicyConfig
			out = append(out, cfPolicy{ID: awssdk.ToString(s.OriginRequestPolicy.Id), Name: awssdk.ToString(cfg.Name), Type: cfOriginRequestPolicy,
				Managed: s.Type == cftypes.OriginRequestPolicyTypeManaged, Comment: awssdk.ToString(cfg.Comment)})
		}
		if in.Marker = page.OriginRequestPolicyList.NextMarker; awssdk.ToString(in.Marker) == "" {
			return out, nil
		}
	}
}

// policies lists the policies of kind ("" for both kinds) of the client's
// account, the managed ones too.
func (c *client) policies(ctx context.Context, kind string) ([]cfPolicy, error) {
	var out []cfPolicy
	if kind != cfOriginRequestPolicy {
		ps, err := c.cachePolicies(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	if kind != cfCachePolicy {
		ps, err := c.originRequestPolicies(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, ps...)
	}
	for i := range out {
		if !out[i].Managed {
			out[i].Account = c.ownerAccount(ctx)
		}
	}
	return out, nil
}

// originAccessControls lists the origin access controls of the client's
// account.
func (c *client) originAccessControls(ctx context.Context) ([]cftypes.OriginAccessControlSummary, error) {
	var out []cftypes.OriginAccessControlSummary
	pg := cloudfront.NewListOriginAccessControlsPaginator(c.cf, &cloudfront.ListOriginAccessControlsInput{})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, cfErr("ListOriginAccessControls", err)
		}
		if page.OriginAccessControlList == nil {
			break
		}
		out = append(out, page.OriginAccessControlList.Items...)
	}
	return out, nil
}

// createS3AccessControl creates the origin access control name for S3
// origins: every request to the bucket is signed.
func (c *client) createS3AccessControl(ctx context.Context, name string) (string, error) {
	out, err := c.cf.CreateOriginAccessControl(ctx, &cloudfront.CreateOriginAccessControlInput{OriginAccessControlConfig: &cftypes.OriginAccessControlConfig{
		Name: awssdk.String(name), Description: awssdk.String("managed by polyctl"),
		OriginAccessControlOriginType: cftypes.OriginAccessControlOriginTypesS3,
		SigningBehavior:               cftypes.OriginAccessControlSigningBehaviorsAlways, SigningProtocol: cftypes.OriginAccessControlSigningProtocolsSigv4}})
	if err != nil {
		return "", cfErr("CreateOriginAccessControl", err)
	}
	if out.OriginAccessControl == nil || awssdk.ToString(out.OriginAccessControl.Id) == "" {
		return "", errors.New("cloudfront:CreateOriginAccessControl answered without an id")
	}
	return awssdk.ToString(out.OriginAccessControl.Id), nil
}

// nameParts fills in the names of the policies and origin access controls
// the distribution refers to by id. Each kind is listed only when it is
// referred to; one that cannot be listed (denied) is a warning, and its
// ids stay without a name.
func (c *client) nameParts(ctx context.Context, d *distribution, warn func(format string, args ...any)) {
	behaviors := append([]*cfBehavior{&d.Default}, pointers(d.Others)...)
	if slices.ContainsFunc(behaviors, func(b *cfBehavior) bool { return b.CachePolicyID != "" }) {
		names := policyNames(ctx, "cache policies", c.cachePolicies, warn)
		for _, b := range behaviors {
			b.CachePolicy = names[b.CachePolicyID]
		}
	}
	if slices.ContainsFunc(behaviors, func(b *cfBehavior) bool { return b.OriginRequestPolicyID != "" }) {
		names := policyNames(ctx, "origin request policies", c.originRequestPolicies, warn)
		for _, b := range behaviors {
			b.OriginRequestPolicy = names[b.OriginRequestPolicyID]
		}
	}
	if slices.ContainsFunc(d.Origins, func(o cfOrigin) bool { return o.OAC != "" }) {
		oacs, err := c.originAccessControls(ctx)
		if err != nil {
			warn("warning: the origin access controls are shown by id: %v", err)
		}
		for i := range d.Origins {
			for _, a := range oacs {
				if id := awssdk.ToString(a.Id); id != "" && id == d.Origins[i].OAC {
					d.Origins[i].OACName = awssdk.ToString(a.Name)
				}
			}
		}
	}
}

// policyNames maps the ids of the policies list returns to their names;
// what names them in the warning of a list that failed.
func policyNames(ctx context.Context, what string, list func(context.Context) ([]cfPolicy, error), warn func(format string, args ...any)) map[string]string {
	ps, err := list(ctx)
	if err != nil {
		warn("warning: the %s are shown by id: %v", what, err)
	}
	names := make(map[string]string, len(ps))
	for _, p := range ps {
		names[p.ID] = p.Name
	}
	return names
}

func pointers[T any](list []T) []*T {
	out := make([]*T, len(list))
	for i := range list {
		out[i] = &list[i]
	}
	return out
}

// ------------------------------------------------------- invalidations

// listInvalidations lists the invalidations of a distribution, every page,
// the newest first (the order of CloudFront).
func (c *client) listInvalidations(ctx context.Context, distID string) ([]cftypes.InvalidationSummary, error) {
	var out []cftypes.InvalidationSummary
	pg := cloudfront.NewListInvalidationsPaginator(c.cf, &cloudfront.ListInvalidationsInput{DistributionId: awssdk.String(distID)})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, cfErr("ListInvalidations", err)
		}
		if page.InvalidationList == nil {
			break
		}
		out = append(out, page.InvalidationList.Items...)
	}
	return out, nil
}

// getInvalidation reads one invalidation of a distribution.
func (c *client) getInvalidation(ctx context.Context, distID, id string) (*cftypes.Invalidation, error) {
	out, err := c.cf.GetInvalidation(ctx, &cloudfront.GetInvalidationInput{DistributionId: awssdk.String(distID), Id: awssdk.String(id)})
	if err != nil {
		return nil, cfErr("GetInvalidation", err)
	}
	if out.Invalidation == nil {
		return nil, fmt.Errorf("%w: cloudfront:GetInvalidation: invalidation %s of %s", platform.ErrNotFound, id, distID)
	}
	return out.Invalidation, nil
}

// createInvalidation invalidates paths. ref is its caller reference: a
// repeated call with the same one answers the first invalidation.
func (c *client) createInvalidation(ctx context.Context, distID, ref string, paths []string) (*cftypes.Invalidation, error) {
	out, err := c.cf.CreateInvalidation(ctx, &cloudfront.CreateInvalidationInput{DistributionId: awssdk.String(distID), InvalidationBatch: &cftypes.InvalidationBatch{
		CallerReference: awssdk.String(ref), Paths: &cftypes.Paths{Quantity: awssdk.Int32(int32(len(paths))), Items: paths}}})
	if err != nil {
		return nil, cfErr("CreateInvalidation", err)
	}
	if out.Invalidation == nil {
		return nil, errors.New("cloudfront:CreateInvalidation answered without the invalidation")
	}
	return out.Invalidation, nil
}

// waitInvalidation waits until an invalidation is Completed.
func (c *client) waitInvalidation(ctx context.Context, distID, id string, timeout time.Duration) error {
	return platform.WaitUntil(ctx, platform.WaitOptions{Resource: "invalidation/" + id, Want: cfCompleted, Timeout: timeout, Interval: cfInvalidationPoll, Clock: cfClock},
		func(ctx context.Context) (platform.WaitState, string, error) {
			i, err := c.getInvalidation(ctx, distID, id)
			if err != nil {
				return platform.KeepWaiting, "", err
			}
			st := awssdk.ToString(i.Status)
			if st == cfCompleted {
				return platform.WaitDone, st, nil
			}
			return platform.KeepWaiting, st, nil
		})
}
