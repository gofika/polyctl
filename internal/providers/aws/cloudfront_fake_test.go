package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/pricingplanmanager"
	pptypes "github.com/aws/aws-sdk-go-v2/service/pricingplanmanager/types"
)

// fakeDist is a distribution of the fake CloudFront. Its ETag changes with
// every update. After a change it is InProgress for pending reads, then
// Deployed.
type fakeDist struct {
	d       cftypes.Distribution
	version int
	pending int
	// invalidations are the newest first, as CloudFront lists them.
	invalidations []*fakeInvalidation
}

func (d *fakeDist) id() string   { return awssdk.ToString(d.d.Id) }
func (d *fakeDist) etag() string { return fmt.Sprintf("ETAG%s%d", d.id(), d.version) }

// changed makes the distribution a new version that is being deployed.
func (d *fakeDist) changed(pending int) {
	d.version++
	d.pending = pending
	d.d.Status = awssdk.String("InProgress")
	if pending == 0 {
		d.d.Status = awssdk.String("Deployed")
	}
}

// fakeInvalidation is InProgress for pending reads, then Completed.
type fakeInvalidation struct {
	inv     cftypes.Invalidation
	pending int
}

// fakeCFs is the state of the fake CloudFront of one account.
type fakeCFs struct {
	dists          []*fakeDist
	calls          []string
	cachePolicies  []cftypes.CachePolicySummary
	originPolicies []cftypes.OriginRequestPolicySummary
	oacs           []cftypes.OriginAccessControlSummary
	// tags are those of CreateDistributionWithTags, by distribution id.
	tags map[string]map[string]string
	// tenants are the distribution tenants, by distribution id, and
	// subscriptions the flat-rate pricing plans of the account.
	tenants       map[string][]string
	subscriptions []pptypes.SubscriptionSummary
	// errs fail an action every time, errOnce the next time only.
	errs    map[string]error
	errOnce map[string][]error
	// pageSize pages every list.
	pageSize int
	// deployReads is the number of reads of a distribution that show
	// InProgress after a create or an update, and of a new invalidation.
	deployReads int
	// before, when set, runs before an action: what somebody else does in
	// between.
	before map[string]func()
	// serial numbers what is created.
	serial int
}

type fakeCF struct{ shared *fakeEC2s }

func (h *awsHarness) cf() *fakeCFs { return &h.ec2.cf }

func (s *fakeCFs) count(action string) int {
	n := 0
	for _, c := range s.calls {
		if c == action {
			n++
		}
	}
	return n
}

func (s *fakeCFs) call(action string) error {
	s.calls = append(s.calls, action)
	if f := s.before[action]; f != nil {
		f()
	}
	if q := s.errOnce[action]; len(q) > 0 {
		s.errOnce[action] = q[1:]
		return q[0]
	}
	return s.errs[action]
}

func (s *fakeCFs) dist(id string) (*fakeDist, error) {
	for _, d := range s.dists {
		if d.id() == id {
			return d, nil
		}
	}
	return nil, &cftypes.NoSuchDistribution{Message: awssdk.String("The specified distribution does not exist.")}
}

// match checks the IfMatch of an update or a delete.
func (d *fakeDist) match(ifMatch *string) error {
	switch awssdk.ToString(ifMatch) {
	case "":
		return &cftypes.InvalidIfMatchVersion{Message: awssdk.String("The If-Match version is missing or not valid for the resource.")}
	case d.etag():
		return nil
	}
	return &cftypes.PreconditionFailed{Message: awssdk.String("The request failed because it didn't meet the preconditions in one or more request-header fields.")}
}

// aliasTaken is the error of an alias another distribution has.
func (s *fakeCFs) aliasTaken(self string, cfg *cftypes.DistributionConfig) error {
	if cfg.Aliases == nil {
		return nil
	}
	for _, d := range s.dists {
		if d.id() == self || d.d.DistributionConfig.Aliases == nil {
			continue
		}
		for _, a := range cfg.Aliases.Items {
			if slices.Contains(d.d.DistributionConfig.Aliases.Items, a) {
				return &cftypes.CNAMEAlreadyExists{Message: awssdk.String("One or more of the CNAMEs you provided are already associated with a different resource.")}
			}
		}
	}
	return nil
}

// testDist is a distribution with one custom origin, deployed.
func testDist(account, id string, aliases ...string) *fakeDist {
	return &fakeDist{version: 1, d: cftypes.Distribution{
		Id: awssdk.String(id), ARN: awssdk.String("arn:aws:cloudfront::" + account + ":distribution/" + id),
		DomainName: awssdk.String("d" + strings.ToLower(id) + ".cloudfront.net"), Status: awssdk.String("Deployed"),
		LastModifiedTime: awssdk.Time(time.Date(2026, 11, 2, 3, 4, 5, 0, time.UTC)), InProgressInvalidationBatches: awssdk.Int32(0),
		DistributionConfig: &cftypes.DistributionConfig{
			CallerReference: awssdk.String("ref-" + id), Comment: awssdk.String("site " + id), Enabled: awssdk.Bool(true),
			Aliases:       &cftypes.Aliases{Quantity: awssdk.Int32(int32(len(aliases))), Items: aliases},
			PriceClass:    cftypes.PriceClassPriceClassAll,
			HttpVersion:   cftypes.HttpVersionHttp2and3,
			IsIPV6Enabled: awssdk.Bool(true),
			Origins: &cftypes.Origins{Quantity: awssdk.Int32(1), Items: []cftypes.Origin{{
				Id: awssdk.String("site-lb"), DomainName: awssdk.String("site-lb.example.com"), OriginPath: awssdk.String("/app"),
				CustomOriginConfig: &cftypes.CustomOriginConfig{HTTPPort: awssdk.Int32(80), HTTPSPort: awssdk.Int32(443), OriginProtocolPolicy: cftypes.OriginProtocolPolicyHttpsOnly},
			}}},
			DefaultCacheBehavior: &cftypes.DefaultCacheBehavior{
				TargetOriginId: awssdk.String("site-lb"), ViewerProtocolPolicy: cftypes.ViewerProtocolPolicyRedirectToHttps,
				CachePolicyId: awssdk.String("cp-disabled"), OriginRequestPolicyId: awssdk.String("orp-all"), Compress: awssdk.Bool(true),
				AllowedMethods: &cftypes.AllowedMethods{Quantity: awssdk.Int32(2), Items: []cftypes.Method{cftypes.MethodHead, cftypes.MethodGet}},
			},
			ViewerCertificate: &cftypes.ViewerCertificate{CloudFrontDefaultCertificate: awssdk.Bool(true), MinimumProtocolVersion: cftypes.MinimumProtocolVersionTLSv1},
		},
	}}
}

// addDist puts a distribution into the fake account of s.
func (s *fakeEC2s) addDist(account, id string, aliases ...string) *fakeDist {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := testDist(account, id, aliases...)
	s.cf.dists = append(s.cf.dists, d)
	s.cf.seedPolicies()
	return d
}

// seedPolicies gives the account the managed policies the tests use.
func (s *fakeCFs) seedPolicies() {
	if len(s.cachePolicies) > 0 {
		return
	}
	s.addCachePolicy(cftypes.CachePolicyTypeManaged, "cp-disabled", "Managed-CachingDisabled")
	s.addCachePolicy(cftypes.CachePolicyTypeManaged, "cp-optimized", "Managed-CachingOptimized")
	s.addOriginPolicy("orp-all", "Managed-AllViewer")
	s.addOriginPolicy("orp-nohost", "Managed-AllViewerExceptHostHeader")
}

func (s *fakeCFs) addOriginPolicy(id, name string) {
	s.originPolicies = append(s.originPolicies, cftypes.OriginRequestPolicySummary{Type: cftypes.OriginRequestPolicyTypeManaged,
		OriginRequestPolicy: &cftypes.OriginRequestPolicy{Id: awssdk.String(id),
			OriginRequestPolicyConfig: &cftypes.OriginRequestPolicyConfig{Name: awssdk.String(name)}}})
}

func (s *fakeCFs) addCachePolicy(typ cftypes.CachePolicyType, id, name string) {
	s.cachePolicies = append(s.cachePolicies, cftypes.CachePolicySummary{Type: typ, CachePolicy: &cftypes.CachePolicy{Id: awssdk.String(id),
		CachePolicyConfig: &cftypes.CachePolicyConfig{Name: awssdk.String(name), Comment: awssdk.String("policy " + id),
			MinTTL: awssdk.Int64(1), DefaultTTL: awssdk.Int64(86400), MaxTTL: awssdk.Int64(31536000)}}})
}

// addInvalidation gives the distribution an invalidation, the newest.
func (d *fakeDist) addInvalidation(id string, pending int, paths ...string) {
	status := "Completed"
	if pending > 0 {
		status = "InProgress"
	}
	d.invalidations = append([]*fakeInvalidation{{pending: pending, inv: cftypes.Invalidation{
		Id: awssdk.String(id), Status: awssdk.String(status), CreateTime: awssdk.Time(time.Date(2026, 12, 1, 0, len(d.invalidations), 0, 0, time.UTC)),
		InvalidationBatch: &cftypes.InvalidationBatch{CallerReference: awssdk.String("inv-" + id), Paths: &cftypes.Paths{Quantity: awssdk.Int32(int32(len(paths))), Items: paths}},
	}}}, d.invalidations...)
}

// ------------------------------------------------------------ the API

// enter locks the account and counts the call.
func (f *fakeCF) enter(action string) (*fakeCFs, func(), error) {
	f.shared.mu.Lock()
	s := &f.shared.cf
	return s, f.shared.mu.Unlock, s.call(action)
}

func (f *fakeCF) ListDistributions(_ context.Context, in *cloudfront.ListDistributionsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	s, done, err := f.enter("ListDistributions")
	defer done()
	if err != nil {
		return nil, err
	}
	var all []cftypes.DistributionSummary
	for _, d := range s.dists {
		c := d.d.DistributionConfig
		all = append(all, cftypes.DistributionSummary{Id: d.d.Id, ARN: d.d.ARN, DomainName: d.d.DomainName, Status: d.d.Status, LastModifiedTime: d.d.LastModifiedTime,
			Aliases: c.Aliases, CacheBehaviors: c.CacheBehaviors, Comment: c.Comment, DefaultCacheBehavior: c.DefaultCacheBehavior, Enabled: c.Enabled,
			HttpVersion: c.HttpVersion, IsIPV6Enabled: c.IsIPV6Enabled, Origins: c.Origins, OriginGroups: c.OriginGroups, PriceClass: c.PriceClass,
			Staging: c.Staging, ViewerCertificate: c.ViewerCertificate, WebACLId: c.WebACLId, ETag: awssdk.String(d.etag())})
	}
	return pageOf(all, in.Marker, s.pageSize, func(items []cftypes.DistributionSummary, next *string) *cloudfront.ListDistributionsOutput {
		return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{Items: items, NextMarker: next, IsTruncated: awssdk.Bool(next != nil)}}
	}), nil
}

func (f *fakeCF) GetDistribution(_ context.Context, in *cloudfront.GetDistributionInput, _ ...func(*cloudfront.Options)) (*cloudfront.GetDistributionOutput, error) {
	s, done, err := f.enter("GetDistribution")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.Id))
	if err != nil {
		return nil, err
	}
	if d.pending > 0 {
		d.pending--
	} else {
		d.d.Status = awssdk.String("Deployed")
	}
	return &cloudfront.GetDistributionOutput{Distribution: d.copy(), ETag: awssdk.String(d.etag())}, nil
}

// copy is the distribution as a read returns it: changing it does not
// change the one of the fake.
func (d *fakeDist) copy() *cftypes.Distribution {
	out := d.d
	out.DistributionConfig = copyConfig(d.d.DistributionConfig)
	return &out
}

// copyConfig copies a configuration with all it points to.
func copyConfig(cfg *cftypes.DistributionConfig) *cftypes.DistributionConfig {
	b, err := json.Marshal(cfg)
	if err != nil {
		panic(err)
	}
	out := &cftypes.DistributionConfig{}
	if err := json.Unmarshal(b, out); err != nil {
		panic(err)
	}
	return out
}

func (f *fakeCF) CreateDistributionWithTags(_ context.Context, in *cloudfront.CreateDistributionWithTagsInput, _ ...func(*cloudfront.Options)) (*cloudfront.CreateDistributionWithTagsOutput, error) {
	s, done, err := f.enter("CreateDistributionWithTags")
	defer done()
	if err != nil {
		return nil, err
	}
	cfg := copyConfig(in.DistributionConfigWithTags.DistributionConfig)
	for _, d := range s.dists {
		if awssdk.ToString(d.d.DistributionConfig.CallerReference) == awssdk.ToString(cfg.CallerReference) {
			return nil, &cftypes.DistributionAlreadyExists{Message: awssdk.String("The caller reference that you are using to create a distribution is associated with another distribution. Already exists: " + d.id())}
		}
	}
	if err := s.aliasTaken("", cfg); err != nil {
		return nil, err
	}
	s.serial++
	id := fmt.Sprintf("ENEW%d", s.serial)
	d := testDist(fakeAccountID, id)
	d.version, d.d.DistributionConfig = 0, cfg
	d.changed(s.deployReads)
	s.dists = append(s.dists, d)
	if t := in.DistributionConfigWithTags.Tags; t != nil {
		s.tag(id, t)
	}
	return &cloudfront.CreateDistributionWithTagsOutput{Distribution: d.copy(), ETag: awssdk.String(d.etag())}, nil
}

// distOfARN is the id in the ARN of a distribution.
func (s *fakeCFs) distOfARN(arn *string) (string, error) {
	d, err := s.dist(awssdk.ToString(arn)[strings.LastIndex(awssdk.ToString(arn), "/")+1:])
	if err != nil {
		return "", &cftypes.NoSuchResource{Message: awssdk.String("The specified resource does not exist.")}
	}
	return d.id(), nil
}

func (f *fakeCF) ListTagsForResource(_ context.Context, in *cloudfront.ListTagsForResourceInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListTagsForResourceOutput, error) {
	s, done, err := f.enter("ListTagsForResource")
	defer done()
	if err != nil {
		return nil, err
	}
	id, err := s.distOfARN(in.Resource)
	if err != nil {
		return nil, err
	}
	return &cloudfront.ListTagsForResourceOutput{Tags: cfTags(s.tags[id])}, nil
}

func (f *fakeCF) TagResource(_ context.Context, in *cloudfront.TagResourceInput, _ ...func(*cloudfront.Options)) (*cloudfront.TagResourceOutput, error) {
	s, done, err := f.enter("TagResource")
	defer done()
	if err != nil {
		return nil, err
	}
	id, err := s.distOfARN(in.Resource)
	if err != nil {
		return nil, err
	}
	s.tag(id, in.Tags)
	return &cloudfront.TagResourceOutput{}, nil
}

func (s *fakeCFs) tag(id string, tags *cftypes.Tags) {
	if s.tags == nil {
		s.tags = map[string]map[string]string{}
	}
	if s.tags[id] == nil {
		s.tags[id] = map[string]string{}
	}
	for _, kv := range tags.Items {
		s.tags[id][awssdk.ToString(kv.Key)] = awssdk.ToString(kv.Value)
	}
}

func (f *fakeCF) UpdateDistribution(_ context.Context, in *cloudfront.UpdateDistributionInput, _ ...func(*cloudfront.Options)) (*cloudfront.UpdateDistributionOutput, error) {
	s, done, err := f.enter("UpdateDistribution")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.Id))
	if err != nil {
		return nil, err
	}
	if err := d.match(in.IfMatch); err != nil {
		return nil, err
	}
	if awssdk.ToString(in.DistributionConfig.CallerReference) != awssdk.ToString(d.d.DistributionConfig.CallerReference) {
		return nil, &cftypes.IllegalUpdate{Message: awssdk.String("The update contains modifications that are not allowed.")}
	}
	if err := s.aliasTaken(d.id(), in.DistributionConfig); err != nil {
		return nil, err
	}
	for _, o := range in.DistributionConfig.Origins.Items {
		// An origin access control signs the requests to some hosts only.
		if awssdk.ToString(o.OriginAccessControlId) != "" && o.S3OriginConfig == nil && !strings.HasSuffix(*o.DomainName, ".on.aws") {
			return nil, &cftypes.InvalidDomainNameForOriginAccessControl{Message: awssdk.String("An origin access control is associated with an origin whose domain name is not supported.")}
		}
	}
	d.d.DistributionConfig = copyConfig(in.DistributionConfig)
	d.changed(s.deployReads)
	return &cloudfront.UpdateDistributionOutput{Distribution: d.copy(), ETag: awssdk.String(d.etag())}, nil
}

func (f *fakeCF) ListDistributionTenants(_ context.Context, in *cloudfront.ListDistributionTenantsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListDistributionTenantsOutput, error) {
	s, done, err := f.enter("ListDistributionTenants")
	defer done()
	if err != nil {
		return nil, err
	}
	var all []cftypes.DistributionTenantSummary
	for _, n := range s.tenants[awssdk.ToString(in.AssociationFilter.DistributionId)] {
		all = append(all, cftypes.DistributionTenantSummary{Name: awssdk.String(n), DistributionId: in.AssociationFilter.DistributionId})
	}
	return pageOf(all, in.Marker, s.pageSize, func(items []cftypes.DistributionTenantSummary, next *string) *cloudfront.ListDistributionTenantsOutput {
		return &cloudfront.ListDistributionTenantsOutput{DistributionTenantList: items, NextMarker: next}
	}), nil
}

func (f *fakeCF) ListSubscriptions(_ context.Context, in *pricingplanmanager.ListSubscriptionsInput, _ ...func(*pricingplanmanager.Options)) (*pricingplanmanager.ListSubscriptionsOutput, error) {
	s, done, err := f.enter("ListSubscriptions")
	defer done()
	if err != nil {
		return nil, err
	}
	return pageOf(s.subscriptions, in.NextToken, s.pageSize, func(items []pptypes.SubscriptionSummary, next *string) *pricingplanmanager.ListSubscriptionsOutput {
		return &pricingplanmanager.ListSubscriptionsOutput{SubscriptionSummaries: items, NextToken: next}
	}), nil
}

// DeleteDistribution refuses a distribution that is enabled or still being
// deployed (the steps CloudFront documents: disable, wait for Deployed,
// delete with the new ETag).
func (f *fakeCF) DeleteDistribution(_ context.Context, in *cloudfront.DeleteDistributionInput, _ ...func(*cloudfront.Options)) (*cloudfront.DeleteDistributionOutput, error) {
	s, done, err := f.enter("DeleteDistribution")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.Id))
	if err != nil {
		return nil, err
	}
	if err := d.match(in.IfMatch); err != nil {
		return nil, err
	}
	if awssdk.ToBool(d.d.DistributionConfig.Enabled) || awssdk.ToString(d.d.Status) != "Deployed" {
		return nil, &cftypes.DistributionNotDisabled{Message: awssdk.String("The distribution you are trying to delete has not been disabled.")}
	}
	s.dists = slices.DeleteFunc(s.dists, func(o *fakeDist) bool { return o == d })
	return &cloudfront.DeleteDistributionOutput{}, nil
}

func (f *fakeCF) ListCachePolicies(_ context.Context, in *cloudfront.ListCachePoliciesInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListCachePoliciesOutput, error) {
	s, done, err := f.enter("ListCachePolicies")
	defer done()
	if err != nil {
		return nil, err
	}
	var all []cftypes.CachePolicySummary
	for _, p := range s.cachePolicies {
		if in.Type == "" || in.Type == p.Type {
			all = append(all, p)
		}
	}
	return pageOf(all, in.Marker, s.pageSize, func(items []cftypes.CachePolicySummary, next *string) *cloudfront.ListCachePoliciesOutput {
		return &cloudfront.ListCachePoliciesOutput{CachePolicyList: &cftypes.CachePolicyList{Items: items, NextMarker: next}}
	}), nil
}

func (f *fakeCF) ListOriginRequestPolicies(_ context.Context, in *cloudfront.ListOriginRequestPoliciesInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListOriginRequestPoliciesOutput, error) {
	s, done, err := f.enter("ListOriginRequestPolicies")
	defer done()
	if err != nil {
		return nil, err
	}
	var all []cftypes.OriginRequestPolicySummary
	for _, p := range s.originPolicies {
		if in.Type == "" || in.Type == p.Type {
			all = append(all, p)
		}
	}
	return pageOf(all, in.Marker, s.pageSize, func(items []cftypes.OriginRequestPolicySummary, next *string) *cloudfront.ListOriginRequestPoliciesOutput {
		return &cloudfront.ListOriginRequestPoliciesOutput{OriginRequestPolicyList: &cftypes.OriginRequestPolicyList{Items: items, NextMarker: next}}
	}), nil
}

func (f *fakeCF) ListOriginAccessControls(_ context.Context, in *cloudfront.ListOriginAccessControlsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListOriginAccessControlsOutput, error) {
	s, done, err := f.enter("ListOriginAccessControls")
	defer done()
	if err != nil {
		return nil, err
	}
	return pageOf(s.oacs, in.Marker, s.pageSize, func(items []cftypes.OriginAccessControlSummary, next *string) *cloudfront.ListOriginAccessControlsOutput {
		return &cloudfront.ListOriginAccessControlsOutput{OriginAccessControlList: &cftypes.OriginAccessControlList{Items: items, NextMarker: next, IsTruncated: awssdk.Bool(next != nil)}}
	}), nil
}

func (f *fakeCF) CreateOriginAccessControl(_ context.Context, in *cloudfront.CreateOriginAccessControlInput, _ ...func(*cloudfront.Options)) (*cloudfront.CreateOriginAccessControlOutput, error) {
	s, done, err := f.enter("CreateOriginAccessControl")
	defer done()
	if err != nil {
		return nil, err
	}
	c := in.OriginAccessControlConfig
	for _, o := range s.oacs {
		if awssdk.ToString(o.Name) == awssdk.ToString(c.Name) {
			return nil, &cftypes.OriginAccessControlAlreadyExists{Message: awssdk.String("An origin access control with the same name already exists.")}
		}
	}
	s.serial++
	id := awssdk.String(fmt.Sprintf("OAC%d", s.serial))
	s.oacs = append(s.oacs, cftypes.OriginAccessControlSummary{Id: id, Name: c.Name, Description: c.Description,
		OriginAccessControlOriginType: c.OriginAccessControlOriginType, SigningBehavior: c.SigningBehavior, SigningProtocol: c.SigningProtocol})
	return &cloudfront.CreateOriginAccessControlOutput{OriginAccessControl: &cftypes.OriginAccessControl{Id: id, OriginAccessControlConfig: c}}, nil
}

func (f *fakeCF) ListInvalidations(_ context.Context, in *cloudfront.ListInvalidationsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListInvalidationsOutput, error) {
	s, done, err := f.enter("ListInvalidations")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.DistributionId))
	if err != nil {
		return nil, err
	}
	var all []cftypes.InvalidationSummary
	for _, i := range d.invalidations {
		all = append(all, cftypes.InvalidationSummary{Id: i.inv.Id, Status: i.inv.Status, CreateTime: i.inv.CreateTime})
	}
	return pageOf(all, in.Marker, s.pageSize, func(items []cftypes.InvalidationSummary, next *string) *cloudfront.ListInvalidationsOutput {
		return &cloudfront.ListInvalidationsOutput{InvalidationList: &cftypes.InvalidationList{Items: items, NextMarker: next, IsTruncated: awssdk.Bool(next != nil)}}
	}), nil
}

func (f *fakeCF) GetInvalidation(_ context.Context, in *cloudfront.GetInvalidationInput, _ ...func(*cloudfront.Options)) (*cloudfront.GetInvalidationOutput, error) {
	s, done, err := f.enter("GetInvalidation")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.DistributionId))
	if err != nil {
		return nil, err
	}
	for _, i := range d.invalidations {
		if awssdk.ToString(i.inv.Id) != awssdk.ToString(in.Id) {
			continue
		}
		if i.pending > 0 {
			i.pending--
		} else {
			i.inv.Status = awssdk.String("Completed")
		}
		out := i.inv
		return &cloudfront.GetInvalidationOutput{Invalidation: &out}, nil
	}
	return nil, &cftypes.NoSuchInvalidation{Message: awssdk.String("The specified invalidation does not exist.")}
}

func (f *fakeCF) CreateInvalidation(_ context.Context, in *cloudfront.CreateInvalidationInput, _ ...func(*cloudfront.Options)) (*cloudfront.CreateInvalidationOutput, error) {
	s, done, err := f.enter("CreateInvalidation")
	defer done()
	if err != nil {
		return nil, err
	}
	d, err := s.dist(awssdk.ToString(in.DistributionId))
	if err != nil {
		return nil, err
	}
	// The same reference with the same paths answers the first one.
	for _, i := range d.invalidations {
		if awssdk.ToString(i.inv.InvalidationBatch.CallerReference) != awssdk.ToString(in.InvalidationBatch.CallerReference) {
			continue
		}
		if !slices.Equal(i.inv.InvalidationBatch.Paths.Items, in.InvalidationBatch.Paths.Items) {
			return nil, &fakeAPIError{"InvalidationBatchAlreadyExists", "Your request contains a caller reference that was used for a previous invalidation batch for the same distribution."}
		}
		out := i.inv
		return &cloudfront.CreateInvalidationOutput{Invalidation: &out}, nil
	}
	s.serial++
	d.addInvalidation(fmt.Sprintf("INEW%d", s.serial), s.deployReads, in.InvalidationBatch.Paths.Items...)
	i := d.invalidations[0]
	i.inv.InvalidationBatch = in.InvalidationBatch
	out := i.inv
	return &cloudfront.CreateInvalidationOutput{Invalidation: &out}, nil
}
