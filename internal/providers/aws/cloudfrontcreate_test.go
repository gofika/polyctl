package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

const testBucketHost = "static-example.s3.us-east-1.amazonaws.com"

// newDistCreateHarness has the managed policies and a certificate of
// example.com and *.example.com.
func newDistCreateHarness(t *testing.T, flags app.Flags) (*awsHarness, *fakeClock, *fakeCert) {
	t.Helper()
	h, clk := newCFHarness(t, flags)
	h.cf().seedPolicies()
	return h, clk, h.addCert(&fakeCert{region: cfCertRegion, domain: "example.com", names: []string{"example.com", "*.example.com"}, status: acmIssued, typ: acmAmazonIssued, keyAlg: "EC_secp384r1"})
}

func (h *awsHarness) createDist(args ...string) error {
	return h.run(append([]string{"cloudfront", "distribution", "create"}, args...)...)
}

// distOut is the JSON output of a create.
func (h *awsHarness) distOut(t *testing.T) distReport {
	t.Helper()
	var rep distReport
	if err := json.Unmarshal(h.stdout.Bytes(), &rep); err != nil {
		t.Fatalf("%v: %s", err, h.stdout)
	}
	return rep
}

func TestDistributionCreateCustomOrigin(t *testing.T) {
	h, clk, cert := newDistCreateHarness(t, app.Flags{})
	h.cf().deployReads = 2
	if err := h.createDist("--origin", "Origin.example.com", "--alias", "www.example.com", "--alias", "*.example.com", "--tag", "team=web", "--comment", "site"); err != nil {
		t.Fatal(err)
	}
	rep := h.distOut(t)
	if len(rep.Changes) != 2 || rep.Changes[0].Action != platform.Created || rep.Changes[0].ID != "ENEW1" || rep.Changes[1].Action != platform.Updated || len(clk.slept) == 0 {
		t.Errorf("changes = %+v, slept %v", rep.Changes, clk.slept)
	}
	if rep.Distribution == nil || rep.Distribution.ID != "ENEW1" || rep.Distribution.Status != cfDeployed || rep.BucketPolicy != nil {
		t.Errorf("distribution = %+v", rep.Distribution)
	}
	if want := []string{"polyctl dns ensure www.example.com www.example.com CNAME denew1.cloudfront.net", "polyctl dns ensure example.com '*.example.com' CNAME denew1.cloudfront.net"}; !slices.Equal(rep.DNS, want) {
		t.Errorf("dns = %q", rep.DNS)
	}
	for _, c := range rep.DNS {
		if !strings.Contains(h.stderr.String(), c) {
			t.Errorf("stderr lacks %q", c)
		}
	}
	cfg := h.cf().dists[0].d.DistributionConfig
	o, b, v := cfg.Origins.Items[0], cfg.DefaultCacheBehavior, cfg.ViewerCertificate
	if *o.DomainName != "origin.example.com" || o.CustomOriginConfig.OriginProtocolPolicy != cftypes.OriginProtocolPolicyHttpsOnly || o.S3OriginConfig != nil {
		t.Errorf("origin = %+v", o)
	}
	if *b.CachePolicyId != "cp-disabled" || *b.OriginRequestPolicyId != "orp-all" || b.ViewerProtocolPolicy != cftypes.ViewerProtocolPolicyRedirectToHttps || *b.AllowedMethods.Quantity != 7 || *b.TargetOriginId != *o.Id {
		t.Errorf("behavior = %+v", b)
	}
	if awssdk.ToString(v.ACMCertificateArn) != cert.arn || v.SSLSupportMethod != cftypes.SSLSupportMethodSniOnly || v.MinimumProtocolVersion != cfDefaultMinTLS || awssdk.ToBool(v.CloudFrontDefaultCertificate) {
		t.Errorf("certificate = %+v", v)
	}
	if !*cfg.Enabled || *cfg.Comment != "site" || *cfg.Aliases.Quantity != 2 || cfg.PriceClass != cftypes.PriceClassPriceClassAll {
		t.Errorf("config = %+v", cfg)
	}
	if tags := h.cf().tags["ENEW1"]; !maps.Equal(tags, map[string]string{"team": "web", "polyctl:managed": "true"}) {
		t.Errorf("tags = %v", tags)
	}
	if len(h.distRows("lab")) != 1 {
		t.Error("the inventory lacks it")
	}
}

func TestDistributionCreateDefaultsByOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, cache, send, protocol string
		methods                       int
	}{
		{"b.s3-website-us-east-1.amazonaws.com", "cp-optimized", "", "http-only", 3},
		{"abc.execute-api.us-east-1.amazonaws.com", "cp-disabled", "orp-nohost", "https-only", 7},
		{"abc.lambda-url.us-east-1.on.aws", "cp-disabled", "orp-nohost", "https-only", 7},
	} {
		h, _, _ := newDistCreateHarness(t, app.Flags{})
		if err := h.createDist("--origin", c.origin, "--disabled"); err != nil {
			t.Fatal(err)
		}
		cfg := h.cf().dists[0].d.DistributionConfig
		b, o := cfg.DefaultCacheBehavior, cfg.Origins.Items[0]
		if awssdk.ToString(b.CachePolicyId) != c.cache || awssdk.ToString(b.OriginRequestPolicyId) != c.send || len(b.AllowedMethods.Items) != c.methods || string(o.CustomOriginConfig.OriginProtocolPolicy) != c.protocol {
			t.Errorf("%s = %+v, %+v", c.origin, b, o.CustomOriginConfig)
		}
		if *cfg.Enabled || !*cfg.ViewerCertificate.CloudFrontDefaultCertificate {
			t.Errorf("%s: enabled, or with a certificate", c.origin)
		}
	}
	// Every flag.
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	if err := h.createDist("--origin", "o.example.com", "--alias", "a.example.com", "--cache-policy", "Managed-CachingOptimized", "--origin-request-policy", "none", "--origin-protocol", "match-viewer",
		"--origin-path", "app/", "--viewer-protocol", "https-only", "--price-class", "100", "--default-root-object", "/index.html", "--min-tls", "TLSv1.2_2019"); err != nil {
		t.Fatal(err)
	}
	cfg := h.cf().dists[0].d.DistributionConfig
	b, o := cfg.DefaultCacheBehavior, cfg.Origins.Items[0]
	if *b.CachePolicyId != "cp-optimized" || b.OriginRequestPolicyId != nil || o.CustomOriginConfig.OriginProtocolPolicy != "match-viewer" || *o.OriginPath != "/app" || b.ViewerProtocolPolicy != "https-only" ||
		cfg.PriceClass != "PriceClass_100" || *cfg.DefaultRootObject != "index.html" || cfg.ViewerCertificate.MinimumProtocolVersion != "TLSv1.2_2019" {
		t.Errorf("config = %+v %+v %+v", cfg, b, o)
	}
}

func TestDistributionCreateS3(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{DryRun: true})
	args := []string{"--origin", testBucketHost, "--default-root-object", "index.html"}
	if err := h.createDist(args...); err != nil {
		t.Fatal(err)
	}
	dry := changesOf(h.report())
	if len(h.cf().writes()) > 0 || len(dry) != 3 || !strings.HasPrefix(dry[0], "origin-access-control/polyctl-static-example-oac would_create") || !strings.HasPrefix(dry[1], "distribution/"+testBucketHost+" would_create") {
		t.Errorf("dry run = %q, writes %v", dry, h.cf().writes())
	}
	h.rt.Flags.DryRun = false
	if err := h.createDist(args...); err != nil {
		t.Fatal(err)
	}
	rep := h.distOut(t)
	if len(rep.Changes) != len(dry) {
		t.Errorf("changes = %+v, the dry run had %q", rep.Changes, dry)
	}
	o := h.cf().dists[0].d.DistributionConfig.Origins.Items[0]
	if *o.OriginAccessControlId != *h.cf().oacs[0].Id || o.S3OriginConfig == nil || o.CustomOriginConfig != nil {
		t.Errorf("origin = %+v", o)
	}
	st := rep.BucketPolicy
	if st == nil || st.Resource != "arn:aws:s3:::static-example/*" || st.Condition["StringEquals"]["AWS:SourceArn"] != awssdk.ToString(h.cf().dists[0].d.ARN) {
		t.Errorf("statement = %+v", st)
	}
	if !strings.Contains(h.stderr.String(), `"Action": "s3:GetObject"`) {
		t.Errorf("stderr = %s", h.stderr)
	}
	// Another distribution of the bucket shares the access control, and one
	// made between the look and the create is used too.
	if err := h.createDist("--origin", testBucketHost, "--alias", "static.example.com"); err != nil || len(h.cf().oacs) != 1 || *h.cf().dists[1].d.DistributionConfig.Origins.Items[0].OriginAccessControlId != *h.cf().oacs[0].Id {
		t.Errorf("second = %v, %d access controls", err, len(h.cf().oacs))
	}
	oac := h.cf().oacs[0]
	h.cf().oacs = nil
	h.cf().before = map[string]func(){"CreateOriginAccessControl": func() { h.cf().oacs = []cftypes.OriginAccessControlSummary{oac} }}
	if err := h.createDist("--origin", testBucketHost, "--alias", "b.example.com"); err != nil || *h.cf().dists[2].d.DistributionConfig.Origins.Items[0].OriginAccessControlId != *oac.Id {
		t.Errorf("race = %v", err)
	}
	h.cf().oacs[0].SigningBehavior = cftypes.OriginAccessControlSigningBehaviorsNever
	if err := h.createDist("--origin", testBucketHost, "--alias", "c.example.com"); err == nil || !strings.Contains(err.Error(), "does not always sign") {
		t.Errorf("wrong access control = %v", err)
	}
}

// addOriginLB adds a load balancer that listens on ports.
func (h *awsHarness) addOriginLB(name, scheme string, ports ...int32) {
	e := h.elb()
	e.init()
	arn := "arn:aws:elasticloadbalancing:ap-east-1:" + fakeAccountID + ":loadbalancer/app/" + name + "/1"
	e.lbs["ap-east-1"] = append(e.lbs["ap-east-1"], &fakeLB{attrs: map[string]string{}, lb: elbtypes.LoadBalancer{LoadBalancerArn: &arn, LoadBalancerName: &name, Type: "application",
		Scheme: elbtypes.LoadBalancerSchemeEnum(scheme), DNSName: awssdk.String(name + ".ap-east-1.elb.amazonaws.com"), State: &elbtypes.LoadBalancerState{Code: "active"}}})
	for _, port := range ports {
		e.listeners["ap-east-1"] = append(e.listeners["ap-east-1"], elbtypes.Listener{ListenerArn: awssdk.String(fmt.Sprintf("%s/l%d", arn, port)), LoadBalancerArn: &arn, Port: &port, Protocol: "HTTP"})
	}
}

func TestDistributionCreateLoadBalancer(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	h.addOriginLB("site-lb", "internet-facing", 443)
	h.addOriginLB("plain-lb", "internet-facing", 80)
	h.addOriginLB("inner-lb", "internal", 443)
	for name, want := range map[string]cftypes.OriginProtocolPolicy{"site-lb": "https-only", "plain-lb": "http-only"} {
		h.cf().dists = nil
		if err := h.createDist("--origin", name); err != nil {
			t.Fatal(err)
		}
		o := h.cf().dists[0].d.DistributionConfig.Origins.Items[0]
		if *o.DomainName != name+".ap-east-1.elb.amazonaws.com" || o.CustomOriginConfig.OriginProtocolPolicy != want {
			t.Errorf("%s = %+v", name, o)
		}
	}
	n := len(h.cf().writes())
	if err := h.createDist("--origin", "inner-lb"); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("internal = %v", err)
	}
	if err := h.createDist("--origin", "no-such-lb"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if len(h.cf().writes()) != n {
		t.Error("something was written")
	}
}

// The same command finds what the first run made, whatever became of the
// answer.
func TestDistributionCreateAgain(t *testing.T) {
	for _, args := range [][]string{{"--origin", "o.example.com"}, {"--origin", "o.example.com", "--alias", "www.example.com", "--price-class", "200"}} {
		h, _, _ := newDistCreateHarness(t, app.Flags{})
		h.cf().deployReads = 1000
		err := h.createDist(append(args, "--timeout", "1m")...)
		if _, ok := errors.AsType[*platform.WaitTimeoutError](err); !ok {
			t.Fatalf("timeout = %v", err)
		}
		if rep := h.distOut(t); rep.Distribution == nil || rep.Changes[0].Action != platform.Created || rep.Changes[1].Action != platform.Failed {
			t.Errorf("timeout report = %+v", rep)
		}
		h.cf().dists[0].pending = 1
		h.cf().deployReads = 0
		if err := h.createDist(args...); err != nil {
			t.Fatal(err)
		}
		if rep := h.distOut(t); len(h.cf().dists) != 1 || rep.Changes[0].Action != platform.Unchanged || rep.Changes[0].ID != "ENEW1" || h.cf().count("CreateDistributionWithTags") != 1 {
			t.Errorf("again = %+v", rep.Changes)
		}
		if err := h.createDist(args...); err != nil || slices.ContainsFunc(h.report().Changes, func(c platform.Change) bool { return c.Action != platform.Unchanged }) {
			t.Errorf("third = %v, %+v", err, h.report().Changes)
		}
	}

	// Other settings are not changed behind one's back.
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	for _, args := range [][]string{{"--origin", "o.example.com"}, {"--origin", "site-lb.example.com", "--price-class", "100"}} {
		if err := h.createDist(append(args, "--alias", "www.example.com")...); err == nil || !strings.Contains(err.Error(), "distribution update E1") {
			t.Errorf("%v = %v", args, err)
		}
	}
	if len(h.cf().writes()) > 0 {
		t.Errorf("writes = %v", h.cf().writes())
	}
}

// A repeated create never makes a second distribution because the first
// one was changed in between: it is found by its caller reference.
func TestDistributionCreateAgainAfterAChange(t *testing.T) {
	host := func(c *cftypes.DistributionConfig) { c.Origins.Items[0].DomainName = awssdk.String("new.example.com") }
	alias := func(names ...string) func(c *cftypes.DistributionConfig) {
		return func(c *cftypes.DistributionConfig) {
			c.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(int32(len(names))), Items: names}
		}
	}
	for _, tc := range []struct {
		what   string
		args   []string
		change func(c *cftypes.DistributionConfig)
		refuse string // "" when it is the one asked for
	}{
		{"an alias since", nil, alias("www.example.com"), ""},
		{"another origin since", nil, host, "another origin"},
		{"its alias gone", []string{"--alias", "www.example.com"}, alias(), "aliases is"},
		{"another alias and origin", []string{"--alias", "www.example.com"}, func(c *cftypes.DistributionConfig) { alias("b.example.com")(c); host(c) }, "another origin"},
	} {
		h, _, _ := newDistCreateHarness(t, app.Flags{})
		h.ec2.addDist(fakeAccountID, "EOTHER", "other.example.com")
		args := append([]string{"--origin", "o.example.com", "--no-wait"}, tc.args...)
		if err := h.createDist(args...); err != nil {
			t.Fatalf("%s: %v", tc.what, err)
		}
		made := h.cf().dists[len(h.cf().dists)-1]
		tc.change(made.d.DistributionConfig)
		n := len(h.cf().dists)
		// A dry run says what the run does.
		for _, dry := range []bool{true, false} {
			h.rt.Flags.DryRun = dry
			err := h.createDist(args...)
			switch {
			case len(h.cf().dists) != n:
				t.Errorf("%s, dry run %t: %d distributions, %v", tc.what, dry, len(h.cf().dists), err)
			case tc.refuse == "" && (err != nil || h.distOut(t).Changes[0].Action != platform.Unchanged):
				t.Errorf("%s, dry run %t: %v\n%s", tc.what, dry, err, h.stdout)
			case tc.refuse != "" && (err == nil || !strings.Contains(err.Error(), tc.refuse) || !strings.Contains(err.Error(), "distribution update "+made.id()) || !strings.Contains(err.Error(), "--comment")):
				t.Errorf("%s, dry run %t: %v", tc.what, dry, err)
			}
		}
	}
}

func TestDistributionCreateReferenceKnown(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	// The reference belongs to one that has been deleted.
	h.cf().errOnce = map[string][]error{"CreateDistributionWithTags": {&cftypes.DistributionAlreadyExists{}}}
	if err := h.createDist("--origin", "o.example.com"); err != nil || len(h.cf().dists) != 1 {
		t.Fatalf("deleted one = %v", err)
	}
	// Run again, it finds the one it made under another reference.
	if err := h.createDist("--origin", "o.example.com"); err != nil || len(h.cf().dists) != 1 || h.distOut(t).Changes[0].Action != platform.Unchanged {
		t.Errorf("again after a deleted one = %v, %d distributions", err, len(h.cf().dists))
	}
	// The first attempt made it and its answer was lost: the retry of the
	// SDK hears that it exists.
	h.cf().dists = nil
	var token string
	if err := h.createDist("--origin", "o.example.com"); err != nil {
		t.Fatal(err)
	}
	token = *h.cf().dists[0].d.DistributionConfig.CallerReference
	h.cf().dists = nil
	h.cf().before = map[string]func(){"CreateDistributionWithTags": func() {
		d := testDist(fakeAccountID, "EFIRST")
		c := d.d.DistributionConfig
		c.CallerReference = &token
		c.Origins.Items[0].DomainName = awssdk.String("o.example.com")
		h.cf().dists = []*fakeDist{d}
	}}
	if err := h.createDist("--origin", "o.example.com"); err != nil || len(h.cf().dists) != 1 || h.distOut(t).Distribution.ID != "EFIRST" {
		t.Errorf("lost answer = %v\n%s", err, h.stdout)
	}
	// An alias that another account has.
	h.cf().before = nil
	h.cf().errOnce = map[string][]error{"CreateDistributionWithTags": {&cftypes.CNAMEAlreadyExists{Message: awssdk.String("taken")}}}
	if err := h.createDist("--origin", "o.example.com", "--alias", "www.example.com"); err == nil || !strings.Contains(err.Error(), "another") {
		t.Errorf("taken = %v", err)
	}
}

func TestDistributionCreateRefused(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	for _, args := range [][]string{
		{}, {"--origin", ""}, {"--origin", "o.example.com", "--min-tls", "TLSv1.2_2021"}, {"--origin", "o.example.com", "--price-class", "300"},
		{"--origin", testBucketHost, "--origin-protocol", "http-only"}, {"--origin", "o.example.com", "--tag", "x"},
		{"--origin", "o.example.com", "--certificate", "arn:aws:acm:eu-west-1:" + fakeAccountID + ":certificate/1"}, {"--origin", "o.example.com", "--comment", strings.Repeat("x", 129)},
	} {
		if err := h.createDist(args...); !isUsage(err) {
			t.Errorf("%v = %v", args, err)
		}
	}
	if err := h.createDist("--origin", "o.example.com", "--cache-policy", "nope"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("policy = %v", err)
	}
	if err := h.createDist("--origin", "o.example.com", "--alias", "www.example.net"); err == nil || !strings.Contains(err.Error(), "polyctl aws acm certificate request www.example.net --region us-east-1") {
		t.Errorf("no certificate = %v", err)
	}
	h.rt.Flags.Offline = true
	if err := h.createDist("--origin", "o.example.com"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline = %v", err)
	}
	if len(h.cf().writes()) > 0 {
		t.Errorf("writes = %v", h.cf().writes())
	}
}

func TestDistributionCreateAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	useFakeCFClock(t)
	h.cf().seedPolicies()
	h.prod.cf.seedPolicies()
	err := h.createDist("--origin", "o.example.com")
	if _, ok := errors.AsType[*app.AmbiguousError](err); !ok || len(h.cf().writes())+len(h.prod.cf.writes()) > 0 {
		t.Fatalf("two accounts = %v", err)
	}
	// The ARN of a certificate says which.
	arn := "arn:aws:acm:us-east-1:" + acctProd + ":certificate/11111111-2222-3333-4444-555555555555"
	h.prod.acm.certs = append(h.prod.acm.certs, &fakeCert{arn: arn, region: cfCertRegion, domain: "www.example.com", status: acmIssued, keyAlg: "RSA_2048"})
	if err := h.createDist("--origin", "o.example.com", "--alias", "www.example.com", "--certificate", arn); err != nil || len(h.prod.cf.dists) != 1 || len(h.cf().dists) != 0 {
		t.Errorf("by ARN = %v", err)
	}
	if rep := h.report(); rep.Target.Account != acctProd {
		t.Errorf("target = %+v", rep.Target)
	}
}

func TestDistributionCreateProfiles(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	h.addProfile(t)
	err := h.createDist("--origin", "o.example.com")
	if _, ok := errors.AsType[*app.AmbiguousError](err); !ok || len(h.cf().writes()) > 0 {
		t.Errorf("two profiles = %v", err)
	}
}

// The login of the load balancer of --origin is not the one the distribution
// is created in, whether the inventory knows the load balancer or not.
func TestDistributionCreateProfileOfTheOrigin(t *testing.T) {
	for _, cached := range []bool{false, true} {
		h, _, _ := newDistCreateHarness(t, app.Flags{})
		h.addOriginLB("site-lb", "internet-facing", 443)
		if cached {
			if err := h.run("elbv2", "load-balancer", "list"); err != nil {
				t.Fatal(err)
			}
		}
		h.addProfile(t)
		// Only lab is known to reach the account of the load balancer: the
		// other login cannot be asked.
		if err := creds.NewFile(h.dir).Delete(creds.Key("prod", string(platform.AWS))); err != nil {
			t.Fatal(err)
		}
		err := h.createDist("--origin", "arn:aws:elasticloadbalancing:ap-east-1:"+fakeAccountID+":loadbalancer/app/site-lb/1")
		if amb, ok := errors.AsType[*app.AmbiguousError](err); !ok || amb.What != "profile for aws" || len(h.cf().writes()) > 0 {
			t.Errorf("cached %t = %v", cached, err)
		}
	}
}

func TestDistributionCreateInteractive(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{NonInteractiveSet: true})
	h.rt.Picker = prompttest.New(t, prompttest.Label("Another host"), "not a host", "o.example.com")
	if err := h.createDist("--no-wait"); err != nil {
		t.Fatal(err)
	}
	if len(h.cf().dists) != 1 || *h.cf().dists[0].d.DistributionConfig.Origins.Items[0].DomainName != "o.example.com" {
		t.Errorf("dists = %+v", h.cf().dists)
	}
}

// The load balancer chosen as the origin does not say in which login the
// distribution is created: with several, that is asked.
func TestDistributionCreateInteractiveAsksForTheProfile(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{NonInteractiveSet: true})
	h.addOriginLB("site-lb", "internet-facing", 443)
	h.addProfile(t)
	p := prompttest.New(t, prompttest.Label("A load balancer"), prompttest.Label("aws/lab"), "prod")
	h.rt.Picker = p
	if err := h.createDist("--no-wait"); err != nil {
		t.Fatal(err)
	}
	if rep := h.distOut(t); rep.Target.Profile != "prod" || rep.Distribution == nil || len(h.cf().dists) != 1 {
		t.Errorf("report = %+v", rep)
	}
}

// At the apex of a zone no CNAME is possible on most platforms.
func TestAliasDNSAtTheApex(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	db, err := h.rt.DB()
	if err != nil {
		t.Fatal(err)
	}
	for zone, id := range map[string]platform.ID{"example.com": platform.AWS, "example.net": platform.Cloudflare, "example.org": platform.GCP} {
		if err := db.Upsert(context.Background(), inventory.Set{Platform: id, Profile: "lab", Type: platform.ResZone}, platform.Resource{Type: platform.ResZone, ID: zone, Name: zone, Domain: zone, Data: map[string]string{}}, 0); err != nil {
			t.Fatal(err)
		}
	}
	commands, notes := aliasDNS(context.Background(), h.rt, distribution{Domain: "d1.cloudfront.net", Aliases: []string{"example.com", "example.net", "www.example.org"}})
	if want := []string{"polyctl dns ensure example.net example.net CNAME d1.cloudfront.net", "polyctl dns ensure www.example.org www.example.org CNAME d1.cloudfront.net"}; !slices.Equal(commands, want) {
		t.Errorf("commands = %q", commands)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "Route 53") {
		t.Errorf("notes = %q", notes)
	}
}

// The IAM actions of CreateDistributionWithTags have other names.
func TestDistributionCreateDenied(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	h.cf().errs = map[string]error{"CreateDistributionWithTags": &fakeAPIError{"AccessDenied", "no"}}
	if err := h.createDist("--origin", "o.example.com"); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "IAM actions cloudfront:CreateDistribution and cloudfront:TagResource)") {
		t.Errorf("denied = %v", err)
	}
}

// The tags of a repeated create reach the distribution the first one made.
func TestDistributionCreateAgainWithTags(t *testing.T) {
	h, _, _ := newDistCreateHarness(t, app.Flags{})
	args := []string{"--origin", "o.example.com", "--alias", "www.example.com", "--tag", "env=prod"}
	if err := h.createDist(args...); err != nil {
		t.Fatal(err)
	}
	const name = "distribution/www.example.com"
	args = append(args, "--tag", "team=x")
	h.rt.Flags.DryRun = true
	if err := h.createDist(args...); err != nil || len(h.cf().writes()) != 1 {
		t.Fatalf("dry run = %v, writes %v", err, h.cf().writes())
	}
	if got := changesOf(h.report()); !slices.Contains(got, name+"/tags would_update set team=x") {
		t.Errorf("dry run = %q", got)
	}
	h.rt.Flags.DryRun = false
	for _, want := range []string{name + "/tags updated set team=x", name + "/tags unchanged env=prod, team=x"} {
		if err := h.createDist(args...); err != nil {
			t.Fatal(err)
		}
		if got := changesOf(h.report()); !slices.Contains(got, want) {
			t.Errorf("changes = %q, want %q", got, want)
		}
	}
	if tags := h.cf().tags["ENEW1"]; !maps.Equal(tags, map[string]string{"env": "prod", "team": "x", "polyctl:managed": "true"}) || h.cf().count("TagResource") != 1 {
		t.Errorf("tags = %v, calls %v", tags, h.cf().calls)
	}
}
