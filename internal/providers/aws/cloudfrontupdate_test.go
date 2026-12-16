package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// newCFHarness is an AWS harness whose CloudFront waits use a fake clock.
func newCFHarness(t *testing.T, flags app.Flags) (*awsHarness, *fakeClock) {
	t.Helper()
	h := newAWSHarness(t, flags, nil)
	return h, useFakeCFClock(t)
}

func useFakeCFClock(t *testing.T) *fakeClock {
	t.Helper()
	clk := &fakeClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	old := cfClock
	cfClock = clk
	t.Cleanup(func() { cfClock = old })
	return clk
}

// cfWrites lists the write calls to CloudFront.
func (s *fakeCFs) writes() []string {
	var out []string
	for _, c := range s.calls {
		if strings.HasPrefix(c, "Create") || strings.HasPrefix(c, "Update") || strings.HasPrefix(c, "Delete") || strings.HasPrefix(c, "Tag") {
			out = append(out, c)
		}
	}
	return out
}

// changesOf is the report as "resource action detail" lines.
func changesOf(rep platform.Report) []string {
	out := []string{}
	for _, c := range rep.Changes {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s", c.Resource, c.Action, c.Detail)))
	}
	return out
}

func wantChanges(t *testing.T, rep platform.Report, want ...string) {
	t.Helper()
	if got := changesOf(rep); !slices.Equal(got, want) {
		t.Errorf("changes =\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// fill gives every field of v, however deep, a value of its own.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), n)
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), n)
	case reflect.String:
		v.SetString(fmt.Sprintf("v%d", *n))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int32, reflect.Int64:
		v.SetInt(int64(*n))
	}
}

// flat maps the path of every leaf of a JSON value to the value.
func flat(v any) map[string]string {
	b, _ := json.Marshal(v)
	var x any
	_ = json.Unmarshal(b, &x)
	out := map[string]string{}
	var walk func(path string, x any)
	walk = func(path string, x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, v := range t {
				walk(path+"/"+k, v)
			}
		case []any:
			for i, v := range t {
				walk(fmt.Sprintf("%s/%d", path, i), v)
			}
		default:
			out[path] = fmt.Sprint(t)
		}
	}
	walk("", x)
	return out
}

// differing are the paths whose leaves differ between two values.
func differing(a, b any) []string {
	x, y := flat(a), flat(b)
	var out []string
	for k := range x {
		if x[k] != y[k] {
			out = append(out, k)
		}
	}
	for k := range y {
		if _, ok := x[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// An update sends back every field it was not asked to change, also those
// the SDK has and polyctl does not know: each field of the configuration
// has a value here.
func TestDistributionUpdateKeepsEveryOtherField(t *testing.T) {
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"--comment", "new"}, []string{"/Comment"}},
		{[]string{"--price-class", "200"}, []string{"/PriceClass"}},
		{[]string{"--default-root-object", "/index.html"}, []string{"/DefaultRootObject"}},
		{[]string{"--min-tls", "tlsv1.2_2021"}, []string{"/ViewerCertificate/MinimumProtocolVersion"}},
		{[]string{"--viewer-protocol", "https-only"}, []string{"/DefaultCacheBehavior/ViewerProtocolPolicy"}},
		{[]string{"--origin-request-policy", "AllViewer"}, []string{"/DefaultCacheBehavior/OriginRequestPolicyId"}},
		{[]string{"--origin-request-policy", "none"}, []string{"/DefaultCacheBehavior/OriginRequestPolicyId"}},
		{[]string{"--cache-policy", "cachingoptimized"}, []string{"/DefaultCacheBehavior/CachePolicyId", "/DefaultCacheBehavior/DefaultTTL", "/DefaultCacheBehavior/ForwardedValues", "/DefaultCacheBehavior/MaxTTL", "/DefaultCacheBehavior/MinTTL"}},
		{[]string{"--origin", "new.lambda-url.us-east-1.on.aws"}, []string{"/Origins/Items/0/DomainName"}},
		{[]string{"--origin-protocol", "match-viewer"}, []string{"/Origins/Items/0/CustomOriginConfig/OriginProtocolPolicy"}},
		{[]string{"--origin-path", "v2/"}, []string{"/Origins/Items/0/OriginPath"}},
		{[]string{"--remove-alias", "old.example.com"}, []string{"/Aliases"}},
	} {
		t.Run(c.args[0], func(t *testing.T) {
			h, _ := newCFHarness(t, app.Flags{})
			d := h.ec2.addDist(fakeAccountID, "E1")
			n := 0
			fill(reflect.ValueOf(d.d.DistributionConfig).Elem(), &n)
			o := &d.d.DistributionConfig.Origins.Items[0]
			o.S3OriginConfig, o.VpcOriginConfig = nil, nil
			// A custom origin that may have an origin access control.
			o.DomainName = awssdk.String("old.lambda-url.us-east-1.on.aws")
			d.d.DistributionConfig.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(2), Items: []string{"www.example.com", "old.example.com"}}
			before := copyConfig(d.d.DistributionConfig)
			if err := h.run(append([]string{"cloudfront", "distribution", "update", "E1"}, c.args...)...); err != nil {
				t.Fatal(err)
			}
			got := differing(before, h.cf().dists[0].d.DistributionConfig)
			if len(got) == 0 {
				t.Fatal("nothing changed")
			}
			for _, p := range got {
				if !slices.ContainsFunc(c.want, func(w string) bool { return p == w || strings.HasPrefix(p, w+"/") }) {
					t.Errorf("%s changed too", p)
				}
			}
			for _, w := range c.want {
				if !slices.ContainsFunc(got, func(p string) bool { return p == w || strings.HasPrefix(p, w+"/") }) {
					t.Errorf("%s did not change (%v)", w, got)
				}
			}
		})
	}
}

func TestDistributionUpdateReportAndUnchanged(t *testing.T) {
	h, clk := newCFHarness(t, app.Flags{})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 2
	if err := h.run("cloudfront", "distribution", "update", "www.example.com", "--price-class", "100", "--viewer-protocol", "redirect-to-https", "--comment", "x", "--cache-policy", "CachingOptimized", "--wait"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(),
		"distribution/www.example.com/cache-policy updated Managed-CachingDisabled -> Managed-CachingOptimized",
		"distribution/www.example.com/viewer-protocol unchanged redirect-to-https",
		"distribution/www.example.com/price-class updated PriceClass_All -> PriceClass_100",
		"distribution/www.example.com/comment updated site E1 -> x",
		"distribution/www.example.com/deployment updated InProgress -> Deployed")
	if h.cf().count("UpdateDistribution") != 1 || len(clk.slept) != 2 {
		t.Errorf("%d updates, slept %v", h.cf().count("UpdateDistribution"), clk.slept)
	}
	// The inventory has the new state.
	if d, _ := distOf(h.distRows("lab")[0]); d.Comment != "x" || d.Status != cfDeployed {
		t.Errorf("row = %+v", d)
	}
	// Again: nothing to do, nothing written.
	if err := h.run("cloudfront", "distribution", "update", "www.example.com", "--price-class", "PriceClass_100", "--comment", "x", "--add-alias", "WWW.example.com.", "--wait"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/aliases unchanged www.example.com", "distribution/www.example.com/price-class unchanged PriceClass_100",
		"distribution/www.example.com/comment unchanged x", "distribution/www.example.com/deployment unchanged Deployed")
	if h.cf().count("UpdateDistribution") != 1 {
		t.Error("an unchanged distribution was written")
	}
}

func TestDistributionUpdateDryRun(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{DryRun: true})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "assets.s3.us-east-1.amazonaws.com", "--wait"); err != nil {
		t.Fatal(err)
	}
	rep := h.report()
	if !rep.DryRun {
		t.Error("not a dry run")
	}
	wantChanges(t, rep, "origin-access-control/polyctl-assets-oac would_create signs the requests to the S3 bucket",
		"distribution/www.example.com/origin/site-lb/host would_update site-lb.example.com -> assets.s3.us-east-1.amazonaws.com",
		"distribution/www.example.com/deployment would_update InProgress -> Deployed")
	if w := h.cf().writes(); len(w) > 0 {
		t.Errorf("a dry run wrote %v", w)
	}
}

// Somebody else changes the distribution between the read and the write:
// their change stays, ours is made on top of it.
func TestDistributionUpdateConflict(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	tries := 0
	h.cf().before = map[string]func(){"UpdateDistribution": func() {
		if tries++; tries <= 2 {
			d.d.DistributionConfig.DefaultRootObject = awssdk.String(fmt.Sprintf("theirs%d.html", tries))
			d.version++
		}
	}}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--comment", "ours"); err != nil {
		t.Fatal(err)
	}
	cfg := d.d.DistributionConfig
	if awssdk.ToString(cfg.Comment) != "ours" || awssdk.ToString(cfg.DefaultRootObject) != "theirs2.html" || tries != 3 {
		t.Errorf("comment %q, root %q after %d tries", awssdk.ToString(cfg.Comment), awssdk.ToString(cfg.DefaultRootObject), tries)
	}
	if !strings.Contains(h.stderr.String(), "changed meanwhile") {
		t.Errorf("stderr = %s", h.stderr)
	}
	// Somebody who never stops: the command gives up.
	tries = -1000
	if err := h.run("cloudfront", "distribution", "update", "E1", "--comment", "again"); !platform.HasErrorCode(err, "PreconditionFailed") || tries != -1000+cfConflictRetries+1 {
		t.Errorf("endless conflict = %v after %d", err, tries+1000)
	}
	// Somebody makes the same change first: nothing is left to write.
	h.cf().before = map[string]func(){"UpdateDistribution": func() { d.d.DistributionConfig.Comment = awssdk.String("same"); d.version++ }}
	n := h.cf().count("UpdateDistribution")
	if err := h.run("cloudfront", "distribution", "update", "E1", "--comment", "same"); err != nil || h.cf().count("UpdateDistribution") != n+1 {
		t.Errorf("same change = %v, %d updates", err, h.cf().count("UpdateDistribution")-n)
	}
}

func TestDistributionUpdateAliasesAndCertificate(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	have := h.addCert(&fakeCert{region: cfCertRegion, domain: "www.example.com", status: acmIssued, keyAlg: "RSA_2048"})
	v := d.d.DistributionConfig.ViewerCertificate
	*v = cftypes.ViewerCertificate{ACMCertificateArn: &have.arn, Certificate: &have.arn, CertificateSource: cftypes.CertificateSourceAcm, CloudFrontDefaultCertificate: awssdk.Bool(false),
		SSLSupportMethod: cftypes.SSLSupportMethodVip, MinimumProtocolVersion: cftypes.MinimumProtocolVersionTLSv1}
	// No certificate covers the new alias: nothing is written.
	err := h.run("cloudfront", "distribution", "update", "E1", "--add-alias", "shop.example.com")
	if !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "certificate request www.example.com --region us-east-1 --wildcard=false --san shop.example.com") {
		t.Fatalf("no certificate = %v", err)
	}
	wild := h.addCert(&fakeCert{region: cfCertRegion, domain: "*.example.com", status: acmIssued, keyAlg: "EC_secp384r1"})
	if err := h.run("cloudfront", "distribution", "update", "E1", "--add-alias", "shop.example.com"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/aliases updated www.example.com -> www.example.com, shop.example.com",
		"distribution/www.example.com/certificate updated "+have.arn+" -> "+wild.arn)
	v = d.d.DistributionConfig.ViewerCertificate
	if awssdk.ToString(v.ACMCertificateArn) != wild.arn || v.Certificate != nil || v.CertificateSource != "" || v.SSLSupportMethod != cftypes.SSLSupportMethodVip || v.MinimumProtocolVersion != cftypes.MinimumProtocolVersionTLSv1 {
		t.Errorf("viewer certificate = %+v", v)
	}
	// The wildcard covers the next one: the certificate stays.
	if err := h.run("cloudfront", "distribution", "update", "E1", "--add-alias", "api.example.com", "--remove-alias", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/aliases updated www.example.com, shop.example.com -> shop.example.com, api.example.com")
	// An alias of another distribution.
	h.ec2.addDist(fakeAccountID, "E2", "taken.example.com")
	if err := h.run("cloudfront", "distribution", "update", "E1", "--add-alias", "taken.example.com"); !platform.HasErrorCode(err, "CNAMEAlreadyExists") || !strings.Contains(err.Error(), "--remove-alias") {
		t.Errorf("taken = %v", err)
	}
}

// A function URL is a custom origin with an origin access control: it keeps
// it for another function, and loses it for a host CloudFront cannot sign.
func TestDistributionUpdateOriginOfAFunction(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	o := &d.d.DistributionConfig.Origins.Items[0]
	o.DomainName, o.OriginAccessControlId = awssdk.String("abc.lambda-url.us-east-1.on.aws"), awssdk.String("OACFN")
	for _, tc := range []struct{ host, oac string }{{"def.lambda-url.eu-west-1.on.aws", "OACFN"}, {"o.example.com", ""}} {
		if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", tc.host); err != nil {
			t.Fatalf("%s: %v", tc.host, err)
		}
		if o := d.d.DistributionConfig.Origins.Items[0]; *o.DomainName != tc.host || awssdk.ToString(o.OriginAccessControlId) != tc.oac {
			t.Errorf("%s: access control %q, want %q", tc.host, awssdk.ToString(o.OriginAccessControlId), tc.oac)
		}
	}
}

func TestDistributionUpdateOrigins(t *testing.T) {
	two := func(t *testing.T, flags app.Flags) (*awsHarness, *fakeDist) {
		h, _ := newCFHarness(t, flags)
		d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
		os := d.d.DistributionConfig.Origins
		os.Items = append(os.Items, cftypes.Origin{Id: awssdk.String("assets"), DomainName: awssdk.String("old.s3.us-east-1.amazonaws.com"), OriginPath: awssdk.String(""),
			S3OriginConfig: &cftypes.S3OriginConfig{OriginAccessIdentity: awssdk.String("")}, OriginAccessControlId: awssdk.String("OACOLD")},
			cftypes.Origin{Id: awssdk.String("inner"), DomainName: awssdk.String("vpc"), VpcOriginConfig: &cftypes.VpcOriginConfig{VpcOriginId: awssdk.String("vo_1")}})
		os.Quantity = awssdk.Int32(3)
		return h, d
	}
	h, d := two(t, app.Flags{})
	err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "new.example.com")
	if _, ok := errors.AsType[*app.AmbiguousError](err); !ok || !strings.Contains(err.Error(), "--origin-id") || !strings.Contains(err.Error(), "assets") {
		t.Errorf("several origins = %v", err)
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "new.example.com", "--origin-id", "nope"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("unknown origin = %v", err)
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "new.example.com", "--origin-id", "inner"); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("VPC origin = %v", err)
	}
	if len(h.cf().writes()) > 0 {
		t.Errorf("writes = %v", h.cf().writes())
	}
	// Another bucket keeps the access control the origin has.
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "new.s3.us-east-1.amazonaws.com", "--origin-id", "assets"); err != nil {
		t.Fatal(err)
	}
	if o := d.d.DistributionConfig.Origins.Items[1]; awssdk.ToString(o.OriginAccessControlId) != "OACOLD" || awssdk.ToString(o.DomainName) != "new.s3.us-east-1.amazonaws.com" {
		t.Errorf("origin = %+v", o)
	}
	// A bucket origin becomes a custom one.
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "host.example.com", "--origin-id", "assets", "--origin-protocol", "http-only"); err != nil {
		t.Fatal(err)
	}
	if o := d.d.DistributionConfig.Origins.Items[1]; o.S3OriginConfig != nil || o.CustomOriginConfig == nil || o.CustomOriginConfig.OriginProtocolPolicy != cftypes.OriginProtocolPolicyHttpOnly || awssdk.ToString(o.OriginAccessControlId) != "" {
		t.Errorf("custom origin = %+v", o)
	}
	// A custom origin becomes a bucket one, with a new access control whose
	// id reaches the configuration, and the statement the bucket needs.
	d.d.DistributionConfig.DefaultCacheBehavior.OriginRequestPolicyId = awssdk.String(cfAllViewerID)
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "assets.s3.eu-west-1.amazonaws.com", "--origin-id", "site-lb"); err != nil {
		t.Fatal(err)
	}
	o := d.d.DistributionConfig.Origins.Items[0]
	if o.CustomOriginConfig != nil || o.S3OriginConfig == nil || !strings.HasPrefix(awssdk.ToString(o.OriginAccessControlId), "OAC") || len(h.cf().oacs) != 1 {
		t.Errorf("bucket origin = %+v", o)
	}
	var out distReport
	h.jsonOut(&out)
	if st := out.BucketPolicy; st == nil || st.Resource != "arn:aws:s3:::assets/*" || st.Condition["StringEquals"]["AWS:SourceArn"] != awssdk.ToString(d.d.ARN) {
		t.Errorf("statement = %+v", st)
	}
	for _, want := range []string{"AllViewer sends the Host header", "AWS:SourceArn", "bucket assets must let"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, h.stderr)
		}
	}

	// A terminal asks which origin.
	h, d = two(t, app.Flags{NonInteractiveSet: true})
	h.rt.Picker = prompttest.New(t, "site-lb")
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin-path", "x"); err != nil {
		t.Fatal(err)
	}
	if awssdk.ToString(d.d.DistributionConfig.Origins.Items[0].OriginPath) != "/x" {
		t.Error("the origin chosen was not changed")
	}
}

func TestDistributionUpdateUsage(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	for _, args := range [][]string{
		{},
		{"--origin-id", "site-lb"},
		{"--alias", "a.example.com", "--add-alias", "b.example.com"},
		{"--add-alias", "a.example.com", "--remove-alias", "a.example.com"},
		{"--add-alias", "nodot"},
		{"--origin", "https://x.example.com/"},
		{"--origin", "*.example.com"},
		{"--certificate", "arn:aws:acm:eu-west-1:123456789012:certificate/11111111-0000-0000-0000-000000000001"},
		{"--viewer-protocol", "http"},
		{"--price-class", "300"},
		{"--min-tls", "TLSv1.2_2021"},
		{"--comment", strings.Repeat("x", 129)},
		{"--cache-policy", ""},
	} {
		if err := h.run(append([]string{"cloudfront", "distribution", "update", "E1"}, args...)...); !isUsage(err) {
			t.Errorf("%v = %v", args, err)
		}
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--cache-policy", "nope"); !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "policy list --type cache") {
		t.Errorf("unknown policy = %v", err)
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", "x.accesspoint.s3-global.amazonaws.com"); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("access point = %v", err)
	}
	if w := h.cf().writes(); len(w) > 0 {
		t.Errorf("writes = %v", w)
	}
	h.rt.Flags.Offline = true
	if err := h.run("cloudfront", "distribution", "update", "E1", "--comment", "x"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline = %v", err)
	}
}

func TestDistributionUpdateInteractive(t *testing.T) {
	for _, c := range []struct {
		answers []any
		check   func(cfg *cftypes.DistributionConfig) string
		want    string
	}{
		{[]any{"price-class", "100"}, func(c *cftypes.DistributionConfig) string { return string(c.PriceClass) }, "PriceClass_100"},
		{[]any{"cache-policy", "cp-optimized"}, func(c *cftypes.DistributionConfig) string {
			return awssdk.ToString(c.DefaultCacheBehavior.CachePolicyId)
		}, "cp-optimized"},
		{[]any{"origin-request-policy", "none"}, func(c *cftypes.DistributionConfig) string {
			return awssdk.ToString(c.DefaultCacheBehavior.OriginRequestPolicyId)
		}, ""},
		{[]any{"viewer-protocol", "allow-all"}, func(c *cftypes.DistributionConfig) string { return string(c.DefaultCacheBehavior.ViewerProtocolPolicy) }, "allow-all"},
		{[]any{"comment", "hello"}, func(c *cftypes.DistributionConfig) string { return awssdk.ToString(c.Comment) }, "hello"},
		{[]any{"default-root-object", "index.html"}, func(c *cftypes.DistributionConfig) string { return awssdk.ToString(c.DefaultRootObject) }, "index.html"},
		{[]any{"origin-path", ""}, func(c *cftypes.DistributionConfig) string { return awssdk.ToString(c.Origins.Items[0].OriginPath) }, ""},
		{[]any{"origin", "host", "bad/", "new.example.com"}, func(c *cftypes.DistributionConfig) string { return awssdk.ToString(c.Origins.Items[0].DomainName) }, "new.example.com"},
		{[]any{"origin-protocol", "http-only"}, func(c *cftypes.DistributionConfig) string {
			return string(c.Origins.Items[0].CustomOriginConfig.OriginProtocolPolicy)
		}, "http-only"},
		{[]any{"remove-alias", "b.example.com"}, func(c *cftypes.DistributionConfig) string { return strings.Join(c.Aliases.Items, ",") }, "www.example.com"},
		{[]any{"add-alias", "c.example.com"}, func(c *cftypes.DistributionConfig) string { return strings.Join(c.Aliases.Items, ",") }, "www.example.com,b.example.com,c.example.com"},
		{[]any{"certificate", prompttest.Label("*.example.com")}, func(c *cftypes.DistributionConfig) string { return string(c.ViewerCertificate.MinimumProtocolVersion) }, "TLSv1.2_2021"},
	} {
		t.Run(fmt.Sprint(c.answers[0]), func(t *testing.T) {
			h, _ := newCFHarness(t, app.Flags{NonInteractiveSet: true})
			d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com", "b.example.com")
			h.addCert(&fakeCert{region: cfCertRegion, domain: "*.example.com", status: acmIssued, keyAlg: "EC_secp384r1"})
			p := prompttest.New(t, append([]any{prompttest.Label("E1")}, c.answers...)...)
			h.rt.Picker = p
			if err := h.run("cloudfront", "distribution", "update"); err != nil {
				t.Fatal(err)
			}
			if got := c.check(d.d.DistributionConfig); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			if len(p.Answers) > 0 || h.cf().count("UpdateDistribution") != 1 {
				t.Errorf("answers left %v, %d updates", p.Answers, h.cf().count("UpdateDistribution"))
			}
		})
	}
}

func TestDistributionEnableDisable(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	if err := h.run("cloudfront", "distribution", "enable", "E1"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/state unchanged enabled")
	if err := h.run("cloudfront", "distribution", "disable", "E1"); !isUsage(err) || len(h.cf().writes()) > 0 {
		t.Fatalf("disable without --yes = %v, %v", err, h.cf().writes())
	}
	h.rt.Flags.Yes = true
	h.cf().deployReads = 1
	if err := h.run("cloudfront", "distribution", "disable", "E1", "--wait"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/state updated enabled -> disabled", "distribution/www.example.com/deployment updated InProgress -> Deployed")
	if awssdk.ToBool(d.d.DistributionConfig.Enabled) {
		t.Error("still enabled")
	}
	h.rt.Flags.Yes = false
	if err := h.run("cloudfront", "distribution", "disable", "E1"); err != nil {
		t.Errorf("disabled already needs no confirmation: %v", err)
	}
	if err := h.run("cloudfront", "distribution", "enable", "E1"); err != nil || !awssdk.ToBool(d.d.DistributionConfig.Enabled) {
		t.Errorf("enable = %v", err)
	}
	h.rt.Flags.DryRun = true
	n := len(h.cf().writes())
	if err := h.run("cloudfront", "distribution", "disable", "E1"); err != nil || len(h.cf().writes()) != n {
		t.Errorf("dry run = %v", err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/state would_update enabled -> disabled")
}

func TestDistributionWaitTimeout(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 1000
	err := h.run("cloudfront", "distribution", "update", "E1", "--comment", "x", "--wait", "--timeout", "1m")
	if _, ok := errors.AsType[*platform.WaitTimeoutError](err); !ok {
		t.Fatalf("timeout = %v", err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/comment updated site E1 -> x", "distribution/www.example.com/deployment failed "+err.Error())
}

func TestCertificateChoice(t *testing.T) {
	cert := func(domain, key, typ string, names ...string) platform.Certificate {
		return platform.Certificate{Domain: domain, Names: append([]string{domain}, names...), KeyAlgorithm: key, Type: typ, Status: acmIssued}
	}
	for _, c := range []struct {
		cert  platform.Certificate
		alias string
		want  bool
	}{
		{cert("*.example.com", "", ""), "www.example.com", true},
		{cert("*.example.com", "", ""), "example.com", false},
		{cert("*.example.com", "", ""), "a.b.example.com", false},
		{cert("*.example.com", "", ""), "*.example.com", true},
		{cert("example.com", "", "", "WWW.example.com"), "www.example.com", true},
		{cert("*.example.com", "", ""), "*.b.example.com", false},
	} {
		if got := certCovers(c.cert, c.alias); got != c.want {
			t.Errorf("%v covers %s = %t", c.cert.Names, c.alias, got)
		}
	}
	h, _ := newCFHarness(t, app.Flags{})
	later := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	add := func(key, typ, region, status string, truncated bool) *fakeCert {
		return h.addCert(&fakeCert{region: region, domain: "example.com", names: []string{"example.com", "www.example.com"}, keyAlg: key, typ: typ, status: status, notAfter: &later, truncated: truncated})
	}
	d := h.ec2.addDist(fakeAccountID, "E1")
	pick := func() string {
		t.Helper()
		d.d.DistributionConfig.ViewerCertificate = &cftypes.ViewerCertificate{CloudFrontDefaultCertificate: awssdk.Bool(true)}
		d.d.DistributionConfig.Aliases = nil
		if err := h.run("cloudfront", "distribution", "update", "E1", "--add-alias", "www.example.com"); err != nil {
			t.Fatal(err)
		}
		return awssdk.ToString(d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn)
	}
	add("EC_secp384r1", acmAmazonIssued, "ap-east-1", acmIssued, false)
	add("EC_secp384r1", acmAmazonIssued, cfCertRegion, acmPendingValidation, false)
	add("EC_secp521r1", acmImported, cfCertRegion, acmIssued, false)
	p256 := add("EC_prime256v1", acmAmazonIssued, cfCertRegion, acmIssued, false)
	// The warning asks for a certificate with the names of this one.
	if got := pick(); got != p256.arn || !strings.Contains(h.stderr.String(), "2027-03-15") ||
		!strings.Contains(h.stderr.String(), "`polyctl aws acm certificate request example.com --region us-east-1 --wildcard=false --san www.example.com --key-algorithm EC_secp384r1`") {
		t.Errorf("only a P-256 one = %s\n%s", got, h.stderr)
	}
	imported := add("EC_prime256v1", acmImported, cfCertRegion, acmIssued, false)
	if got := pick(); got != imported.arn || strings.Contains(h.stderr.String(), "2027-03-15") {
		t.Errorf("imported P-256 = %s\n%s", got, h.stderr)
	}
	rsa := add("RSA_2048", acmAmazonIssued, cfCertRegion, acmIssued, true)
	if got := pick(); got != rsa.arn {
		t.Errorf("RSA = %s", got)
	}
	p384 := add("EC_secp384r1", acmAmazonIssued, cfCertRegion, acmIssued, true)
	if got := pick(); got != p384.arn {
		t.Errorf("P-384 = %s", got)
	}
	// By name the same preference; by ARN exactly that one, with the warning.
	if err := h.run("cloudfront", "distribution", "update", "E1", "--certificate", p256.arn); err != nil || !strings.Contains(h.stderr.String(), "2027-03-15") {
		t.Errorf("by ARN = %v\n%s", err, h.stderr)
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--certificate", "www.example.com"); err != nil || awssdk.ToString(d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn) != p384.arn {
		t.Errorf("by domain = %v", err)
	}
	other := h.addCert(&fakeCert{region: cfCertRegion, domain: "other.example.org", status: acmIssued})
	if err := h.run("cloudfront", "distribution", "update", "E1", "--certificate", other.arn); err == nil || !strings.Contains(err.Error(), "does not cover www.example.com") {
		t.Errorf("not covering = %v", err)
	}
	h.addCert(&fakeCert{region: cfCertRegion, domain: "new.example.net", status: acmPendingValidation})
	if err := h.run("cloudfront", "distribution", "update", "E1", "--certificate", "new.example.net"); err == nil || !strings.Contains(err.Error(), "PENDING_VALIDATION") {
		t.Errorf("pending = %v", err)
	}
	if err := h.run("cloudfront", "distribution", "update", "E1", "--certificate", "none.example.net"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
}

func TestRequestHint(t *testing.T) {
	const cmd = "polyctl aws acm certificate request "
	for _, c := range []struct{ names, want string }{
		{"www.example.com", "www.example.com --region us-east-1 --wildcard=false"},
		{"www.example.com shop.example.org", "www.example.com --region us-east-1 --wildcard=false --san shop.example.org"},
		{"example.com *.example.com", "example.com --region us-east-1 --wildcard=false --san '*.example.com'"},
		// The request of a wildcard has its parent, and refuses it as --san.
		{"*.example.com example.com a.example.org", "'*.example.com' --region us-east-1 --san a.example.org"},
	} {
		if got := requestCommand(strings.Fields(c.names)); got != cmd+c.want {
			t.Errorf("%s = %s", c.names, got)
		}
	}
}

func TestParseOrigin(t *testing.T) {
	for host, want := range map[string]string{
		"b.s3.us-east-1.amazonaws.com":            "bucket b",
		"my.dotted.b.s3.amazonaws.com":            "bucket my.dotted.b",
		"b.s3-eu-west-1.amazonaws.com":            "bucket b",
		"b.s3.dualstack.eu-west-1.amazonaws.com":  "bucket b",
		"b.s3.cn-north-1.amazonaws.com.cn":        "bucket b",
		"b.s3-website-us-east-1.amazonaws.com":    "website http-only",
		"b.s3-website.eu-central-1.amazonaws.com": "website http-only",
		"abc.execute-api.us-east-1.amazonaws.com": "own host https-only",
		"abc.lambda-url.us-east-1.on.aws":         "own host https-only",
		"lb-1.ap-east-1.elb.amazonaws.com":        "https-only",
		"Origin.Example.com.":                     "https-only",
	} {
		o, err := parseOrigin("--origin", host)
		if err != nil {
			t.Errorf("%s: %v", host, err)
			continue
		}
		got := string(o.protocol)
		switch {
		case o.bucket != "":
			got = "bucket " + o.bucket
		case o.website:
			got = "website " + got
		case o.ownHost:
			got = "own host " + got
		}
		if got != want {
			t.Errorf("%s = %q, want %q", host, got, want)
		}
	}
	if n := oacName("assets"); n != "polyctl-assets-oac" {
		t.Errorf("name = %s", n)
	}
	a, b := oacName(strings.Repeat("b", 62)+"1"), oacName(strings.Repeat("b", 62)+"2")
	if len(a) != 64 || a == b {
		t.Errorf("long names = %s (%d), %s", a, len(a), b)
	}
}

// An origin that speaks one protocol gets that one, whatever the origin
// before it spoke, and the report says so.
func TestDistributionUpdateOriginProtocol(t *testing.T) {
	const http, https, match = cftypes.OriginProtocolPolicyHttpOnly, cftypes.OriginProtocolPolicyHttpsOnly, cftypes.OriginProtocolPolicyMatchViewer
	for _, c := range []struct {
		origin, flag string
		from, want   cftypes.OriginProtocolPolicy
		port         int32
		note         bool
	}{
		{origin: "b.s3-website-us-east-1.amazonaws.com", from: https, want: http},
		{origin: "b.s3-website-us-east-1.amazonaws.com", from: match, want: http},
		{origin: "plain-lb", from: https, want: http, note: true},
		{origin: "plain-lb", from: http, want: http, note: true},
		{origin: "plain-lb", flag: "https-only", from: https, want: https},
		{origin: "tls-lb", from: http, want: https},
		{origin: "both-lb", from: match, want: match},
		{origin: "o.example.com", from: http, want: http},
		// The ports of the origin count, not the usual ones.
		{origin: "both-lb", from: https, want: http, port: 8443, note: true},
	} {
		h, _ := newCFHarness(t, app.Flags{})
		h.addOriginLB("plain-lb", "internet-facing", 80)
		h.addOriginLB("tls-lb", "internet-facing", 443)
		h.addOriginLB("both-lb", "internet-facing", 80, 443)
		d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
		o := &d.d.DistributionConfig.Origins.Items[0]
		o.CustomOriginConfig.OriginProtocolPolicy = c.from
		if c.port != 0 {
			o.CustomOriginConfig.HTTPSPort = awssdk.Int32(c.port)
		}
		args := []string{"cloudfront", "distribution", "update", "E1", "--origin", c.origin}
		if c.flag != "" {
			args = append(args, "--origin-protocol", c.flag)
		}
		if err := h.run(args...); err != nil {
			t.Fatal(err)
		}
		if got := d.d.DistributionConfig.Origins.Items[0].CustomOriginConfig.OriginProtocolPolicy; got != c.want {
			t.Errorf("%+v = %s", c, got)
		}
		row := fmt.Sprintf("distribution/www.example.com/origin/site-lb/protocol updated %s -> %s", c.from, c.want)
		if got := slices.Contains(changesOf(h.report()), row); got != (c.from != c.want) {
			t.Errorf("%+v: changes = %q", c, changesOf(h.report()))
		}
		if got := strings.Contains(h.stderr.String(), "connects to it with HTTP"); got != c.note {
			t.Errorf("%+v: stderr = %s", c, h.stderr)
		}
	}
}

// AllViewer sends the Host header of the viewer, which no S3 or API
// endpoint answers to; the behavior that uses the origin is the one named.
func TestDistributionUpdateHostHeader(t *testing.T) {
	const hint = "--origin-request-policy AllViewerExceptHostHeader"
	run := func(origin string, change func(cfg *cftypes.DistributionConfig), args ...string) string {
		t.Helper()
		h, _ := newCFHarness(t, app.Flags{})
		d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
		d.d.DistributionConfig.DefaultCacheBehavior.OriginRequestPolicyId = awssdk.String(cfAllViewerID)
		if change != nil {
			change(d.d.DistributionConfig)
		}
		if err := h.run(append([]string{"cloudfront", "distribution", "update", "E1", "--origin", origin}, args...)...); err != nil {
			t.Fatal(err)
		}
		return h.stderr.String()
	}
	for _, origin := range []string{"b.s3-website-us-east-1.amazonaws.com", "b.s3.us-east-1.amazonaws.com", "abc.lambda-url.us-east-1.on.aws"} {
		if out := run(origin, nil); !strings.Contains(out, hint) {
			t.Errorf("%s: stderr = %s", origin, out)
		}
	}
	if out := run("b.s3-website-us-east-1.amazonaws.com", nil, "--origin-request-policy", "none"); strings.Contains(out, "AllViewer") {
		t.Errorf("without the policy: %s", out)
	}
	if out := run("o.example.com", nil); strings.Contains(out, "AllViewer") {
		t.Errorf("a host: %s", out)
	}
	other := func(cfg *cftypes.DistributionConfig) {
		cfg.DefaultCacheBehavior.TargetOriginId = awssdk.String("elsewhere")
		cfg.OriginGroups = &cftypes.OriginGroups{Quantity: awssdk.Int32(1), Items: []cftypes.OriginGroup{{Id: awssdk.String("group"),
			Members: &cftypes.OriginGroupMembers{Quantity: awssdk.Int32(1), Items: []cftypes.OriginGroupMember{{OriginId: awssdk.String("site-lb")}}}}}}
		cfg.CacheBehaviors = &cftypes.CacheBehaviors{Quantity: awssdk.Int32(1), Items: []cftypes.CacheBehavior{{PathPattern: awssdk.String("/assets/*"),
			TargetOriginId: awssdk.String("group"), OriginRequestPolicyId: awssdk.String(cfAllViewerID)}}}
	}
	if out := run("b.s3.us-east-1.amazonaws.com", other); strings.Contains(out, hint) || !strings.Contains(out, "cache behavior /assets/*") {
		t.Errorf("another behavior: %s", out)
	}
}

// A bucket the distribution did not read before needs a statement in its
// policy, also when the origin keeps the access control it has.
func TestDistributionUpdateBucketPolicy(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	set := func(oac, identity string) {
		d.d.DistributionConfig.Origins.Items[0] = cftypes.Origin{Id: awssdk.String("site-lb"), DomainName: awssdk.String("old.s3.us-east-1.amazonaws.com"), OriginPath: awssdk.String(""),
			S3OriginConfig: &cftypes.S3OriginConfig{OriginAccessIdentity: &identity}, OriginAccessControlId: &oac}
	}
	move := func(origin string) *bucketStatement {
		t.Helper()
		if err := h.run("cloudfront", "distribution", "update", "E1", "--origin", origin); err != nil {
			t.Fatal(err)
		}
		var out distReport
		h.jsonOut(&out)
		if got := strings.Contains(h.stderr.String(), "must let the distribution read it"); got != (out.BucketPolicy != nil) {
			t.Errorf("statement %+v, stderr %s", out.BucketPolicy, h.stderr)
		}
		return out.BucketPolicy
	}
	set("OACOLD", "")
	if st := move("new.s3.us-east-1.amazonaws.com"); st == nil || st.Resource != "arn:aws:s3:::new/*" || st.Condition["StringEquals"]["AWS:SourceArn"] != awssdk.ToString(d.d.ARN) {
		t.Errorf("another bucket = %+v", st)
	}
	if st := move("new.s3.us-east-1.amazonaws.com"); st != nil {
		t.Errorf("the same host = %+v", st)
	}
	if st := move("new.s3.amazonaws.com"); st != nil {
		t.Errorf("the same bucket = %+v", st)
	}
	set("", "origin-access-identity/cloudfront/E2OLD")
	if st := move("new.s3.us-east-1.amazonaws.com"); st == nil || st.Principal["AWS"] != "arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E2OLD" || st.Condition != nil || len(h.cf().oacs) != 0 {
		t.Errorf("an origin access identity = %+v", st)
	}
}

// An update that has nothing to choose from is nothing to do, not a wrong
// use of the command.
func TestDistributionUpdateNothingToChoose(t *testing.T) {
	for _, answers := range [][]any{
		{prompttest.Label("E1"), "certificate"},
		{prompttest.Label("E1"), "origin", "lb"},
	} {
		h, _ := newCFHarness(t, app.Flags{NonInteractiveSet: true})
		h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
		h.rt.Picker = prompttest.New(t, answers...)
		if err := h.run("cloudfront", "distribution", "update"); !errors.Is(err, platform.ErrNothingToDo) || len(h.cf().writes()) > 0 {
			t.Errorf("%v = %v", answers, err)
		}
	}
}
