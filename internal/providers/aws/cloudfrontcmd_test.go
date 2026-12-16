package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// distRows returns the inventory rows of the distributions of a profile.
func (h *awsHarness) distRows(profile string) []inventory.Resource {
	h.t.Helper()
	db, err := h.rt.DB()
	if err != nil {
		h.t.Fatal(err)
	}
	rows, err := db.List(context.Background(), inventory.Query{Platform: platform.AWS, Profile: profile, Type: platform.ResDistribution})
	if err != nil {
		h.t.Fatal(err)
	}
	return rows
}

func TestDistributionList(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	for i := range 5 {
		h.ec2.addDist(fakeAccountID, fmt.Sprintf("E%d", i), fmt.Sprintf("w%d.example.com", i), fmt.Sprintf("x%d.example.com", i))
	}
	bare := h.ec2.addDist(fakeAccountID, "EBARE")
	bare.d.DistributionConfig.Enabled = awssdk.Bool(false)
	bare.d.Status = awssdk.String("InProgress")
	h.cf().pageSize = 2
	if err := h.run("cloudfront", "distribution", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	h.jsonOut(&rows)
	if len(rows) != 6 || h.cf().count("ListDistributions") != 3 {
		t.Fatalf("%d rows, %d pages\n%s", len(rows), h.cf().count("ListDistributions"), h.stdout)
	}
	// Sorted by name: the one without an alias by its domain.
	if rows[0]["id"] != "EBARE" || rows[0]["profile"] != "lab" || rows[0]["enabled"] != false || rows[0]["status"] != "InProgress" || rows[0]["aliases"] == nil {
		t.Errorf("row = %v", rows[0])
	}
	if got := fmt.Sprint(rows[1]["aliases"]); got != "[w0.example.com x0.example.com]" {
		t.Errorf("aliases = %s", got)
	}
	// The second list is the inventory's; --refresh reads AWS again.
	h.rt.Flags.Output = "table"
	_ = h.rt.Init()
	if err := h.run("cloudfront", "distribution", "list"); err != nil || h.cf().count("ListDistributions") != 3 {
		t.Fatalf("cached: %v, %d calls", err, h.cf().count("ListDistributions"))
	}
	for _, want := range []string{"w0.example.com (+1)", "debare.cloudfront.net", "disabled", "InProgress", "site-lb.example.com", "E4"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("the table lacks %q:\n%s", want, h.stdout)
		}
	}
	h.rt.Flags.Refresh = true
	if err := h.run("cloudfront", "distribution", "list"); err != nil || h.cf().count("ListDistributions") != 6 {
		t.Errorf("refresh: %v, %d calls", err, h.cf().count("ListDistributions"))
	}
}

func TestDistributionListOfflineEmptyAndDenied(t *testing.T) {
	h := newAWSHarness(t, app.Flags{Offline: true}, nil)
	if err := h.run("cloudfront", "distribution", "list"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("never synced offline = %v", err)
	}
	h.rt.Flags.Offline = false
	if err := h.run("cloudfront", "distribution", "list"); err != nil || strings.TrimSpace(h.stdout.String()) != "[]" {
		t.Errorf("empty = %v %s", err, h.stdout)
	}
	h.rt.Flags.Refresh = true
	h.cf().errs = map[string]error{"ListDistributions": &cftypes.AccessDenied{Message: awssdk.String("no")}}
	if err := h.run("cloudfront", "distribution", "list"); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "cloudfront:ListDistributions") {
		t.Errorf("denied = %v", err)
	}
}

func TestDistributionGetByEveryName(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com", "*.shop.example.com")
	h.ec2.addDist(fakeAccountID, "E2", "other.example.com")
	for _, name := range []string{"www.example.com", "WWW.example.com.", "*.shop.example.com", "de1.cloudfront.net", "E1", "e1",
		"arn:aws:cloudfront::" + fakeAccountID + ":distribution/E1"} {
		if err := h.run("cloudfront", "distribution", "get", name); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var d distDetail
		h.jsonOut(&d)
		if d.ID != "E1" || d.Profile != "lab" || d.DefaultBehavior.CachePolicy != "Managed-CachingDisabled" || d.DefaultBehavior.OriginRequestPolicy != "Managed-AllViewer" ||
			d.RootObject == nil || d.Logging == nil || d.Logging.Enabled {
			t.Errorf("%s: %+v", name, d)
		}
	}
	calls := h.cf().count("ListDistributions")
	for name, is := range map[string]error{
		"a.shop.example.com": platform.ErrNotFound, // a wildcard alias is named as written
		"":                   app.ErrUsage,
		"arn:aws:cloudfront::" + fakeAccountID + ":distribution/E9":             platform.ErrNotFound,
		"arn:aws:cloudfront::" + fakeAccountID + ":origin-access-control/E1":    app.ErrUsage,
		"arn:aws:acm:us-east-1:" + fakeAccountID + ":certificate/00000000-0000": app.ErrUsage,
	} {
		if err := h.run("cloudfront", "distribution", "get", name); !errors.Is(err, is) {
			t.Errorf("%q = %v, want %v", name, err, is)
		}
	}
	// Only the alias nothing has listed the account again.
	if got := h.cf().count("ListDistributions") - calls; got != 1 {
		t.Errorf("%d lists for the misses", got)
	}
	if err := h.run("cloudfront", "distribution", "get"); err == nil {
		t.Errorf("no name in a script = %v", err)
	}
}

// Something made or moved since the last sync is found without --refresh.
func TestDistributionGetFollowsChanges(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	one := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	if err := h.run("cloudfront", "distribution", "list"); err != nil {
		t.Fatal(err)
	}
	two := h.ec2.addDist(fakeAccountID, "E2", "new.example.com")
	id := func(name string) string {
		t.Helper()
		if err := h.run("cloudfront", "distribution", "get", name); err != nil {
			t.Errorf("%s: %v", name, err)
			return ""
		}
		var d distDetail
		h.jsonOut(&d)
		return d.ID
	}
	if got := id("new.example.com"); got != "E2" {
		t.Errorf("new = %s", got)
	}
	// The alias moves from E1 to E2.
	one.d.DistributionConfig.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(0)}
	two.d.DistributionConfig.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(1), Items: []string{"www.example.com"}}
	if got := id("www.example.com"); got != "E2" {
		t.Errorf("moved = %s", got)
	}
	// E2 is deleted in the console.
	h.cf().dists = h.cf().dists[:1]
	if err := h.run("cloudfront", "distribution", "get", "E2"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("deleted = %v", err)
	}
	if rows := h.distRows("lab"); len(rows) != 1 || rows[0].ID != "E1" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestDistributionGetView(t *testing.T) {
	h := newAWSHarness(t, app.Flags{Output: "table"}, nil)
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	cfg := d.d.DistributionConfig
	cfg.DefaultRootObject = awssdk.String("index.html")
	cfg.Logging = &cftypes.LoggingConfig{Enabled: awssdk.Bool(true), Bucket: awssdk.String("logs.s3.amazonaws.com"), Prefix: awssdk.String("www/")}
	cfg.ViewerCertificate = &cftypes.ViewerCertificate{ACMCertificateArn: awssdk.String("arn:aws:acm:us-east-1:1:certificate/c"), MinimumProtocolVersion: cftypes.MinimumProtocolVersionTLSv122021}
	cfg.Origins.Items = append(cfg.Origins.Items, cftypes.Origin{Id: awssdk.String("static"), DomainName: awssdk.String("b.s3.us-east-1.amazonaws.com"),
		S3OriginConfig: &cftypes.S3OriginConfig{OriginAccessIdentity: awssdk.String("")}, OriginAccessControlId: awssdk.String("OAC1")})
	cfg.CacheBehaviors = &cftypes.CacheBehaviors{Quantity: awssdk.Int32(1), Items: []cftypes.CacheBehavior{{PathPattern: awssdk.String("/static/*"), TargetOriginId: awssdk.String("static"),
		ViewerProtocolPolicy: cftypes.ViewerProtocolPolicyHttpsOnly, CachePolicyId: awssdk.String("cp-optimized")}}}
	h.cf().oacs = []cftypes.OriginAccessControlSummary{{Id: awssdk.String("OAC1"), Name: awssdk.String("polyctl-acme-static")}}
	h.cf().pageSize = 1
	if err := h.run("cloudfront", "distribution", "get", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{"index.html", "logs.s3.amazonaws.com/www/", "certificate/c", "TLSv1.2_2021", "PriceClass_All", "http2and3", "none",
		"https-only  site-lb.example.com/app", "s3  b.s3.us-east-1.amazonaws.com (origin access control polyctl-acme-static)",
		"/static/*", "-> static", "Managed-CachingOptimized", "Managed-CachingDisabled", "Managed-AllViewer", "redirect-to-https", "2026-11-02T03:04:05Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("the view lacks %q:\n%s", want, out)
		}
	}
	// Offline, what get stored has the names and the configuration.
	h.rt.Flags.Offline = true
	calls := len(h.cf().calls)
	if err := h.run("cloudfront", "distribution", "get", "E1"); err != nil || h.stdout.String() != out || len(h.cf().calls) != calls {
		t.Errorf("offline: %v, %d calls\n%s", err, len(h.cf().calls)-calls, h.stdout)
	}
	if err := h.run("cloudfront", "distribution", "get", "nope.example.com"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("offline miss = %v", err)
	}
	// After a sync the inventory lacks what a list does not tell.
	h.rt.Flags.Offline, h.rt.Flags.Refresh = false, true
	if err := h.run("cloudfront", "distribution", "list"); err != nil {
		t.Fatal(err)
	}
	h.rt.Flags.Offline, h.rt.Flags.Refresh = true, false
	if err := h.run("cloudfront", "distribution", "get", "E1"); err != nil || !strings.Contains(h.stdout.String(), "not in the local inventory") || !strings.Contains(h.stdout.String(), "cp-disabled") {
		t.Errorf("offline after a sync: %v\n%s", err, h.stdout)
	}
}

// A policy list that is denied costs the names, not the command.
func TestDistributionGetWithoutPolicyNames(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().errs = map[string]error{"ListCachePolicies": &cftypes.AccessDenied{Message: awssdk.String("no")}}
	if err := h.run("cloudfront", "distribution", "get", "E1"); err != nil {
		t.Fatal(err)
	}
	var d distDetail
	h.jsonOut(&d)
	if d.DefaultBehavior.CachePolicy != "" || d.DefaultBehavior.CachePolicyID != "cp-disabled" || d.DefaultBehavior.OriginRequestPolicy != "Managed-AllViewer" {
		t.Errorf("behavior = %+v", d.DefaultBehavior)
	}
	if !strings.Contains(h.stderr.String(), "cache policies are shown by id") {
		t.Errorf("stderr = %s", h.stderr)
	}
}

func TestDistributionPick(t *testing.T) {
	h := newAWSHarness(t, app.Flags{NonInteractiveSet: true}, nil)
	h.addProfile(t) // "prod" reaches the same account
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.ec2.addDist(fakeAccountID, "E2")
	// The row chosen says the profile: it is not asked about again.
	p := prompttest.New(t, prompttest.Label("E2  aws/prod"))
	h.rt.Picker = p
	if err := h.run("cloudfront", "distribution", "get"); err != nil {
		t.Fatal(err)
	}
	var d distDetail
	h.jsonOut(&d)
	if d.ID != "E2" || d.Profile != "prod" || len(p.Asked) != 1 || len(p.Asked[0].Options) != 4 {
		t.Errorf("%s of %s, asked %+v", d.ID, d.Profile, p.Asked)
	}
	if !slices.ContainsFunc(p.Asked[0].Options, func(o prompt.Option) bool {
		return o.Label == "www.example.com  de1.cloudfront.net  enabled  Deployed  site-lb.example.com  E1  aws/lab"
	}) {
		t.Errorf("options = %+v", p.Asked[0].Options)
	}
}

func TestDistributionAmbiguousAcrossProfiles(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.addProfile(t)
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	err := h.run("cloudfront", "distribution", "get", "www.example.com")
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || len(amb.Candidates) != 2 || !strings.Contains(amb.Hint, "--profile") {
		t.Fatalf("two profiles = %v", err)
	}
	h.rt.Flags.Profile = "prod"
	if err := h.run("cloudfront", "distribution", "get", "www.example.com"); err != nil {
		t.Errorf("--profile: %v", err)
	}
}

func TestDistributionCompletion(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.ec2.addDist(fakeAccountID, "E2")
	if err := h.run("cloudfront", "distribution", "list"); err != nil {
		t.Fatal(err)
	}
	cmd, _, err := Command(h.rt).Find([]string{"cloudfront", "distribution", "get"})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := cmd.ValidArgsFunction(cmd, nil, "")
	slices.Sort(got)
	if strings.Join(got, ",") != "de2.cloudfront.net,www.example.com" {
		t.Errorf("completion = %v", got)
	}
}

// A login of several accounts lists and finds the distributions of every
// enabled account; --account reads a disabled one.
func TestDistributionsOfSeveralAccounts(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.ec2.addDist(acctMain, "E1", "www.example.com")
	h.prod.addDist(acctProd, "E2", "prod.example.com")
	list := func(args ...string) []distView {
		t.Helper()
		if err := h.run(append([]string{"cloudfront", "distribution", "list"}, args...)...); err != nil {
			t.Fatal(err)
		}
		var rows []distView
		h.jsonOut(&rows)
		return rows
	}
	if rows := list(); len(rows) != 2 || rows[0].Account != acctProd || rows[1].Account != acctMain {
		t.Errorf("rows = %+v", rows)
	}
	if rows := list("--account", "prod"); len(rows) != 1 || rows[0].ID != "E2" {
		t.Errorf("--account = %+v", rows)
	}
	get := func(args ...string) (distDetail, error) {
		t.Helper()
		err := h.run(append([]string{"cloudfront", "distribution", "get"}, args...)...)
		var d distDetail
		if err == nil {
			h.jsonOut(&d)
		}
		return d, err
	}
	arn := "arn:aws:cloudfront::" + acctProd + ":distribution/E2"
	for _, name := range []string{"prod.example.com", arn} {
		if d, err := get(name); err != nil || d.ID != "E2" || d.Account != acctProd {
			t.Errorf("%s = %+v, %v", name, d, err)
		}
	}
	if _, err := get("prod.example.com", "--account", "default"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("in another account = %v", err)
	}
	h.setMeta(metaDisabledAccounts, acctProd)
	if _, err := get("prod.example.com"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("of a disabled account = %v", err)
	}
	if rows := list("--account", "prod"); len(rows) != 1 || rows[0].ID != "E2" || rows[0].Account != acctProd {
		t.Errorf("list of the disabled account = %+v", rows)
	}
	if d, err := get("prod.example.com", "--account", "prod"); err != nil || d.Account != acctProd {
		t.Errorf("get in the disabled account = %+v, %v", d, err)
	}
	// Nothing of it is stored: a sync leaves the rows of the others.
	h.rt.Flags.Refresh = true
	list()
	h.rt.Flags.Refresh = false
	if _, err := get("E2", "--account", "prod"); err != nil {
		t.Error(err)
	}
	if rows := h.distRows("lab"); len(rows) != 1 || rows[0].ID != "E1" || rows[0].ParentID != acctMain {
		t.Errorf("stored rows = %+v", rows)
	}
}
