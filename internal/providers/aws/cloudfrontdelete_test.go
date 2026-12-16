package aws

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	pptypes "github.com/aws/aws-sdk-go-v2/service/pricingplanmanager/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

const delName = "distribution/www.example.com"

func TestDistributionDeleteEnabled(t *testing.T) {
	h, clk := newCFHarness(t, app.Flags{Yes: true})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 3
	if err := h.run("cloudfront", "distribution", "delete", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), delName+"/state updated enabled -> disabled", delName+"/deployment updated InProgress -> Deployed", delName+" deleted E1")
	if got := h.cf().writes(); !slices.Equal(got, []string{"UpdateDistribution", "DeleteDistribution"}) || len(h.cf().dists) != 0 || len(clk.slept) != 3 {
		t.Errorf("writes %v, %d left, slept %v", got, len(h.cf().dists), clk.slept)
	}
	if len(h.distRows("lab")) != 0 {
		t.Error("the inventory still has it")
	}
	if err := h.run("cloudfront", "distribution", "delete", "www.example.com"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("again = %v", err)
	}
}

func TestDistributionDeleteDisabledAndInProgress(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{Yes: true})
	off := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	off.d.DistributionConfig.Enabled = awssdk.Bool(false)
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), delName+" deleted E1")

	// Disabled a moment ago: only the wait and the deletion are left.
	going := h.ec2.addDist(fakeAccountID, "E2", "www.example.com")
	going.d.DistributionConfig.Enabled = awssdk.Bool(false)
	going.changed(3)
	if err := h.run("cloudfront", "distribution", "delete", "E2"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), delName+"/deployment updated InProgress -> Deployed", delName+" deleted E2")
	if h.cf().count("UpdateDistribution") != 0 {
		t.Error("a disabled distribution was updated")
	}
}

// A run that times out leaves the distribution disabled; the same command
// goes on from there.
func TestDistributionDeleteResumes(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{Yes: true})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 1000
	err := h.run("cloudfront", "distribution", "delete", "E1", "--timeout", "2m")
	if _, ok := errors.AsType[*platform.WaitTimeoutError](err); !ok || !strings.Contains(h.stderr.String(), "distribution delete E1` again") {
		t.Fatalf("timeout = %v\n%s", err, h.stderr)
	}
	if len(h.cf().dists) != 1 || awssdk.ToBool(d.d.DistributionConfig.Enabled) {
		t.Fatal("after the timeout it is there, disabled")
	}
	d.pending = 2
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), delName+"/deployment updated InProgress -> Deployed", delName+" deleted E1")
	if h.cf().count("UpdateDistribution") != 1 {
		t.Error("the second run disabled it again")
	}

	// --no-wait disables and returns; run again later.
	d = h.ec2.addDist(fakeAccountID, "E2", "www.example.com")
	if err := h.run("cloudfront", "distribution", "delete", "E2", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if rep := h.report(); len(rep.Changes) != 2 || rep.Changes[1].Action != platform.Skipped || len(h.cf().dists) != 1 {
		t.Errorf("--no-wait = %+v", rep)
	}
	d.pending = 0
	d.d.Status = awssdk.String(cfDeployed)
	if err := h.run("cloudfront", "distribution", "delete", "E2", "--no-wait"); err != nil || len(h.cf().dists) != 0 {
		t.Errorf("second --no-wait = %v", err)
	}
}

func TestDistributionDeleteConflicts(t *testing.T) {
	// Changed between the wait and the deletion: read again, then deleted
	// with the new ETag.
	h, _ := newCFHarness(t, app.Flags{Yes: true})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	once := false
	h.cf().before = map[string]func(){"DeleteDistribution": func() {
		if !once {
			once = true
			d.changed(2)
		}
	}}
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil || len(h.cf().dists) != 0 {
		t.Errorf("changed meanwhile = %v", err)
	}
	// Enabled again by somebody: not deleted.
	d = h.ec2.addDist(fakeAccountID, "E2", "www.example.com")
	h.cf().before = map[string]func(){"DeleteDistribution": func() { d.d.DistributionConfig.Enabled = awssdk.Bool(true); d.changed(0) }}
	if err := h.run("cloudfront", "distribution", "delete", "E2"); err == nil || !strings.Contains(err.Error(), "enabled again") || len(h.cf().dists) != 1 {
		t.Errorf("enabled meanwhile = %v", err)
	}
	// CloudFront is late to know that it is disabled.
	h.cf().before = nil
	h.cf().errOnce = map[string][]error{"DeleteDistribution": {&cftypes.DistributionNotDisabled{}}}
	if err := h.run("cloudfront", "distribution", "delete", "E2"); err != nil || len(h.cf().dists) != 0 {
		t.Errorf("late = %v", err)
	}
	// Deleted by somebody else during the wait for it.
	h.ec2.addDist(fakeAccountID, "E3", "www.example.com")
	h.cf().errOnce = map[string][]error{"DeleteDistribution": {&cftypes.NoSuchDistribution{}}}
	if err := h.run("cloudfront", "distribution", "delete", "E3"); err != nil {
		t.Errorf("gone = %v", err)
	}
}

func TestDistributionDeleteConfirmationAndDryRun(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	if err := h.run("cloudfront", "distribution", "delete", "E1"); !isUsage(err) || !strings.Contains(err.Error(), "--yes") || len(h.cf().calls) > 0 {
		t.Errorf("a script without --yes = %v, calls %v", err, h.cf().calls)
	}
	h.rt.Flags.DryRun = true
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), delName+"/state would_update enabled -> disabled", delName+"/deployment would_update InProgress -> Deployed", delName+" would_delete E1")
	if w := h.cf().writes(); len(w) > 0 {
		t.Errorf("a dry run wrote %v", w)
	}

	h, _ = newCFHarness(t, app.Flags{NonInteractiveSet: true})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.ec2.addDist(fakeAccountID, "E2", "b.example.com")
	h.rt.Picker = prompttest.New(t, prompttest.Label("E2"))
	h.rt.Stdin = strings.NewReader("n\n")
	if err := h.run("cloudfront", "distribution", "delete"); !errors.Is(err, platform.ErrNothingToDo) || len(h.cf().writes()) > 0 {
		t.Errorf("declined = %v, %v", err, h.cf().writes())
	}
	h.rt.Picker = prompttest.New(t, prompttest.Label("E2"))
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("cloudfront", "distribution", "delete"); err != nil || len(h.cf().dists) != 1 || h.cf().dists[0].id() != "E1" {
		t.Errorf("confirmed = %v", err)
	}
	if n := strings.Count(h.stdout.String()+h.stderr.String(), "(y/N)"); n > 1 {
		t.Errorf("%d questions", n)
	}
}

func TestDistributionDeleteAmbiguous(t *testing.T) {
	h := newMultiHarness(t, app.Flags{Yes: true})
	useFakeCFClock(t)
	h.ec2.addDist(acctMain, "E1", "www.example.com")
	h.prod.addDist(acctProd, "E2", "www.example.com")
	err := h.run("cloudfront", "distribution", "delete", "www.example.com")
	if _, ok := errors.AsType[*app.AmbiguousError](err); !ok {
		t.Fatalf("two of that name = %v", err)
	}
	if len(h.cf().writes())+len(h.prod.cf.writes()) > 0 {
		t.Error("an ambiguous name was written to")
	}
	if err := h.run("cloudfront", "distribution", "delete", "E2"); err != nil || len(h.prod.cf.dists) != 0 || len(h.cf().dists) != 1 {
		t.Errorf("by id = %v", err)
	}
	if rep := h.report(); rep.Target.Account != acctProd {
		t.Errorf("target = %+v", rep.Target)
	}
}

// What is left behind is named with the command that deletes it.
func TestDistributionDeleteNamesRecordsAndCertificate(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{Yes: true})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	cert := h.addCert(&fakeCert{region: cfCertRegion, domain: "example.com", status: acmIssued, inUseBy: []string{awssdk.ToString(d.d.ARN)}})
	d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn = &cert.arn
	db, err := h.rt.DB()
	if err != nil {
		t.Fatal(err)
	}
	put := func(id platform.ID, profile, zone string, recs ...platform.Record) {
		t.Helper()
		ctx := context.Background()
		if err := db.Upsert(ctx, inventory.Set{Platform: id, Profile: profile, Type: platform.ResZone}, platform.Resource{Type: platform.ResZone, ID: "z-" + zone, Name: zone, Domain: zone, Data: map[string]string{}}, 0); err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if err := db.Upsert(ctx, inventory.Set{Platform: id, Profile: profile, Type: platform.ResDNSRecord}, platform.Resource{Type: platform.ResDNSRecord, ID: r.Name + r.Type, Name: r.Name, ParentID: "z-" + zone, Domain: zone, Data: r}, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	put(platform.Cloudflare, "cf", "example.com", platform.Record{Name: "www.example.com", Type: "CNAME", Value: "DE1.cloudfront.net."},
		platform.Record{Name: "*.example.com", Type: "CNAME", Value: "de1.cloudfront.net"}, platform.Record{Name: "other.example.com", Type: "CNAME", Value: "de2.cloudfront.net"})
	put(platform.AWS, "lab", "example.org", platform.Record{Name: "example.org", Type: "A", Value: "de1.cloudfront.net", Extra: map[string]any{"alias": true}})
	put(platform.GCP, "g", "example.org")
	for _, dry := range []bool{true, false} {
		h.rt.Flags.DryRun = dry
		if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
			t.Fatal(err)
		}
		out := h.stderr.String()
		for _, want := range []string{
			"polyctl dns delete example.com www.example.com CNAME DE1.cloudfront.net.\n",
			"polyctl dns delete example.com '*.example.com' CNAME de1.cloudfront.net\n",
			"polyctl dns delete example.org example.org A --platform aws --profile lab\n",
			"polyctl aws acm certificate delete " + cert.arn,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("dry run %t: stderr lacks %q:\n%s", dry, want, out)
			}
		}
		if strings.Contains(out, "other.example.com") {
			t.Error("a record of another distribution is named")
		}
	}
	if w := h.acmWrites(); len(w) > 0 {
		t.Errorf("ACM writes = %v", w)
	}
	// A certificate something else uses is not named.
	d = h.ec2.addDist(fakeAccountID, "E9", "www.example.com")
	d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn = &cert.arn
	cert.inUseBy = []string{awssdk.ToString(d.d.ARN), "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/x"}
	if err := h.run("cloudfront", "distribution", "delete", "E9"); err != nil || strings.Contains(h.stderr.String(), "certificate delete") {
		t.Errorf("shared certificate: %v\n%s", err, h.stderr)
	}
}

// What CloudFront never deletes is not taken offline for it.
func TestDistributionDeleteRefusedBeforeDisabling(t *testing.T) {
	plan := func(status pptypes.Status, ch *pptypes.ScheduledChange) pptypes.SubscriptionSummary {
		return pptypes.SubscriptionSummary{Status: status, PlanTier: awssdk.String("PRO"), ScheduledChange: ch, ResourceArns: []string{"arn:aws:wafv2:x", "arn:aws:cloudfront::" + fakeAccountID + ":distribution/E1"}}
	}
	ends := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	denied := map[string]error{"ListSubscriptions": &fakeAPIError{"AccessDeniedException", "no"}, "ListDistributionTenants": &fakeAPIError{"AccessDenied", "no"}}
	for name, c := range map[string]struct {
		tenantOnly, disabled bool
		tenants              []string
		plans                []pptypes.SubscriptionSummary
		errs                 map[string]error
		refused, note        string
	}{
		"plan":            {plans: []pptypes.SubscriptionSummary{{Status: pptypes.StatusActive, ResourceArns: []string{"arn:aws:cloudfront::1:distribution/E2"}}, plan(pptypes.StatusActive, nil)}, refused: "pricing plan PRO"},
		"cancelled plan":  {plans: []pptypes.SubscriptionSummary{plan(pptypes.StatusActive, &pptypes.ScheduledChange{ChangeType: pptypes.ScheduledChangeTypeCancellation, EffectiveDate: &ends})}, refused: "2027-01-01"},
		"plan not bought": {plans: []pptypes.SubscriptionSummary{plan(pptypes.StatusPendingApproval, nil)}},
		"plan unknown":    {errs: denied, note: "pricingplanmanager:ListSubscriptions"},
		"plan, disabled":  {disabled: true, errs: denied},
		"tenants":         {tenantOnly: true, tenants: []string{"acme", "globex"}, refused: "acme, globex"},
		"no tenants":      {tenantOnly: true},
		"tenants unknown": {tenantOnly: true, errs: denied, refused: "cloudfront:ListDistributionTenants"},
	} {
		for _, dry := range []bool{true, false} {
			h, _ := newCFHarness(t, app.Flags{Yes: true, DryRun: dry})
			d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
			d.d.DistributionConfig.Enabled = awssdk.Bool(!c.disabled)
			if c.tenantOnly {
				d.d.DistributionConfig.ConnectionMode = cftypes.ConnectionModeTenantOnly
			}
			h.cf().tenants, h.cf().subscriptions, h.cf().errs, h.cf().pageSize = map[string][]string{"E1": c.tenants}, c.plans, c.errs, 1
			err := h.run("cloudfront", "distribution", "delete", "E1")
			switch {
			case c.refused == "" && err != nil:
				t.Errorf("%s: %v", name, err)
			case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused) || len(h.cf().writes()) > 0):
				t.Errorf("%s, dry run %t: %v, writes %v", name, dry, err, h.cf().writes())
			}
			if got := strings.Contains(h.stderr.String(), "note: whether"); got != (c.note != "") || !strings.Contains(h.stderr.String(), c.note) {
				t.Errorf("%s: stderr = %s", name, h.stderr)
			}
		}
	}
}

// A deletion CloudFront refuses in the end leaves the distribution
// disabled, which is said with the command that undoes it.
func TestDistributionDeleteRefusedAfterDisabling(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{Yes: true})
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().errs = map[string]error{"DeleteDistribution": &cftypes.IllegalDelete{Message: awssdk.String("no")}}
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err == nil || !strings.Contains(h.stderr.String(), "disabled now and was not deleted") || !strings.Contains(h.stderr.String(), "distribution enable E1") {
		t.Errorf("refused = %v\n%s", err, h.stderr)
	}
	// Disabled before: nothing to undo.
	if err := h.run("cloudfront", "distribution", "delete", "E1"); err == nil || strings.Contains(h.stderr.String(), "distribution enable") {
		t.Errorf("refused again = %v\n%s", err, h.stderr)
	}
}

// "No record points at it" is only said of records the inventory knows.
func TestDistributionDeleteNamesUnknownDNS(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{Yes: true, DryRun: true})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	d.d.DistributionConfig.Aliases = &cftypes.Aliases{Quantity: awssdk.Int32(2), Items: []string{"www.example.com", "*.a.example.com"}}
	db, err := h.rt.DB()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	records := func(scope string, ttl time.Duration, recs ...platform.Record) {
		t.Helper()
		if err := db.Replace(ctx, inventory.Set{Platform: platform.Cloudflare, Profile: "cf", Type: platform.ResDNSRecord, Scope: scope}, app.RecordResources("z1", "example.com", recs), ttl); err != nil {
			t.Fatal(err)
		}
	}
	www := "polyctl dns list www.example.com --name www.example.com --refresh"
	wild := "polyctl dns list a.example.com --name '*.a.example.com' --refresh"
	check := func(what string, wants, nots []string) {
		t.Helper()
		if err := h.run("cloudfront", "distribution", "delete", "E1"); err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(h.stderr.String(), w) {
				t.Errorf("%s: stderr lacks %q:\n%s", what, w, h.stderr)
			}
		}
		for _, n := range nots {
			if strings.Contains(h.stderr.String(), n) {
				t.Errorf("%s: stderr has %q", what, n)
			}
		}
	}
	check("no zone", []string{"lacks the current records of www.example.com, *.a.example.com", www, wild, "polyctl dns delete a.example.com '*.a.example.com' CNAME de1.cloudfront.net"}, nil)
	if err := db.Replace(ctx, inventory.Set{Platform: platform.Cloudflare, Profile: "cf", Type: platform.ResZone}, []platform.Resource{{Type: platform.ResZone, ID: "z1", Name: "example.com", Domain: "example.com", Data: map[string]string{}}}, time.Hour); err != nil {
		t.Fatal(err)
	}
	check("records never synced", []string{www, wild}, nil)
	records("", -time.Hour)
	check("records out of date", []string{www, wild}, nil)
	records("", -time.Hour, platform.Record{ID: "r1", Name: "www.example.com", Type: "CNAME", Value: "de1.cloudfront.net"})
	check("an old record", []string{"polyctl dns delete example.com www.example.com CNAME de1.cloudfront.net", wild}, []string{www})
	records("z1", time.Hour)
	check("records of the zone", nil, []string{"lacks", "dns list"})
	records("", time.Hour)
	check("records of the account", nil, []string{"lacks", "dns list"})
}

// A login with two zones of one name (a public and a private one, two
// accounts, two projects) needs the id of the zone, which `dns delete` does
// not take.
func TestDNSPointersOfTwinZones(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{})
	db, err := h.rt.DB()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		platform platform.ID
		profile  string
		zones    []string
	}{
		{platform.AWS, "lab", []string{"Z1", "Z2"}},
		{platform.Cloudflare, "cf", []string{"c1", "c2"}},
		{platform.GCP, "g", []string{"p1/example", "p2/example"}},
		{platform.Aliyun, "ali", []string{"example.com"}},
	} {
		for _, z := range c.zones {
			if err := db.Upsert(ctx, inventory.Set{Platform: c.platform, Profile: c.profile, Type: platform.ResZone}, platform.Resource{Type: platform.ResZone, ID: z, Name: "example.com", Domain: "example.com", Data: map[string]string{}}, 0); err != nil {
				t.Fatal(err)
			}
		}
		rec := platform.Record{Name: "www.example.com", Type: "CNAME", Value: "de1.cloudfront.net"}
		if err := db.Upsert(ctx, inventory.Set{Platform: c.platform, Profile: c.profile, Type: platform.ResDNSRecord}, platform.Resource{Type: platform.ResDNSRecord, ID: "r-" + string(c.platform), Name: rec.Name, ParentID: c.zones[0], Domain: "example.com", Data: rec}, 0); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := dnsPointers(ctx, h.rt, "de1.cloudfront.net")
	if err != nil {
		t.Fatal(err)
	}
	got := map[platform.ID]string{}
	for _, p := range ps {
		got[p.platform] = p.command()
	}
	for id, want := range map[platform.ID]string{
		platform.AWS:        "polyctl aws route53 record delete Z1 www.example.com CNAME --profile lab",
		platform.Cloudflare: "polyctl cloudflare dns delete c1 www.example.com CNAME de1.cloudfront.net --profile cf",
		platform.GCP:        "polyctl gcp dns record delete p1/example www.example.com CNAME de1.cloudfront.net --profile g",
		platform.Aliyun:     "polyctl dns delete example.com www.example.com CNAME de1.cloudfront.net --platform aliyun --profile ali",
	} {
		if got[id] != want {
			t.Errorf("%s = %s\nwant %s", id, got[id], want)
		}
	}
}
