package aws

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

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
