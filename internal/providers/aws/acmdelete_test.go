package aws

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func (h *awsHarness) certRows() []string {
	h.t.Helper()
	db, err := h.rt.DB()
	if err != nil {
		h.t.Fatal(err)
	}
	rows, err := db.List(context.Background(), inventory.Query{Platform: platform.AWS, Type: platform.ResCertificate})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

func TestACMDelete(t *testing.T) {
	// Every key type can be deleted by domain, also the ones list and get
	// leave out, and P-256.
	for _, alg := range []string{"EC_prime256v1", "EC_secp384r1", "EC_secp521r1", "RSA_1024", "RSA_2048", "RSA_4096"} {
		h, _ := newACMHarness(t, app.Flags{Yes: true, NonInteractive: true}, nil)
		c := h.addCert(&fakeCert{region: "ap-east-1", domain: "*.example.com", status: acmIssued, keyAlg: alg})
		keep := h.addCert(&fakeCert{region: "ap-east-1", domain: "other.org", status: acmIssued})
		if err := h.run("acm", "certificate", "delete", "example.com"); err != nil {
			t.Fatalf("%s: %v\n%s", alg, err, h.stderr)
		}
		rep := h.report()
		wantChanges(t, rep, "certificate/*.example.com deleted "+c.arn)
		if rep.Target.Profile != "lab" || rep.Target.Region != "ap-east-1" || rep.Target.Account != fakeAccountID {
			t.Errorf("target = %+v", rep.Target)
		}
		if len(h.acm().certs) != 1 || !slices.Equal(h.certRows(), []string{keep.arn}) {
			t.Errorf("%s: left %d, inventory %v", alg, len(h.acm().certs), h.certRows())
		}
		if err := h.run("acm", "certificate", "delete", "example.com"); !errors.Is(err, platform.ErrNotFound) {
			t.Errorf("again = %v", err)
		}
		if err := h.run("acm", "certificate", "delete", c.arn); !errors.Is(err, platform.ErrNotFound) {
			t.Errorf("again by ARN = %v", err)
		}
	}
}

func TestACMDeleteByARNInOtherRegion(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true}, nil)
	// ARNs reach key types the inventory does not hold.
	c := h.addCert(&fakeCert{region: "us-east-1", domain: "example.com", status: acmIssued, keyAlg: "ML_DSA_65"})
	h.addCert(&fakeCert{region: "us-east-1", domain: "example.com", status: acmIssued})
	if err := h.run("acm", "certificate", "delete", c.arn); err != nil {
		t.Fatal(err)
	}
	if rep := h.report(); rep.Target.Region != "us-east-1" || len(h.acm().certs) != 1 {
		t.Errorf("target %+v, left %d", rep.Target, len(h.acm().certs))
	}
	for _, args := range [][]string{{"arn:aws:acm:us-east-1:1:certificate/x"}, {"not a domain"}, {c.arn, "--region", "eu-west-1"}, {"example.com", "--key-type", "RSA_512"}, {"example.com", "--region", "Bad"}, {c.arn, "--key-type", "RSA_512"}} {
		if err := h.run(append([]string{"acm", "certificate", "delete"}, args...)...); !ExitUsageErr(err) {
			t.Errorf("%v = %v, want a usage error", args, err)
		}
	}
}

// --key-type narrows the certificate of an ARN and the list of a terminal
// as well: one of another key is never deleted.
func TestACMDeleteKeyTypeAlwaysCounts(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true, NonInteractiveSet: true}, nil)
	p256 := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued})
	p384 := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued, keyAlg: "EC_secp384r1"})
	if err := h.run("acm", "certificate", "delete", p384.arn, "--key-type", "EC_prime256v1"); !ExitUsageErr(err) || !strings.Contains(err.Error(), "EC_secp384r1") || len(h.acmWrites()) != 0 {
		t.Errorf("another key = %v", err)
	}
	for _, cmd := range []string{"get", "delete"} {
		p := prompttest.New(t)
		h.rt.Picker = p
		if err := h.run("acm", "certificate", cmd, "--key-type", "RSA_512"); !ExitUsageErr(err) || len(p.Asked) != 0 {
			t.Errorf("%s of an unknown key type = %v, asked %v", cmd, err, p.Asked)
		}
		p = prompttest.New(t, p256.arn)
		h.rt.Picker = p
		if err := h.run("acm", "certificate", cmd, "--key-type", "ec_prime256v1"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if strings.Contains(p.Shown(), p384.arn) {
			t.Errorf("%s offers a certificate of another key:\n%s", cmd, p.Shown())
		}
	}
	if len(h.acm().certs) != 1 || h.acm().certs[0] != p384 {
		t.Error("the wrong one was deleted")
	}
	if err := h.run("acm", "certificate", "delete", p384.arn, "--key-type", "RSA_2048,EC_secp384r1"); err != nil || len(h.acm().certs) != 0 {
		t.Errorf("its own key = %v", err)
	}
}

func TestACMDeleteInUse(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true}, nil)
	h.ec2.find.regions = []string{"ap-east-1", "us-east-1"}
	dist := "arn:aws:cloudfront::" + fakeAccountID + ":distribution/E1"
	lb := "arn:aws:elasticloadbalancing:us-east-1:" + fakeAccountID + ":loadbalancer/app/web/1"
	c := h.addCert(&fakeCert{region: "us-east-1", domain: "example.com", status: acmIssued, inUseBy: []string{dist, lb}})
	d := h.ec2.addDist(fakeAccountID, "E1", "example.com")
	d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn = &c.arn
	for _, dry := range []bool{true, false} {
		h.rt.Flags.DryRun = dry
		err := h.run("acm", "certificate", "delete", c.arn)
		if err == nil || ExitUsageErr(err) {
			t.Fatalf("in use = %v", err)
		}
		for _, want := range []string{dist, lb, "polyctl aws cloudfront distribution update E1 --certificate <domain|arn>", "polyctl aws elbv2 listener update " + lb + ":<port> --cert <arn>"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v lacks %q", err, want)
			}
		}
	}
	if len(h.acmWrites()) != 0 {
		t.Errorf("writes = %v", h.acmWrites())
	}
	// ACM is late to forget a distribution that was deleted or has another
	// certificate: no command is needed, only time. One that cannot be
	// read counts as in use.
	hint := "distribution update E1"
	h.ec2.cf.errs = map[string]error{"GetDistribution": &fakeAPIError{"AccessDenied", "no"}}
	if err := h.run("acm", "certificate", "delete", c.arn); err == nil || !strings.Contains(err.Error(), hint) {
		t.Errorf("unknown = %v", err)
	}
	h.ec2.cf.errs = nil
	other := "arn:aws:acm:us-east-1:" + fakeAccountID + ":certificate/other"
	for _, change := range []func(){func() { d.d.DistributionConfig.ViewerCertificate.ACMCertificateArn = &other }, func() { h.ec2.cf.dists = nil }} {
		change()
		c.inUseBy = []string{dist}
		if err := h.run("acm", "certificate", "delete", c.arn); err == nil || strings.Contains(err.Error(), hint) || !strings.Contains(err.Error(), "run the delete again") {
			t.Errorf("a former user = %v", err)
		}
		c.inUseBy = []string{dist, lb}
		if err := h.run("acm", "certificate", "delete", c.arn); err == nil || strings.Contains(err.Error(), hint) || !strings.Contains(err.Error(), "is in use and was not deleted: "+lb) {
			t.Errorf("a former user and another = %v", err)
		}
	}
	// Taken into use after it was read.
	c.inUseBy = nil
	h.acm().errs = map[string]error{"DeleteCertificate": &fakeAPIError{"ResourceInUseException", "in use"}}
	if err := h.run("acm", "certificate", "delete", c.arn); err == nil || !strings.Contains(err.Error(), "is in use and was not deleted") {
		t.Errorf("race = %v", err)
	}
	if len(h.certRows()) != 1 {
		t.Error("it left the inventory")
	}
	h.acm().errs = map[string]error{"DeleteCertificate": &fakeAPIError{"AccessDeniedException", "no"}}
	if err := h.run("acm", "certificate", "delete", c.arn); !errors.Is(err, platform.ErrUnauthorized) || !strings.Contains(err.Error(), "acm:DeleteCertificate") {
		t.Errorf("denied = %v", err)
	}
}

// Several certificates of a domain are never settled by the better one.
func TestACMDeleteSeveral(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true}, nil)
	p256 := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued, notAfter: expires(2027)})
	if err := h.run("acm", "certificate", "list"); err != nil {
		t.Fatal(err)
	}
	// Requested elsewhere: the inventory, still fresh, does not have it.
	p384 := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmPendingValidation, keyAlg: "EC_secp384r1"})
	err := h.run("acm", "certificate", "delete", "example.com")
	amb, ok := errors.AsType[*app.AmbiguousError](err)
	if !ok || len(amb.Candidates) != 2 || !strings.Contains(err.Error(), p256.arn) || !strings.Contains(err.Error(), "EC_secp384r1") || len(h.acmWrites()) != 0 {
		t.Fatalf("two = %v", err)
	}
	// --key-type tells them apart.
	h.rt.Flags.DryRun = true
	if err := h.run("acm", "certificate", "delete", "example.com", "--key-type", "ec_prime256v1"); err != nil || h.report().Changes[0].ID != p256.arn || len(h.acmWrites()) != 0 {
		t.Errorf("--key-type = %v", err)
	}
	h.rt.Flags.DryRun = false
	// A terminal asks, also with --yes.
	h.rt.Flags.NonInteractive, h.rt.Flags.NonInteractiveSet = false, true
	p := prompttest.New(t, prompttest.Label(p256.arn))
	h.rt.Picker = p
	if err := h.run("acm", "certificate", "delete", "example.com"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if len(h.acm().certs) != 1 || h.acm().certs[0] != p384 {
		t.Error("the wrong one was deleted")
	}
	// The one the inventory has was deleted elsewhere.
	h.acm().certs = nil
	if err := h.run("acm", "certificate", "delete", "example.com"); !errors.Is(err, platform.ErrNotFound) || len(h.certRows()) != 0 {
		t.Errorf("gone = %v, %v", err, h.certRows())
	}
}

func TestACMDeleteRegionsAndProfiles(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true}, nil)
	h.ec2.find.regions = []string{"ap-east-1", "us-east-1", "us-west-2"}
	h.addProfile(t)
	h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued})
	h.addCert(&fakeCert{region: "us-east-1", domain: "example.com", status: acmIssued})
	if _, ok := errors.AsType[*app.AmbiguousError](h.run("acm", "certificate", "delete", "example.com")); !ok {
		t.Error("two regions are not ambiguous")
	}
	// The same when the second one was requested elsewhere, in a region
	// where the inventory, still fresh, has none.
	h.addCert(&fakeCert{region: "ap-east-1", domain: "example.net", status: acmIssued})
	h.rt.Flags.Refresh = true
	if err := h.run("acm", "certificate", "list"); err != nil {
		t.Fatal(err)
	}
	h.rt.Flags.Refresh = false
	h.addCert(&fakeCert{region: "us-west-2", domain: "example.net", status: acmIssued})
	if _, ok := errors.AsType[*app.AmbiguousError](h.run("acm", "certificate", "delete", "example.net")); !ok {
		t.Error("a new certificate in another region was missed")
	}
	h.acm().certs = h.acm().certs[:2]
	// Both profiles log in to one account: one certificate, not two, and
	// the rows of both go.
	if err := h.run("acm", "certificate", "delete", "example.com", "--region", "us-east-1"); err != nil {
		t.Fatal(err)
	}
	for _, arn := range h.certRows() {
		if strings.Contains(arn, "us-east-1") {
			t.Errorf("left in the inventory: %s", arn)
		}
	}
	if len(h.acm().certs) != 1 {
		t.Errorf("%d left", len(h.acm().certs))
	}
}

func TestACMDeleteConfirms(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{NonInteractive: true}, nil)
	c := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued})
	if err := h.run("acm", "certificate", "delete", c.arn); !ExitUsageErr(err) || !strings.Contains(err.Error(), "--yes") || len(h.acmCalls()) != 0 {
		t.Errorf("script without --yes = %v, calls %v", err, h.acmCalls())
	}
	if err := h.run("acm", "certificate", "delete"); err == nil || !strings.Contains(err.Error(), "arg") {
		t.Errorf("script without argument = %v", err)
	}
	h.rt.Flags.Offline = true
	if err := h.run("acm", "certificate", "delete", c.arn); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline = %v", err)
	}
	h.rt.Flags.Offline = false
	h.rt.Flags.NonInteractive, h.rt.Flags.NonInteractiveSet = false, true
	for _, answer := range []string{"n\n", "y\n"} {
		h.rt.Picker = prompttest.New(t, c.arn)
		h.rt.Stdin = strings.NewReader(answer)
		err := h.run("acm", "certificate", "delete")
		if answer == "n\n" && (!errors.Is(err, platform.ErrNothingToDo) || len(h.acm().certs) != 1) {
			t.Errorf("declined = %v", err)
		}
		if answer == "y\n" && (err != nil || len(h.acm().certs) != 0) {
			t.Errorf("confirmed = %v", err)
		}
	}
}

// The validation record is named when no certificate of the account needs
// it, in whatever region that one is.
func TestACMDeleteNamesTheValidationRecord(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{Yes: true, DryRun: true}, nil)
	h.ec2.find.regions = []string{"ap-east-1", "us-east-1"}
	old := h.addCert(&fakeCert{region: "us-east-1", domain: "*.example.com", names: []string{"*.example.com", "example.com"}, status: acmIssued})
	name, value := validationName("example.com")
	del := func(want, not string) {
		t.Helper()
		if err := h.run("acm", "certificate", "delete", old.arn); err != nil {
			t.Fatal(err)
		}
		out := h.stderr.String()
		if want != "" && strings.Count(out, want) != 1 || not != "" && strings.Contains(out, not) {
			t.Errorf("want %q, not %q:\n%s", want, not, out)
		}
	}
	// Not in the inventory: the command is given for the domain.
	bare := strings.TrimSuffix(name, ".")
	del("if it is in DNS, delete it with: polyctl dns delete example.com "+bare+" CNAME\n", "")

	db, err := h.rt.DB()
	if err != nil {
		t.Fatal(err)
	}
	rec := platform.Record{Name: bare, Type: "CNAME", Value: strings.TrimSuffix(value, ".")}
	if err := db.Upsert(context.Background(), inventory.Set{Platform: platform.Cloudflare, Profile: "cf", Type: platform.ResDNSRecord},
		platform.Resource{Type: platform.ResDNSRecord, ID: "r1", Name: rec.Name, ParentID: "z1", Domain: "example.com", Data: rec}, 0); err != nil {
		t.Fatal(err)
	}
	del("(cloudflare/cf); delete it with: polyctl dns delete example.com "+bare+" CNAME "+rec.Value+"\n", "if it is in DNS")

	// An expired certificate does not renew; a live one does, and another
	// region of the account shares the record.
	other := h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmExpired, keyAlg: "EC_secp384r1"})
	h.rt.Flags.Refresh = true
	if err := h.run("acm", "certificate", "list"); err != nil {
		t.Fatal(err)
	}
	h.rt.Flags.Refresh = false
	del("polyctl dns delete", "")
	// Issued since the last sync: the inventory is fresh but too old for
	// this question.
	other.status = acmIssued
	old1m := certsJustSynced
	t.Cleanup(func() { certsJustSynced = old1m })
	certsJustSynced = -1
	del("", "polyctl dns delete")
	// The region of the certificate is asked live.
	other.region = "us-east-1"
	other.arn = strings.Replace(other.arn, "ap-east-1", "us-east-1", 1)
	h.rt.Flags.Refresh = true
	if err := h.run("acm", "certificate", "list"); err != nil {
		t.Fatal(err)
	}
	h.rt.Flags.Refresh = false
	del("", "polyctl dns delete")
	// When that cannot be told, nothing is named.
	h.acm().errs = map[string]error{"ListCertificates": &fakeAPIError{"AccessDeniedException", "no"}}
	del("is not known, so they are not named", "polyctl dns delete")
	h.acm().errs = nil

	// An imported certificate has none.
	imp := h.addCert(&fakeCert{region: "us-east-1", domain: "imported.org", status: acmIssued, typ: acmImported})
	if err := h.run("acm", "certificate", "delete", imp.arn); err != nil || strings.Contains(h.stderr.String(), "validation record") {
		t.Errorf("imported: %v\n%s", err, h.stderr)
	}
	if len(h.acmWrites()) != 0 {
		t.Errorf("a dry run wrote %v", h.acmWrites())
	}
}

func TestACMCompletion(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{}, nil)
	h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", status: acmIssued})
	if err := h.run("acm", "certificate", "list"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"get", "delete"} {
		cmd, _, err := Command(h.rt).Find([]string{"acm", "certificate", name})
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := cmd.ValidArgsFunction(cmd, nil, ""); !slices.Equal(got, []string{"example.com"}) {
			t.Errorf("%s completion = %v", name, got)
		}
	}
}
