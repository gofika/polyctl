package aws

import (
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/cert/certtest"
	"github.com/gofika/polyctl/internal/platform"
)

// With several profiles, a request of a certificate one profile holds
// reuses it there, and a re-import goes to the profile that holds the
// certificate imported before: neither asks for a profile (exit code 5
// in scripts).
func TestACMRequestAndImportGoToTheProfileThatHoldsTheCertificate(t *testing.T) {
	h, _ := newACMHarness(t, app.Flags{NonInteractive: true}, nil)
	h.addProfile(t)
	held := h.addCert(&fakeCert{region: "ap-east-1", domain: "*.example.com", names: []string{"*.example.com", "example.com"}, status: acmIssued, notAfter: expires(2030), keyAlg: "EC_secp384r1"})
	if err := h.run("acm", "certificate", "request", "example.com", "--no-wait"); err != nil {
		t.Fatalf("request: %v\n%s", err, h.stderr.String())
	}
	if out := h.requestOut(); out.ARN != held.arn || out.Target.Profile != "lab" || len(h.acm().requests) != 0 {
		t.Errorf("request = %+v, requests %d", out, len(h.acm().requests))
	}

	h, _ = newACMHarness(t, app.Flags{NonInteractive: true, Profile: "lab"}, nil)
	ca := certtest.New("Test Issuer")
	b, _, _ := issue(t, ca, "example.org", nil, time.Now().Add(90*24*time.Hour))
	storeBundle(t, h, b)
	if err := h.run("acm", "certificate", "import", "example.org"); err != nil {
		t.Fatalf("first import: %v\n%s", err, h.stderr.String())
	}
	arn := h.importOut().ARN
	// A new run, with a second profile and without --profile.
	h.addProfile(t)
	h.newRun()
	h.resetACM()
	if err := h.run("acm", "certificate", "import", "example.org"); err != nil {
		t.Fatalf("import again: %v\n%s", err, h.stderr.String())
	}
	out := h.importOut()
	if out.ARN != arn || out.Target.Profile != "lab" || len(out.Changes) == 0 || out.Changes[0].Action != platform.Unchanged {
		t.Errorf("import again = %+v", out)
	}
}

// newRun replaces the runtime of the harness with a new one, as a new
// run of polyctl: nothing settled by the earlier runs is kept.
func (h *awsHarness) newRun() {
	h.t.Helper()
	h.rt = app.New(app.Flags{ConfigDir: h.dir, Output: "json", NonInteractive: true, NonInteractiveSet: true}, strings.NewReader(""), h.stdout, h.stderr)
	if err := h.rt.Init(); err != nil {
		h.t.Fatal(err)
	}
	// The cleanup closes this runtime, not the one h.rt names at the end.
	rt := h.rt
	h.t.Cleanup(func() { _ = rt.Close() })
}
