package aws

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestInvalidationList(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	d := h.prod.addDist(acctProd, "E1", "www.example.com")
	h.prod.addDist(acctProd, "E2", "empty.example.com")
	for i := range 5 {
		d.addInvalidation(fmt.Sprintf("I%d", i), i/4, "/*")
	}
	h.prod.cf.pageSize = 2
	if err := h.run("cloudfront", "invalidation", "list", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	var rows []cfInvalidationRow
	h.jsonOut(&rows)
	if len(rows) != 5 || h.prod.cf.count("ListInvalidations") != 3 {
		t.Fatalf("%d rows, %d pages", len(rows), h.prod.cf.count("ListInvalidations"))
	}
	if r := rows[0]; r.ID != "I4" || r.Status != "InProgress" || r.Profile != "lab" || r.Distribution != "E1" || r.Account != acctProd || r.CreatedAt == nil {
		t.Errorf("newest = %+v", r)
	}
	if err := h.run("cloudfront", "invalidation", "list", "E2"); err != nil || strings.TrimSpace(h.stdout.String()) != "[]" || !strings.Contains(h.stderr.String(), "no invalidations of empty.example.com") {
		t.Errorf("none: %v %s %s", err, h.stdout, h.stderr)
	}
	if err := h.run("cloudfront", "invalidation", "list", "nope.example.com"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("no such distribution = %v", err)
	}
	if err := h.run("cloudfront", "invalidation", "list"); err == nil {
		t.Error("no name in a script")
	}
	h.rt.Flags.Offline = true
	if err := h.run("cloudfront", "invalidation", "list", "E1"); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline = %v", err)
	}
}

func TestInvalidationListOfOneProfileOfTwo(t *testing.T) {
	h := newAWSHarness(t, app.Flags{}, nil)
	h.addProfile(t)
	h.ec2.addDist(fakeAccountID, "E1", "www.example.com").addInvalidation("I1", 0, "/a")
	h.rt.Flags.Profile = "prod"
	if err := h.run("cloudfront", "invalidation", "list", "www.example.com"); err != nil {
		t.Fatal(err)
	}
	var rows []cfInvalidationRow
	h.jsonOut(&rows)
	if len(rows) != 1 || rows[0].Profile != "prod" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestInvalidationGet(t *testing.T) {
	h := newAWSHarness(t, app.Flags{NonInteractiveSet: true}, nil)
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	d.addInvalidation("I1", 0, "/index.html", "/img/*")
	d.addInvalidation("I2", 1, "/*")
	get := func(args ...string) cfInvalidationDetail {
		t.Helper()
		if err := h.run(append([]string{"cloudfront", "invalidation", "get"}, args...)...); err != nil {
			t.Fatal(err)
		}
		var v cfInvalidationDetail
		h.jsonOut(&v)
		return v
	}
	if v := get("www.example.com", "I1"); v.Status != "Completed" || strings.Join(v.Paths, ",") != "/index.html,/img/*" || v.CallerReference != "inv-I1" || v.Profile != "lab" {
		t.Errorf("I1 = %+v", v)
	}
	// The status moves on with the reads.
	if a, b := get("E1", "I2"), get("E1", "I2"); a.Status != "InProgress" || b.Status != "Completed" {
		t.Errorf("I2 = %s, then %s", a.Status, b.Status)
	}
	if err := h.run("cloudfront", "invalidation", "get", "E1", "I9"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("missing = %v", err)
	}
	// What is left out is chosen from lists.
	p := prompttest.New(t, "I1", prompttest.Label("www.example.com"), "I2")
	h.rt.Picker = p
	if v := get("www.example.com"); v.ID != "I1" {
		t.Errorf("picked id = %+v", v)
	}
	if v := get(); v.ID != "I2" {
		t.Errorf("picked both = %+v", v)
	}
	if len(p.Asked) != 3 || !strings.HasPrefix(p.Asked[0].Options[0].Label, "2026-12-01T00:0") {
		t.Errorf("asked = %+v", p.Asked)
	}
}
