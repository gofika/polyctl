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

func TestInvalidationPath(t *testing.T) {
	for in, want := range map[string]string{
		"/index.html": "/index.html", "images/*": "/images/*", "/*": "/*", "*": "/*", " /a ": "/a",
		"/a b": "/a%20b", "/caf\u00e9": "/caf%C3%A9", "/a%20b": "/a%20b", "/a?x=1&y=2": "/a?x=1&y=2", "/a[1]": "/a%5B1%5D", `/a\b"`: "/a%5Cb%22", "/A": "/A",
		"/img?src=https://a.example.com/x.png": "/img?src=https://a.example.com/x.png", "img?src=https://a.example.com/x.png": "/img?src=https://a.example.com/x.png",
	} {
		if got, err := invalidationPath(in); err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "  ", "/~joe/x", "/%7Ejoe", "https://www.example.com/a", "HTTP://www.example.com/a", "/" + strings.Repeat("a", maxInvalidationPath)} {
		if _, err := invalidationPath(in); !isUsage(err) {
			t.Errorf("%.20q = %v", in, err)
		}
	}
}

func TestInvalidationCreate(t *testing.T) {
	h, clk := newCFHarness(t, app.Flags{})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.cf().deployReads = 2
	if err := h.run("cloudfront", "invalidation", "create", "www.example.com", "index.html", "/a*b", "/index.html"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/invalidation created 2 paths: /index.html /a*b; Completed")
	if id := h.report().Changes[0].ID; id != "INEW1" || len(clk.slept) != 2 {
		t.Errorf("id %s, slept %v", id, clk.slept)
	}
	if got := d.invalidations[0].inv.InvalidationBatch.Paths; strings.Join(got.Items, " ") != "/index.html /a*b" || *got.Quantity != 2 {
		t.Errorf("paths = %v", got)
	}
	if !strings.Contains(h.stderr.String(), "only a * at the end") {
		t.Errorf("stderr = %s", h.stderr)
	}
	// Each run is another one.
	if err := h.run("cloudfront", "invalidation", "create", "E1", "/*", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/invalidation created 1 path: /*; InProgress")
	if len(d.invalidations) != 2 || len(clk.slept) != 2 {
		t.Errorf("%d invalidations, slept %v", len(d.invalidations), clk.slept)
	}
	h.cf().deployReads = 10000
	err := h.run("cloudfront", "invalidation", "create", "E1", "/*", "--timeout", "30s")
	if _, ok := errors.AsType[*platform.WaitTimeoutError](err); !ok {
		t.Errorf("timeout = %v", err)
	}
	if ch := h.report().Changes; len(ch) != 1 || ch[0].Action != platform.Failed || ch[0].ID == "" {
		t.Errorf("timeout changes = %+v", ch)
	}
	n := len(d.invalidations)
	h.rt.Flags.DryRun = true
	if err := h.run("cloudfront", "invalidation", "create", "E1", "/*"); err != nil {
		t.Fatal(err)
	}
	wantChanges(t, h.report(), "distribution/www.example.com/invalidation would_create 1 path: /*")
	h.rt.Flags.DryRun = false
	for _, args := range [][]string{{"E1"}, {}, {"E1", "/~x"}} {
		if err := h.run(append([]string{"cloudfront", "invalidation", "create"}, args...)...); err == nil {
			t.Errorf("%v was accepted", args)
		}
	}
	if err := h.run("cloudfront", "invalidation", "create", "nope.example.com", "/*"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if len(d.invalidations) != n {
		t.Error("something was written")
	}
}

func TestInvalidationCreateInteractive(t *testing.T) {
	h, _ := newCFHarness(t, app.Flags{NonInteractiveSet: true})
	d := h.ec2.addDist(fakeAccountID, "E1", "www.example.com")
	h.rt.Picker = prompttest.New(t, prompttest.Label("E1"), "/~bad", prompttest.KeepDefault{})
	if err := h.run("cloudfront", "invalidation", "create"); err != nil {
		t.Fatal(err)
	}
	if len(d.invalidations) != 1 || d.invalidations[0].inv.InvalidationBatch.Paths.Items[0] != "/*" {
		t.Errorf("invalidations = %+v", d.invalidations)
	}
}
