package aws

import (
	"context"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestInstanceListNamesTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Account = "", "" }()
	if err := h.run("ec2", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var res instanceResult
	h.jsonOut(&res)
	if len(res.Instances) != 2 {
		t.Fatalf("instances = %+v", res.Instances)
	}
	g := instanceGridOf(viewOf(context.Background(), h.rt, "lab", "ap-east-1"), res.Instances)
	cells := map[string]string{}
	for _, r := range g.Rows {
		cells[r[1]] = r[0]
	}
	if g.Headers[0] != headerAccount || cells["i-0aaaaaaaaaaaaaaa1"] != "default" || cells["i-0bbbbbbbbbbbbbbb2"] != "prod" {
		t.Errorf("grid = %v %v", g.Headers, g.Rows)
	}
	// --account lists that account alone.
	h.rt.Flags.Account = "prod"
	if err := h.run("ec2", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); strings.Contains(out, "i-0aaaaaaaaaaaaaaa1") || !strings.Contains(out, "i-0bbbbbbbbbbbbbbb2") {
		t.Errorf("--account prod list:\n%s", out)
	}
	// A filter is asked live of every account.
	h.rt.Flags.Account = ""
	if err := h.run("ec2", "instance", "list", "--state", "running"); err != nil {
		t.Fatal(err)
	}
	if out := h.stdout.String(); !strings.Contains(out, "i-0aaaaaaaaaaaaaaa1") || !strings.Contains(out, "i-0bbbbbbbbbbbbbbb2") {
		t.Errorf("live list:\n%s", out)
	}
}

func TestFindNamesTheAccountOfEachMatch(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "web"))
	if _, err := h.syncInstances(); err != nil {
		t.Fatal(err)
	}
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	q, err := platform.ParseFindQuery("web")
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.rt.Find(context.Background(), app.FindRequest{Query: q})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range res.Matches {
		got[m.ID] = m.Account
	}
	if got["i-0aaaaaaaaaaaaaaa1"] != acctMain || got["i-0bbbbbbbbbbbbbbb2"] != acctProd {
		t.Errorf("accounts of the matches = %v", got)
	}
}

