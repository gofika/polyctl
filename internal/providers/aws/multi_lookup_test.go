package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/gofika/polyctl/internal/app"
)

func TestInstanceLookupSearchesEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
	h.addProdInstance("eu-west-1", running("i-0ccccccccccccccc3", "web"))
	ctx := context.Background()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Account = "", "" }()

	l, err := resolveInstance(ctx, h.rt, "api", "", false)
	if err != nil {
		t.Fatal(err)
	}
	if l.account != acctProd || l.region != "eu-west-1" || l.target().Account != acctProd {
		t.Errorf("api = account %s region %s", l.account, l.region)
	}

	// The same name in two accounts is ambiguous, with a hint to --account.
	_, err = resolveInstance(ctx, h.rt, "web", "", false)
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || !strings.Contains(amb.Hint, "--account") {
		t.Fatalf("web in two accounts = %v, want ambiguous (exit code 5) with an --account hint", err)
	}
	h.rt.Flags.Account = "prod"
	if l, err = resolveInstance(ctx, h.rt, "web", "", false); err != nil || l.account != acctProd {
		t.Fatalf("web --account prod = %+v, %v", l, err)
	}
}

func TestSecurityGroupIDIsFoundInItsAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.prod.mu.Lock()
	h.prod.sg.init()
	h.prod.sg.byRegion["eu-west-1"] = append(h.prod.sg.byRegion["eu-west-1"], &fakeSG{id: "sg-0bbbbbbbbbbbbbbb2", name: "api", vpc: "vpc-0b", desc: "api"})
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	s, err := openSGScope(context.Background(), h.rt, "sg-0bbbbbbbbbbbbbbb2", "")
	if err != nil {
		t.Fatal(err)
	}
	if s.target().Account != acctProd || s.region != "eu-west-1" {
		t.Errorf("scope = %+v (account %s)", s, s.target().Account)
	}
	// A name is looked up in the default account.
	if s, err = openSGScope(context.Background(), h.rt, "api", ""); err != nil || s.target().Account != acctMain {
		t.Errorf("name scope = %+v, %v", s, err)
	}
}

func TestLoadBalancerLookupSearchesEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	arn := "arn:aws:elasticloadbalancing:eu-west-1:" + acctProd + ":loadbalancer/app/api-lb/1"
	h.prod.mu.Lock()
	h.prod.elb.init()
	h.prod.elb.lbs["eu-west-1"] = append(h.prod.elb.lbs["eu-west-1"], &fakeLB{attrs: map[string]string{}, lb: elbtypes.LoadBalancer{
		LoadBalancerArn: awssdk.String(arn), LoadBalancerName: awssdk.String("api-lb"), Type: "application", Scheme: "internet-facing",
		VpcId: awssdk.String("vpc-0b"), DNSName: awssdk.String("api-lb-1.eu-west-1.elb.amazonaws.com"), State: &elbtypes.LoadBalancerState{Code: "active"}}})
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	ctx := context.Background()
	s, lb, err := resolveLB(ctx, h.rt, "api-lb", "")
	if err != nil {
		t.Fatal(err)
	}
	if lb.ID != arn || s.target().Account != acctProd {
		t.Errorf("api-lb = %s in account %s", lb.ID, s.target().Account)
	}
	// An ARN opens the account it names.
	if s, err = openELBScope(ctx, h.rt, "", arn); err != nil || s.target().Account != acctProd || s.region != "eu-west-1" {
		t.Errorf("ARN scope = %+v, %v", s, err)
	}
}

func TestRDSLookupSearchesEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	d := h.addDB("eu-west-1", "orders", "available")
	h.ec2.mu.Lock()
	h.ec2.rds.dbs = nil
	h.ec2.mu.Unlock()
	h.prod.mu.Lock()
	h.prod.rds.dbs = append(h.prod.rds.dbs, d)
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	ctx := context.Background()
	l, err := resolveDB(ctx, h.rt, "orders", "")
	if err != nil {
		t.Fatal(err)
	}
	if l.target().Account != acctProd || l.region != "eu-west-1" {
		t.Errorf("orders = account %s region %s", l.target().Account, l.region)
	}
	// With --region, every account of the login is asked.
	if l, err = resolveDB(ctx, h.rt, "orders", "eu-west-1"); err != nil || l.target().Account != acctProd {
		t.Errorf("orders --region = %+v, %v", l, err)
	}
}
