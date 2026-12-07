package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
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
	// A name is looked up in every enabled account: only prod holds it.
	if s, err = openSGScope(context.Background(), h.rt, "api", ""); err != nil || s.target().Account != acctProd {
		t.Errorf("name scope = %+v, %v", s, err)
	}
}

func TestSecurityGroupIDWithRegionIsFoundInItsAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.prod.mu.Lock()
	h.prod.sg.init()
	h.prod.sg.byRegion["eu-west-1"] = append(h.prod.sg.byRegion["eu-west-1"], &fakeSG{id: "sg-0bbbbbbbbbbbbbbb2", name: "api", vpc: "vpc-0b", desc: "api"})
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	s, err := openSGScope(context.Background(), h.rt, "sg-0bbbbbbbbbbbbbbb2", "eu-west-1")
	if err != nil || s.target().Account != acctProd || s.region != "eu-west-1" {
		t.Fatalf("id --region scope = %+v, %v", s, err)
	}
	// An id no enabled account holds is not found.
	if _, err = openSGScope(context.Background(), h.rt, "sg-0ccccccccccccccc3", "eu-west-1"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("unknown id = %v, want not found", err)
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

func TestCertDeployDiscoversEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.addCert(&fakeCert{region: "ap-east-1", domain: "example.com", typ: acmImported, status: "ISSUED"})
	moved := h.addCert(&fakeCert{arn: "arn:aws:acm:eu-west-1:" + acctProd + ":certificate/22222222-0000-0000-0000-000000000001", region: "eu-west-1",
		domain: "example.org", typ: acmImported, status: "ISSUED"})
	h.ec2.mu.Lock()
	h.ec2.acm.certs = h.ec2.acm.certs[:1]
	h.ec2.mu.Unlock()
	h.prod.mu.Lock()
	h.prod.acm.certs = append(h.prod.acm.certs, moved)
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	ctx := context.Background()
	c, _, err := openClient(ctx, h.rt)
	if err != nil {
		t.Fatal(err)
	}
	targets, _, err := acmDeployer{}.Discover(ctx, &platform.DeployAccount{Profile: "lab", Client: c}, platform.DeployOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range targets {
		got[tg.Region] = tg.Attrs["account"]
	}
	if got["ap-east-1"] != acctMain || got["eu-west-1"] != acctProd {
		t.Errorf("targets by region = %v", got)
	}
}

// An ARN opens the account it names even before any lookup has told
// which accounts the login reaches; an ARN of an account no login
// reaches is not found, not looked up in the home account.
func TestELBARNOpensItsAccountBeforeAnyLookup(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	arn := "arn:aws:elasticloadbalancing:eu-west-1:" + acctProd + ":loadbalancer/app/api-lb/1"
	h.prod.mu.Lock()
	h.prod.elb.init()
	h.prod.elb.lbs["eu-west-1"] = append(h.prod.elb.lbs["eu-west-1"], &fakeLB{attrs: map[string]string{}, lb: elbtypes.LoadBalancer{
		LoadBalancerArn: awssdk.String(arn), LoadBalancerName: awssdk.String("api-lb"), Type: "application", Scheme: "internet-facing",
		VpcId: awssdk.String("vpc-0b"), DNSName: awssdk.String("api-lb-1.eu-west-1.elb.amazonaws.com"), State: &elbtypes.LoadBalancerState{Code: "active"}}})
	h.prod.mu.Unlock()
	ctx := context.Background()
	s, lb, err := resolveLB(ctx, h.rt, arn, "")
	if err != nil {
		t.Fatalf("by ARN with an empty memo: %v", err)
	}
	if lb.ID != arn || s.target().Account != acctProd {
		t.Errorf("api-lb = %s in account %s", lb.ID, s.target().Account)
	}
	other := "arn:aws:elasticloadbalancing:eu-west-1:333333333333:loadbalancer/app/api-lb/1"
	if _, _, err := resolveLB(ctx, h.rt, other, ""); !errors.Is(err, platform.ErrNotFound) || !strings.Contains(err.Error(), "333333333333") {
		t.Errorf("ARN of an unreached account = %v, want not found naming it", err)
	}
}

// Picking an existing security group or target group on a terminal lists
// those of every enabled account, with no question of an account first.
func TestGroupPicksCoverEveryAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: false, NonInteractiveSet: true})
	h.addSG("ap-east-1", &fakeSG{id: "sg-0aaa0000", name: "web", vpc: "vpc-0abc", desc: "main group"})
	tgARN := "arn:aws:elasticloadbalancing:eu-west-1:" + acctProd + ":targetgroup/api/1"
	h.prod.mu.Lock()
	h.prod.sg.init()
	h.prod.sg.byRegion["eu-west-1"] = append(h.prod.sg.byRegion["eu-west-1"], &fakeSG{id: "sg-0bbb0000", name: "api", vpc: "vpc-0b", desc: "prod group"})
	h.prod.elb.init()
	h.prod.elb.tgs["eu-west-1"] = append(h.prod.elb.tgs["eu-west-1"], &fakeTG{tg: elbtypes.TargetGroup{
		TargetGroupArn: awssdk.String(tgARN), TargetGroupName: awssdk.String("api"),
		Protocol: "TCP", Port: awssdk.Int32(80), VpcId: awssdk.String("vpc-0b"), TargetType: "instance"}})
	h.prod.mu.Unlock()

	p := prompttest.New(t, "sg-0bbb0000")
	h.rt.Picker = p
	if err := h.run("ec2", "security-group", "get"); err != nil {
		t.Fatalf("security-group get: %v\n%s", err, h.stderr.String())
	}
	if len(p.Asked) != 1 {
		t.Errorf("asked %+v, want the group alone", p.Asked)
	}
	if v := prompttest.Values(p.Find("Security group").Options); v != "sg-0aaa0000 sg-0bbb0000" {
		t.Errorf("offered %q, want the groups of both accounts", v)
	}
	if !strings.Contains(h.stdout.String(), "sg-0bbb0000") {
		t.Errorf("get printed:\n%s", h.stdout.String())
	}

	p = prompttest.New(t, tgARN)
	h.rt.Picker = p
	if err := h.run("elbv2", "target-group", "get"); err != nil {
		t.Fatalf("target-group get: %v\n%s", err, h.stderr.String())
	}
	if v := prompttest.Values(p.Find("Target group").Options); v != tgARN {
		t.Errorf("offered %q, want the group of prod", v)
	}
}
