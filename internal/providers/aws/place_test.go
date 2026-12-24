package aws

import (
	"errors"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/route53domains"
	r53dtypes "github.com/aws/aws-sdk-go-v2/service/route53domains/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/gofika/polyctl/internal/app"
)

// Every message of the commands names the login with the account that holds
// the thing, once, and json carries the account.
func TestMessagesNameTheAccount(t *testing.T) {
	// The account of the profile prod of the shared files; the login is of
	// the profile default.
	const prod = "via aws/lab, account prod (" + acctProd + "), region eu-west-1"
	const main = "via aws/lab, account default (" + acctMain + "), region ap-east-1"
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"stop of api (i-0bbbbbbbbbbbbbbb2) requested " + prod + " (was running)", []string{"ec2", "instance", "stop", "api"}},
		{"dry run: would update instance/api (stop) " + prod, []string{"ec2", "instance", "stop", "api", "--dry-run"}},
		{"instance api " + prod, []string{"ec2", "instance", "delete", "api"}},
		{"volume vol-0777 (old-data) " + main, []string{"ec2", "volume", "delete", "vol-0777"}},
	} {
		h := newMultiHarness(t, app.Flags{Yes: true})
		h.addProdInstance("eu-west-1", running("i-0bbbbbbbbbbbbbbb2", "api"))
		h.addVolume("ap-east-1", &fakeVol{id: "vol-0777", name: "old-data", size: 8, typ: "gp3", state: "available"})
		args := tc.args
		if args[len(args)-1] == "--dry-run" {
			h.rt.Flags.DryRun, args = true, args[:len(args)-1]
		}
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if got := h.stderr.String(); !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "aws/lab") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		if rep := h.report(); rep.Target.Account == "" || rep.Target.AccountName == "" {
			t.Errorf("%v: target %+v", tc.args, rep.Target)
		}
	}

	h := newMultiHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.addProdInstance("eu-west-1", running("i-0ccccccccccccccc3", "web"))
	err := h.run("ec2", "instance", "get", "web")
	var amb *app.AmbiguousError
	if !errors.As(err, &amb) || !strings.Contains(err.Error(), strings.TrimPrefix(prod, "via ")+" (i-0ccccccccccccccc3, running)") ||
		!strings.Contains(err.Error(), strings.TrimPrefix(main, "via ")+" (i-0aaaaaaaaaaaaaaa1, running)") {
		t.Errorf("same name in two accounts = %v", err)
	}
}

func TestRecordMessagesNameTheAccount(t *testing.T) {
	const where = "via aws/lab, account " + acctMain
	for _, tc := range []struct {
		line string
		args []string
	}{
		{"zone other.org " + where, []string{"route53", "zone", "get", "other.org"}},
		{"zone other.org " + where, []string{"route53", "record", "list", "other.org"}},
		{"set www.other.org A to 192.0.2.1, 192.0.2.2 in zone other.org " + where, []string{"route53", "record", "upsert", "other.org", "www", "A", "192.0.2.1", "192.0.2.2"}},
		{"nameservers of example.com " + where, []string{"route53domains", "ns", "get", "example.com"}},
		{"nameservers of example.com set to ns1.example.net, ns2.example.net " + where, []string{"route53domains", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net"}},
	} {
		h, r53, r53d := dnsPickHarness(t)
		r53.zones = []r53types.HostedZone{hostedZone("Z3", "other.org", false)}
		r53d.summaries = []r53dtypes.DomainSummary{{DomainName: awssdk.String("example.com")}}
		r53d.details = map[string]*route53domains.GetDomainDetailOutput{"example.com": {DomainName: awssdk.String("example.com")}}
		(&multiHarness{awsHarness: h}).setMeta(metaAccountID, acctMain)
		if err := h.run(tc.args...); err != nil {
			t.Errorf("%v: %v", tc.args, err)
		}
		if got := h.stderr.String(); !strings.Contains("\n"+got, "\n"+tc.line+"\n") || strings.Count(got, "aws/lab") != 1 {
			t.Errorf("%v: stderr %q, want the line %q", tc.args, got, tc.line)
		}
		if got := h.stdout.String(); !strings.Contains(got, `"account": "`+acctMain+`"`) {
			t.Errorf("%v: no account in %s", tc.args, got)
		}
	}
}

// A login with keys entered by hand does not record its account: the
// target of a change has it all the same, asked once from sts.
func TestReportNamesTheAccountOfKeys(t *testing.T) {
	for _, args := range [][]string{
		{"ec2", "security-group", "delete", "old"},
		{"ec2", "instance", "stop", "web"},
		{"ec2", "volume", "delete", "vol-0777"},
		{"rds", "instance", "stop", "db1"},
		{"ec2", "key-pair", "ensure", "laptop"},
		{"acm", "certificate", "request", "new.example.com", "--no-wait"},
	} {
		for _, dry := range []bool{true, false} {
			h := newAWSHarness(t, app.Flags{Yes: true, DryRun: dry}, nil)
			who := &fakeSTS{out: &sts.GetCallerIdentityOutput{Account: awssdk.String(fakeAccountID)}}
			newSTS = func(awssdk.Config) stsAPI { return who }
			h.add("ap-east-1", &fakeKeyPair{name: "laptop", id: "key-1"})
			h.addSG("ap-east-1", &fakeSG{id: "sg-0old", name: "old"})
			h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
			h.addVolume("ap-east-1", &fakeVol{id: "vol-0777", name: "old-data", size: 8, typ: "gp3", state: "available"})
			h.addDB("ap-east-1", "db1", "available")
			if err := h.run(args...); err != nil {
				t.Errorf("%v: %v", args, err)
				continue
			}
			if at := h.report().Target; at.Account != fakeAccountID || at.Profile != "lab" {
				t.Errorf("%v (dry run %v): target %+v", args, dry, at)
			}
			if got := h.stderr.String(); strings.Contains(got, "aws/lab") && !strings.Contains(got, "aws/lab, account "+fakeAccountID) {
				t.Errorf("%v: stderr %q", args, got)
			}
		}
	}
}

// The title of a list names the region its rows were read from: the one of
// the account of --account, none when the accounts are read in different
// ones. A list without rows has no ACCOUNT column, so its title names the
// account of --account.
func TestListTitlesOfSeveralAccounts(t *testing.T) {
	const prod = " via aws/lab, account prod (" + acctProd + ")"
	lists := []struct {
		what   string
		region bool
		args   []string
	}{
		{"snapshots", true, []string{"ec2", "snapshot", "list"}},
		{"volumes", true, []string{"ec2", "volume", "list"}},
		{"instances", true, []string{"ec2", "instance", "list"}},
		{"matching instances", true, []string{"ec2", "instance", "list", "--state", "running"}},
		{"key pairs", true, []string{"ec2", "key-pair", "list"}},
		{"security groups", true, []string{"ec2", "security-group", "list"}},
		{"security groups", true, []string{"ec2", "security-group", "list", "--name", "x"}},
		{"target groups", true, []string{"elbv2", "target-group", "list"}},
		{"load balancers", true, []string{"elbv2", "load-balancer", "list"}},
		{"certificates", true, []string{"acm", "certificate", "list"}},
		{"RDS instances", true, []string{"rds", "instance", "list"}},
		{"CloudFront distributions", false, []string{"cloudfront", "distribution", "list"}},
	}
	for _, l := range lists {
		in := func(region string) string {
			if l.region && region != "" {
				return ", region " + region
			}
			return ""
		}
		h := newMultiHarness(t, app.Flags{Output: "table"})
		h.ec2.regions, h.prod.regions = map[string][]*fakeKeyPair{}, map[string][]*fakeKeyPair{}
		if err := h.run(l.args...); err != nil {
			t.Errorf("%v: %v", l.args, err)
		}
		if got, want := h.stderr.String(), "no "+l.what+" via aws/lab\n"; got != want {
			t.Errorf("%v: %q, want %q", l.args, got, want)
		}
		if err := h.run(append([]string{"--account", "prod"}, l.args...)...); err != nil {
			t.Errorf("%v --account prod: %v", l.args, err)
		}
		got := strings.Replace(h.stderr.String(), " (local inventory)", "", 1)
		if want := "no " + l.what + prod + in("eu-west-1") + "\n"; got != want {
			t.Errorf("%v --account prod: %q, want %q", l.args, got, want)
		}
	}

	// With rows, the folded ACCOUNT column says the account. Each account
	// is read in the region of its own profile.
	h := newMultiHarness(t, app.Flags{Output: "table"})
	inProd := &awsHarness{t: t, ec2: h.prod}
	inProd.addVolume("eu-west-1", &fakeVol{id: "vol-0prod", name: "data", size: 8})
	inProd.addSnap("eu-west-1", &fakeSnap{id: "snap-0prod", volID: "vol-0prod", size: 8})
	inProd.addCert(&fakeCert{arn: "arn:aws:acm:us-east-1:" + acctProd + ":certificate/11111111-2222-3333-4444-555555555555", region: "us-east-1", domain: "www.example.com", status: acmIssued, keyAlg: "RSA_2048"})
	for _, tc := range []struct {
		pin, head string
		args      []string
	}{
		{"", "1 volume via aws/lab, account prod, az eu-west-1a", []string{"ec2", "volume", "list"}},
		{"prod", "1 volume via aws/lab, region eu-west-1, account prod, az eu-west-1a", []string{"ec2", "volume", "list"}},
		{"", "1 snapshot via aws/lab, account prod", []string{"ec2", "snapshot", "list"}},
		{acctProd, "1 snapshot via aws/lab, region eu-west-1, account prod", []string{"ec2", "snapshot", "list"}},
		{"", "1 certificate via aws/lab, account prod, region us-east-1", []string{"acm", "certificate", "list", "--region", "us-east-1"}},
		{"default", "no certificates via aws/lab, account default (" + acctMain + "), region us-east-1", []string{"acm", "certificate", "list", "--region", "us-east-1"}},
	} {
		args := tc.args
		if tc.pin != "" {
			args = append([]string{"--account", tc.pin}, args...)
		}
		if err := h.run(args...); err != nil || h.stderr.String() != tc.head+"\n" {
			t.Errorf("%v --account %q: %v, %q, want %q", tc.args, tc.pin, err, h.stderr.String(), tc.head)
		}
	}
}
