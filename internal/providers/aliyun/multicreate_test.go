package aliyun

import (
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
)

// twoAccountNet is the multi-account harness with, in each account x (a
// for 1001, b for 1002), the VPC vpc-x (net-x) and its security group
// sg-x (web-x).
func twoAccountNet(t *testing.T, flags app.Flags) (*harness, map[string]netFakes) {
	t.Helper()
	h := newMultiHarness(t, flags, nil)
	fakes := perAccount(t, h, func(api *fakeAPI) netFakes {
		net := newFakeNet(t, api)
		return netFakes{net: net, alb: newFakeALB(t, api, net)}
	})
	for key, x := range map[string]string{"LTAIa": "a", "LTAIb": "b"} {
		f := fakes[key]
		f.net.addVPCFull("vpc-"+x, "net-"+x, "10.0.0.0/16", false)
		f.net.addGroup("sg-"+x, "web-"+x, "vpc-"+x)
	}
	return h, fakes
}

// A create in a VPC that exists goes to the account of that VPC: no
// account is asked for (exit code 5 in scripts before).
func TestMultiAccountCreateInAVPCFollowsItsAccount(t *testing.T) {
	for _, args := range [][]string{
		{"ecs", "security-group", "create", "new-sg", "--vpc", "vpc-b"},
		{"alb", "server-group", "create", "g-new", "--vpc", "net-b", "--protocol", "HTTP"},
		{"alb", "load-balancer", "create", "lb-new", "--vpc", "vpc-b",
			"--zone-mapping", "cn-shanghai-b:vsw-1:eip-1", "--zone-mapping", "cn-shanghai-c:vsw-2:eip-2"},
	} {
		h, _ := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v\n%s", args, err, h.stderr.String())
			continue
		}
		if !strings.Contains(h.stdout.String(), "new") {
			t.Errorf("%v: stdout = %s", args, h.stdout.String())
		}
	}
}

// An ensure of a security group that exists finds the account that holds
// it: by id, by name in a VPC, by name in the default VPC; a new group
// goes to the account of its VPC. No account is asked for (exit code 5 in
// scripts before).
func TestMultiAccountSecurityGroupEnsureFindsTheAccount(t *testing.T) {
	for _, args := range [][]string{
		{"ecs", "security-group", "ensure", "sg-b"},
		{"ecs", "security-group", "ensure", "web-b", "--vpc", "vpc-b"},
		{"ecs", "security-group", "ensure", "new-sg", "--vpc", "net-b"},
		{"ecs", "security-group", "ensure", "web-b"},
	} {
		h, fakes := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
		// Each account has its default VPC; only b holds web-b in it.
		addDefaultVPCs(fakes)
		fakes["LTAIb"].net.addGroup("sg-db", "web-b", "vpc-db")
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v\n%s", args, err, h.stderr.String())
		}
	}
	// A new group in the default VPC that both accounts have is a choice
	// of the account.
	h, fakes := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
	addDefaultVPCs(fakes)
	var amb *app.AmbiguousError
	if err := h.run("ecs", "security-group", "ensure", "brand-new"); !errors.As(err, &amb) {
		t.Errorf("new group with two default VPCs = %v, want a choice", err)
	}
}

// addDefaultVPCs gives each account of twoAccountNet the VPC
// naming.aliyun_vpc names for its region: vpc-da (cn-beijing-vpc) and
// vpc-db (cn-shanghai-vpc).
func addDefaultVPCs(fakes map[string]netFakes) {
	fakes["LTAIa"].net.addVPCFull("vpc-da", "cn-beijing-vpc", "10.1.0.0/16", false)
	fakes["LTAIb"].net.addVPCFull("vpc-db", "cn-shanghai-vpc", "10.1.0.0/16", false)
}

// load-balancer ensure works in the account of --service, which holds the
// VPC of the load balancer: no account is asked for (exit code 5 in
// scripts before).
func TestMultiAccountALBEnsureFollowsTheInstance(t *testing.T) {
	h, fakes := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
	fakes["LTAIb"].net.addInstance("i-b", "site-b", "vpc-b")
	if err := h.run("alb", "load-balancer", "ensure", "example.com", "--service", "site-b", "--listener", "http:80"); err != nil {
		t.Fatalf("ensure: %v\n%s", err, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "lb-example-com") {
		t.Errorf("stdout = %s", out)
	}
}

// key-pair ensure uses the account that holds the key pair, by name or by
// key: no account is asked for (exit code 5 in scripts before).
func TestMultiAccountKeyPairEnsureFindsTheAccount(t *testing.T) {
	line := testKey(t, "ed25519")
	for _, args := range [][]string{
		{"ecs", "key-pair", "ensure", "ops-b"},
		{"ecs", "key-pair", "ensure", "--ssh-key", line},
	} {
		h, fakes := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
		fakes["LTAIb"].net.addKeyPair("ops-b", md5Hex(t, line), "2026-11-17T13:54Z")
		if err := h.run(args...); err != nil {
			t.Errorf("%v: %v\n%s", args[:3], err, h.stderr.String())
			continue
		}
		if out := h.stdout.String(); !strings.Contains(out, "ops-b") {
			t.Errorf("%v: stdout = %s", args[:3], out)
		}
	}
}

// A certificate upload of a name a profile already holds reuses it there,
// with two profiles and no --profile: no profile is asked for (exit code
// 5 in scripts before).
func TestCASUploadFindsTheProfileOfTheCertificate(t *testing.T) {
	h, f, _ := casHarness(t, app.Flags{NonInteractive: true})
	f.add(9000100, "upload_example.com_x", "2027-02-01")
	h.addEmptyProfile()
	certPath, keyPath, _ := writePEM(t, 90, false)
	if err := h.run("cas", "certificate", "upload", "upload_example.com_x", "--cert", certPath, "--key", keyPath); err != nil {
		t.Fatalf("upload: %v\n%s", err, h.stderr.String())
	}
	if len(f.uploads) != 0 {
		t.Errorf("uploads = %d, want the certificate reused", len(f.uploads))
	}
}

// An instance ensure of an instance an account holds works there: no
// account is asked for (exit code 5 in scripts before).
func TestMultiAccountInstanceEnsureFindsTheAccount(t *testing.T) {
	h, fakes := twoAccountNet(t, app.Flags{NonInteractive: true, DryRun: true})
	fakes["LTAIb"].net.addInstance("i-b", "site-b", "vpc-b")
	if err := h.run("ecs", "instance", "ensure", "--region", "cn-shanghai", "site-b", "--eip=false"); err != nil {
		t.Fatalf("ensure: %v\n%s", err, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "instance/site-b") {
		t.Errorf("stdout = %s", out)
	}
}
