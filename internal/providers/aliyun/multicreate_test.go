package aliyun

import (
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
