package aliyun

import (
	"errors"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// A command on something that exists, left without its argument on a
// terminal, lists the candidates of every enabled account in one list,
// each with its place, and never asks for the account first: the pick
// settles the account the command works in.
func TestMultiAccountPicksListEveryAccount(t *testing.T) {
	t.Setenv(app.EnvNonInteractive, "")
	h := newMultiHarness(t, app.Flags{NonInteractive: false}, nil)
	fakes := perAccount(t, h, func(api *fakeAPI) netFakes {
		net := newFakeNet(t, api)
		return netFakes{net: net, alb: newFakeALB(t, api, net)}
	})
	for key, x := range map[string]string{"LTAIa": "a", "LTAIb": "b"} {
		f := fakes[key]
		f.net.addVPCFull("vpc-"+x, "net-"+x, "10.0.0.0/16", false)
		f.net.addVSwitch("vsw-"+x, "sw-"+x, "vpc-"+x, "cn-shanghai-b", "10.0.0.0/24")
		f.alb.addGroup("sgp-"+x, "group-"+x, "HTTP", "vpc-"+x)
		f.alb.addACL("acl-"+x, "acl-"+x)
		f.alb.addLB("alb-"+x, "lb-"+x, "vpc-"+x, "Active")
		f.alb.addListener("lsn-"+x, "alb-"+x, "HTTP", 80, "sgp-"+x)
		f.net.addGroup("sg-"+x, "web-"+x, "vpc-"+x)
	}
	for _, tc := range []struct {
		args   []string
		answer []any
		want   string
	}{
		{[]string{"vpc", "vpc", "get"}, []any{"vpc-b"}, "vpc-b"},
		{[]string{"ecs", "security-group", "get"}, []any{"sg-b"}, "sg-b"},
		{[]string{"vpc", "vswitch", "get"}, []any{"vsw-b"}, "vsw-b"},
		{[]string{"alb", "server-group", "get"}, []any{"sgp-b"}, "sgp-b"},
		{[]string{"alb", "acl", "get"}, []any{"acl-b"}, "acl-b"},
		{[]string{"alb", "listener", "get"}, []any{"alb-b", "lsn-b"}, "lsn-b"},
		{[]string{"alb", "listener", "list"}, []any{"alb-b"}, "lsn-b"},
		{[]string{"ecs", "security-group", "ensure"}, []any{"sg-b"}, "sg-b"},
	} {
		p := prompttest.New(t, tc.answer...)
		h.rt.Picker = p
		if err := h.run(tc.args...); err != nil {
			t.Fatalf("%v: %v\n%s", tc.args, err, h.stderr.String())
		}
		p.Done()
		first := prompttest.Labels(p.Asked[0].Options)
		if !strings.Contains(first, "aliyun/ali, account a (1001), region ") || !strings.Contains(first, "aliyun/ali, account b (1002), region ") {
			t.Errorf("%v: first question %q:\n%s", tc.args, p.Asked[0].Title, first)
		}
		if !strings.Contains(h.stdout.String(), tc.want) {
			t.Errorf("%v: stdout = %s", tc.args, h.stdout.String())
		}
	}
}

// A listener created on a load balancer named with --lb goes to the
// account of that load balancer: no account is asked for (exit code 5 in
// scripts before).
func TestMultiAccountListenerCreateFindsTheLoadBalancer(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: true, DryRun: true}, nil)
	fakes := perAccount(t, h, func(api *fakeAPI) netFakes {
		net := newFakeNet(t, api)
		return netFakes{net: net, alb: newFakeALB(t, api, net)}
	})
	for key, x := range map[string]string{"LTAIa": "a", "LTAIb": "b"} {
		f := fakes[key]
		f.net.addVPCFull("vpc-"+x, "net-"+x, "10.0.0.0/16", false)
		f.alb.addGroup("sgp-"+x, "group-"+x, "HTTP", "vpc-"+x)
		f.alb.addLB("alb-"+x, "lb-"+x, "vpc-"+x, "Active")
	}
	if err := h.run("alb", "listener", "create", "--lb", "lb-b", "--listener", "http:80", "--server-group", "group-b"); err != nil {
		t.Fatalf("create: %v\n%s", err, h.stderr.String())
	}
	if out := h.stdout.String(); !strings.Contains(out, "load-balancer/lb-b/listener/http:80") || !strings.Contains(out, "cn-shanghai") {
		t.Errorf("stdout = %s", h.stdout.String())
	}
}

// An ensure of a VPC that exists, and a vSwitch ensured or created in a
// VPC that exists, work in the account that holds the VPC: none asks for
// an account (exit code 5 in scripts before). A VPC that exists nowhere is
// a create, which asks.
func TestMultiAccountVPCEnsureFindsTheAccount(t *testing.T) {
	h := newMultiHarness(t, app.Flags{NonInteractive: true, DryRun: true}, nil)
	fakes := perAccount(t, h, func(api *fakeAPI) *fakeECS { return newFakeNet(t, api) })
	fakes["LTAIb"].addVPCFull("vpc-b", "net-b", "10.0.0.0/16", false)
	fakes["LTAIb"].addVPCFull("vpc-def", "cn-shanghai-vpc", "172.16.0.0/12", false)
	for _, args := range [][]string{
		{"vpc", "vpc", "ensure", "net-b", "--zones", "b"},
		{"vpc", "vpc", "ensure", "--zones", "b"},
		{"vpc", "vswitch", "ensure", "--vpc", "net-b", "--zones", "b"},
		{"vpc", "vswitch", "ensure", "--zones", "b"},
		{"vpc", "vswitch", "create", "sw-new", "--vpc", "net-b", "--zone", "b"},
	} {
		if err := h.run(args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, h.stderr.String())
		}
		if out := h.stdout.String(); !strings.Contains(out, "cn-shanghai") {
			t.Errorf("%v: stdout = %s", args, out)
		}
	}
	// A new run: nothing is settled.
	h = newMultiHarness(t, app.Flags{NonInteractive: true, DryRun: true}, nil)
	perAccount(t, h, func(api *fakeAPI) *fakeECS { return newFakeNet(t, api) })
	var amb *app.AmbiguousError
	if err := h.run("vpc", "vpc", "ensure", "net-new"); !errors.As(err, &amb) {
		t.Errorf("ensure of a new VPC = %v, want the choice of an account", err)
	}
}
