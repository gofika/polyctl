package aws

import (
	"errors"
	"slices"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestInstanceListFilters(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web-01"))
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa2", name: "web-02", typ: "c6a.xlarge", state: stateStopped})
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa3", name: "db", typ: "c6a.large", state: stateRunning})
	h.ec2.inst.pageSize = 1

	if err := h.run("ec2", "instance", "list", "--state", "running", "--type", "c6a.large,c6a.xlarge", "--name", "web-0"); err != nil {
		t.Fatal(err)
	}
	// A list the platform answered has the heading of a cached one.
	if got := h.stderr.String(); got != "1 instance via aws/lab, region ap-east-1\n" {
		t.Errorf("heading of a live list = %q", got)
	}
	var res []listedInstance
	h.jsonOut(&res)
	if len(res) != 1 || res[0].Name != "web-01" || res[0].Region != "ap-east-1" || res[0].Profile != "lab" || res[0].Cached {
		t.Fatalf("filtered list = %+v", res)
	}
	flt := h.ec2.inst.filters[0]
	got := map[string]string{}
	for _, f := range flt {
		got[awssdk.ToString(f.Name)] = strings.Join(f.Values, ",")
	}
	if got["instance-state-name"] != "running" || got["instance-type"] != "c6a.large,c6a.xlarge" || got["tag:Name"] != "*web-0*" {
		t.Errorf("filters = %v", got)
	}

	// Two pages, every state: no filter drops anything.
	h.ec2.reset()
	if err := h.run("ec2", "instance", "list", "--name", "web"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&res)
	if len(res) != 2 || h.ec2.count("DescribeInstances") != 2 {
		t.Errorf("--name web = %+v in %d page(s)", res, h.ec2.count("DescribeInstances"))
	}

	// Nothing matches: an empty list, a note, exit code 0.
	if err := h.run("ec2", "instance", "list", "--state", "terminated"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&res)
	if len(res) != 0 || strings.TrimSpace(h.stdout.String()) != "[]" || !strings.Contains(h.stderr.String(), "no matching instances") {
		t.Errorf("empty list: %s / %s", h.stdout.String(), h.stderr.String())
	}

	if err := h.run("ec2", "instance", "list", "--state", "sleeping"); !errors.Is(err, app.ErrUsage) {
		t.Errorf("--state sleeping = %v", err)
	}
}

// The list is of the default region and says when the account has more;
// --region all lists every region, and the filters work there too.
func TestInstanceListOfEveryRegion(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{})
	h.ec2.find.regions = []string{"ap-east-1", "eu-west-1", "us-east-1"}
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web-1"))
	h.addInstance("eu-west-1", running("i-0aaaaaaaaaaaaaaa2", "web-2"))
	h.addInstance("us-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa3", name: "db", typ: "c6a.large", state: stateStopped})
	list := func(args ...string) string {
		t.Helper()
		if err := h.run(append([]string{"ec2", "instance", "list"}, args...)...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var res []listedInstance
		h.jsonOut(&res)
		var names []string
		for _, i := range res {
			names = append(names, i.Name+"/"+i.Region)
		}
		slices.Sort(names)
		return strings.Join(names, " ")
	}
	if got := list(); got != "web-1/ap-east-1" ||
		!strings.Contains(h.stderr.String(), "note: the inventory of aws/lab holds 2 more instances in eu-west-1, us-east-1; --region all lists every region\n") {
		t.Errorf("default region = %s / %s", got, h.stderr.String())
	}
	if got := list("--region", "all"); got != "db/us-east-1 web-1/ap-east-1 web-2/eu-west-1" ||
		!strings.Contains(h.stderr.String(), "3 instances via aws/lab") || strings.Contains(h.stderr.String(), "note:") || strings.Contains(h.stderr.String(), "region") {
		t.Errorf("every region = %s / %s", got, h.stderr.String())
	}
	for _, c := range []struct{ args, want string }{
		{"--name web", "web-1/ap-east-1 web-2/eu-west-1"},
		{"--name w*-2", "web-2/eu-west-1"},
		{"--name w?b", ""},
		{"--state stopped --type c6a.large", "db/us-east-1"},
	} {
		if got := list(append([]string{"--region", "all"}, strings.Fields(c.args)...)...); got != c.want {
			t.Errorf("--region all %s = %q, want %q", c.args, got, c.want)
		}
	}
	if !strings.Contains(h.stderr.String(), "1 instance via") {
		t.Errorf("heading = %s", h.stderr.String())
	}
	if err := h.run("ec2", "instance", "list", "--region", "everywhere"); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "or all") {
		t.Errorf("--region everywhere = %v", err)
	}
}

func TestInstanceStartStopWait(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{})
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa1", name: "web", typ: "t3.nano", state: stateStopped})
	// By name, like get.
	if err := h.run("ec2", "instance", "start", "web", "--wait"); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.instState("ap-east-1", "i-0aaaaaaaaaaaaaaa1"); st != stateRunning || !strings.Contains(h.stderr.String(), "is running: public ip 203.0.113.") {
		t.Errorf("start --wait: %s / %s", st, h.stderr.String())
	}
	if rep := h.report(); len(rep.Changes) != 1 || rep.Changes[0].Action != platform.Updated || !strings.HasPrefix(rep.Changes[0].Detail, "start; running") {
		t.Errorf("start report = %+v", rep)
	}
	// Running already: unchanged, nothing written.
	h.ec2.reset()
	if err := h.run("ec2", "instance", "start", "web"); err != nil {
		t.Fatal(err)
	}
	if rep := h.report(); len(rep.Changes) != 1 || rep.Changes[0].Action != platform.Unchanged || len(h.writes()) != 0 {
		t.Errorf("start of a running instance = %+v, writes %v", rep, h.writes())
	}
	// The non-interactive flow needs --yes to stop.
	if err := h.run("ec2", "instance", "stop", "web"); !errors.Is(err, app.ErrUsage) || len(h.writes()) != 0 {
		t.Errorf("stop without --yes = %v, writes %v", err, h.writes())
	}
	h.rt.Flags.Yes = true
	if err := h.run("ec2", "instance", "stop", "i-0aaaaaaaaaaaaaaa1", "--wait", "--timeout", "1m"); err != nil {
		t.Fatal(err)
	}
	if rep := h.report(); len(rep.Changes) != 1 || rep.Changes[0].Detail != "stop; stopped" {
		t.Errorf("stop --wait = %+v", rep)
	}
	if st, _ := h.instState("ap-east-1", "i-0aaaaaaaaaaaaaaa1"); st != stateStopped {
		t.Errorf("state after stop = %s", st)
	}
}

func TestInstanceStopPending(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{Yes: true})
	h.addInstance("ap-east-1", &fakeInstance{id: "i-0aaaaaaaaaaaaaaa3", name: "booting", typ: "t3.nano", state: statePending, next: []string{statePending, statePending, stateRunning}})
	if err := h.run("ec2", "instance", "stop", "booting", "--wait", "--timeout", "1m"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if st, _ := h.instState("ap-east-1", "i-0aaaaaaaaaaaaaaa3"); st != stateStopped {
		t.Errorf("state after stop of a pending instance = %s", st)
	}
	if rep := h.report(); len(rep.Changes) != 1 || rep.Changes[0].Detail != "stop; stopped" {
		t.Errorf("report = %+v", rep)
	}
}

func TestInstanceStopError(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{Yes: true})
	h.addInstance("ap-east-1", running("i-0aaaaaaaaaaaaaaa1", "web"))
	h.ec2.inst.errs["StopInstances"] = &fakeAPIError{"UnauthorizedOperation", "not authorized"}
	err := h.run("ec2", "instance", "stop", "web", "--wait", "--timeout", "1m")
	if !errors.Is(err, platform.ErrUnauthorized) {
		t.Fatalf("refused stop = %v", err)
	}
	if strings.Contains(h.stderr.String(), "requested") || strings.Contains(h.stdout.String(), "updated") {
		t.Errorf("a refused stop was reported: %s / %s", h.stderr.String(), h.stdout.String())
	}
	if st, _ := h.instState("ap-east-1", "i-0aaaaaaaaaaaaaaa1"); st != stateRunning {
		t.Errorf("state = %s", st)
	}
}

// listedInstance is a row of instance list in json: the instance, with
// the profile and whether the inventory answered.
type listedInstance struct {
	Profile string `json:"profile"`
	Cached  bool   `json:"cached"`
	instanceInfo
}
