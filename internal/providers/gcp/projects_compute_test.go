package gcp

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/cert"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
	"github.com/gofika/polyctl/internal/secrets"
)

// twoProjects is a harness on the Compute Engine fake with the lab account
// on the projects proj (default) and p2.
func twoProjects(t *testing.T) *gcpHarness {
	t.Helper()
	h, _ := interactiveGCP(t, nil)
	h.nonInteractive()
	h.enableProjects("proj", "proj", "p2")
	return h
}

// interactive switches the harness back to the interactive flow with
// scripted answers.
func (h *gcpHarness) interactive(answers ...any) *prompttest.Picker {
	h.rt.Flags.NonInteractive = false
	return h.answer(answers...)
}

// has reports whether err names every one of wants.
func has(err error, wants ...string) bool {
	if err == nil {
		return false
	}
	for _, w := range wants {
		if !strings.Contains(err.Error(), w) {
			return false
		}
	}
	return true
}

// An instance name held in two projects: the non-interactive flow fails
// with exit code 5, lists both and names the flags that differ and the id;
// --project, the id, or a pick in the interactive flow choose.
func TestInstanceOfTwoProjectsIsAmbiguous(t *testing.T) {
	h := twoProjects(t)
	h.gce.addInstance("proj", "us-central1-a", "web", "10.0.0.1", "34.0.0.1")
	b := h.gce.addInstance("p2", "us-central1-a", "web", "10.0.0.2", "34.0.0.2")
	get := func(args ...string) (string, error) {
		err := h.run(append([]string{"compute", "instance", "get", "--field", "internal-ip"}, args...)...)
		return strings.TrimSpace(h.stdout.String()), err
	}

	_, err := get("web")
	if exitClass(err) != "ambiguous" || !has(err, "gcp/lab, project proj, zone us-central1-a (", "gcp/lab, project p2, zone us-central1-a (", "RUNNING)",
		"pass --project <id>, or the instance id, to choose") || strings.Contains(err.Error(), "--zone") || strings.Contains(err.Error(), "--profile") {
		t.Fatalf("same name in two projects = %v", err)
	}
	// --zone does not tell them apart; --project does, alone or with it.
	if _, err := get("web", "--zone", "us-central1-a"); exitClass(err) != "ambiguous" {
		t.Errorf("--zone alone = %v", err)
	}
	if ip, err := get("web", "--project", "p2"); err != nil || ip != "10.0.0.2" {
		t.Errorf("--project p2 = %q, %v", ip, err)
	}
	if ip, err := get("web", "--zone", "us-central1-a", "--project", "proj"); err != nil || ip != "10.0.0.1" {
		t.Errorf("--zone and --project = %q, %v", ip, err)
	}
	if ip, err := get(strconv.FormatUint(b.Id, 10)); err != nil || ip != "10.0.0.2" {
		t.Errorf("by id = %q, %v", ip, err)
	}
	if _, err := get("web", "--project", "p2", "--zone", "europe-west1-b"); exitClass(err) != "notfound" {
		t.Errorf("--project with a zone that does not hold it = %v", err)
	}

	// Another zone as well: both flags are named.
	h.gce.addInstance("p2", "europe-west1-b", "web", "10.0.0.3", "")
	h.rt.Flags.Refresh = true
	if _, err = get("web"); !has(err, "pass --project <id> or --zone <zone>, or the instance id, to choose") {
		t.Errorf("two projects and two zones = %v", err)
	}
	h.rt.Flags.Refresh = false

	// The interactive flow asks which one this call means.
	p := h.interactive(prompttest.Label("10.0.0.2"))
	if ip, err := get("web"); err != nil || ip != "10.0.0.2" {
		t.Fatalf("interactive = %q, %v", ip, err)
	}
	p.Done()
	a := p.Asked[0]
	if l := prompttest.Labels(a.Options); !strings.Contains(a.Title, `instance "web"`) || len(a.Options) != 3 ||
		!strings.Contains(l, "us-central1-a  10.0.0.1  34.0.0.1  project proj  gcp/lab") || !strings.Contains(l, "us-central1-a  10.0.0.2  34.0.0.2  project p2  gcp/lab") {
		t.Errorf("pick %q:\n%s", a.Title, l)
	}
}

// The stop report of TestInstanceOfTwoProjectsIsAmbiguous names the
// project; so does the instance list.
func TestInstanceRowsCarryTheirProject(t *testing.T) {
	h := twoProjects(t)
	h.gce.addInstance("proj", "us-central1-a", "a", "10.0.0.1", "")
	h.gce.addInstance("p2", "us-central1-a", "b", "10.0.0.2", "")
	if err := h.run("compute", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var res []listedInstance
	h.jsonOut(&res)
	if len(res) != 2 || res[0].Project != "p2" || res[0].Name != "b" || res[1].Project != "proj" || res[0].Profile != "lab" {
		t.Errorf("list = %+v", res)
	}
	if err := h.run("compute", "instance", "list", "--project", "p2"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&res)
	if len(res) != 1 || res[0].Name != "b" {
		t.Errorf("list --project p2 = %+v", res)
	}
	h.rt.Flags.DryRun = true
	if err := h.run("compute", "instance", "stop", "b", "--yes"); err != nil {
		t.Fatal(err)
	}
	if rep := h.report(); rep.Target.Project != "p2" || rep.Target.Zone != "us-central1-a" {
		t.Errorf("target = %+v", rep.Target)
	}
}

// --project may name a project the syncs of the account do not cover, a
// disabled one or one the credentials reach without listing it: the
// instance is found live, and nothing of that project is written to the
// inventory.
func TestInstanceOfProjectOutsideTheSyncs(t *testing.T) {
	for _, disabled := range []bool{true, false} {
		h := twoProjects(t)
		if disabled {
			h.enableProjects("proj", "proj", "p2", "p3")
			h.disableProjects("p3")
		}
		h.gce.addInstance("proj", "us-central1-a", "web", "10.0.0.1", "")
		h.gce.addInstance("p3", "us-central1-a", "solo", "10.0.0.9", "")
		if err := h.run("compute", "instance", "get", "solo"); exitClass(err) != "notfound" {
			t.Fatalf("disabled %v: without --project = %v", disabled, err)
		}
		for _, args := range [][]string{{"solo", "--project", "p3"}, {"solo", "--project", "p3", "--zone", "us-central1-a"}} {
			if err := h.run(append([]string{"compute", "instance", "get", "--field", "internal-ip"}, args...)...); err != nil || strings.TrimSpace(h.stdout.String()) != "10.0.0.9" {
				t.Errorf("disabled %v: %v = %q, %v", disabled, args, h.stdout.String(), err)
			}
		}
		if err := h.run("compute", "instance", "list", "--project", "p3"); err != nil || !strings.Contains(h.stdout.String(), `"name": "solo"`) || strings.Contains(h.stdout.String(), `"name": "web"`) {
			t.Errorf("disabled %v: list --project p3 = %v\n%s", disabled, err, h.stdout.String())
		}
		if err := h.run("compute", "instance", "stop", "solo", "--project", "p3", "--yes"); err != nil {
			t.Errorf("disabled %v: stop --project p3 = %v", disabled, err)
		}
		for _, row := range h.rowsOf(platform.ResInstance) {
			if strings.Contains(row, " p3") {
				t.Errorf("disabled %v: a row of a project the syncs do not cover was cached: %s", disabled, row)
			}
		}
		if err := h.run("compute", "instance", "get", "web", "--project", "p3"); exitClass(err) != "notfound" || !has(err, "project p3") {
			t.Errorf("disabled %v: an instance of another project under --project p3 = %v", disabled, err)
		}
	}
}

func (h *gcpHarness) addFirewallIn(project, name string) {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	h.gce.firewalls[project+"/"+name] = &compute.Firewall{Name: name, Network: apiBase + "projects/" + project + "/global/networks/default",
		Direction: dirIngress, Priority: 1000, SourceRanges: []string{"10.0.0.0/8"}, Allowed: []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{"22"}}},
		SelfLink: apiBase + "projects/" + project + "/global/firewalls/" + name}
}

// Firewall rules: the list covers every enabled project and names the
// project of each rule; a rule one project holds is found without a flag;
// a name two projects hold is a pick in the interactive flow and exit code
// 5 otherwise; a create goes to --project, or to the only enabled project.
func TestFirewallAcrossProjects(t *testing.T) {
	h := twoProjects(t)
	h.gce.addVPCs()
	h.addFirewallIn("proj", "allow-ssh")
	h.addFirewallIn("p2", "allow-ssh")
	h.addFirewallIn("p2", "only-p2")

	if err := h.run("compute", "firewall", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []firewallView
	h.jsonOut(&rows)
	got := ""
	for _, r := range rows {
		got += r.Project + "/" + r.Name + " "
	}
	if got != "p2/allow-ssh p2/only-p2 proj/allow-ssh " || !strings.Contains(h.stderr.String(), "projects p2, proj") {
		t.Errorf("list = %s / %s", got, h.stderr.String())
	}
	if err := h.run("compute", "firewall", "list", "--project", "proj"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&rows); len(rows) != 1 || rows[0].Project != "proj" {
		t.Errorf("list --project proj = %+v", rows)
	}

	var v firewallView
	if err := h.run("compute", "firewall", "get", "only-p2"); err != nil {
		t.Fatalf("a rule of one project = %v", err)
	}
	if h.jsonOut(&v); v.Project != "p2" {
		t.Errorf("get only-p2 = %+v", v)
	}
	err := h.run("compute", "firewall", "get", "allow-ssh")
	if exitClass(err) != "ambiguous" || !has(err, "gcp/lab, project p2", "gcp/lab, project proj", "pass --project <id> to choose") {
		t.Fatalf("a rule of two projects = %v", err)
	}
	if err := h.run("compute", "firewall", "get", "allow-ssh", "--project", "p2"); err != nil {
		t.Fatalf("--project p2 = %v", err)
	}
	if h.jsonOut(&v); v.Project != "p2" {
		t.Errorf("get --project p2 = %+v", v)
	}
	if err := h.run("compute", "firewall", "get", "nosuch"); exitClass(err) != "notfound" || !has(err, "p2, proj") {
		t.Errorf("missing rule = %v", err)
	}
	if err := h.run("compute", "firewall", "delete", "allow-ssh", "--yes"); exitClass(err) != "ambiguous" {
		t.Errorf("delete of a rule of two projects = %v", err)
	}
	if err := h.run("compute", "firewall", "delete", "allow-ssh", "--project", "p2", "--yes"); err != nil {
		t.Fatalf("delete --project p2 = %v", err)
	}
	if rep := h.report(); rep.Target.Project != "p2" {
		t.Errorf("delete target = %+v", rep.Target)
	}
	h.gce.mu.Lock()
	_, inP2 := h.gce.firewalls["p2/allow-ssh"]
	_, inProj := h.gce.firewalls["proj/allow-ssh"]
	h.gce.mu.Unlock()
	if inP2 || !inProj {
		t.Errorf("after delete --project p2: p2 %v, proj %v", inP2, inProj)
	}

	// The interactive flow asks which one.
	h.addFirewallIn("p2", "allow-ssh")
	p := h.interactive(prompttest.Label("project p2"))
	if err := h.run("compute", "firewall", "get", "allow-ssh"); err != nil {
		t.Fatalf("interactive = %v", err)
	}
	p.Done()
	if h.jsonOut(&v); v.Project != "p2" {
		t.Errorf("interactive get = %+v", v)
	}
	// Without a name the rules of every project are offered.
	p = h.interactive(prompttest.Label("only-p2"))
	if err := h.run("compute", "firewall", "get"); err != nil {
		t.Fatalf("pick = %v", err)
	}
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "project proj") || !strings.Contains(l, "project p2") {
		t.Errorf("rules offered:\n%s", l)
	}
	h.nonInteractive()

	// A create goes to the project --project names: with two enabled
	// projects a script without it gets exit code 5 naming the flag.
	h.gce.mu.Lock()
	net := *h.gce.networks["proj/default"]
	h.gce.networks["p2/default"] = &net
	h.gce.mu.Unlock()
	created := func(key string) bool {
		h.gce.mu.Lock()
		defer h.gce.mu.Unlock()
		return h.gce.firewalls[key] != nil
	}
	if err := h.run("compute", "firewall", "create", "new-a", "--network", "default", "--allow", "tcp:80", "--source-range", "10.0.0.0/8"); exitClass(err) != "ambiguous" || !has(err, "--project <id>", "p2", "proj") || created("proj/new-a") || created("p2/new-a") {
		t.Errorf("create without --project = %v (proj %v, p2 %v)", err, created("proj/new-a"), created("p2/new-a"))
	}
	if err := h.run("compute", "firewall", "create", "new-a", "--network", "default", "--allow", "tcp:80", "--source-range", "10.0.0.0/8", "--project", "proj"); err != nil || !created("proj/new-a") || created("p2/new-a") {
		t.Errorf("create --project proj = %v (proj %v, p2 %v)", err, created("proj/new-a"), created("p2/new-a"))
	}
	if err := h.run("compute", "firewall", "create", "new-b", "--network", "default", "--allow", "tcp:80", "--source-range", "10.0.0.0/8", "--project", "p2"); err != nil || !created("p2/new-b") || created("proj/new-b") {
		t.Errorf("create --project p2 = %v (proj %v, p2 %v)", err, created("proj/new-b"), created("p2/new-b"))
	}
	if rep := h.report(); rep.Target.Project != "p2" {
		t.Errorf("create target = %+v", rep.Target)
	}
}

// firewall ensure without <name> offers the rules of every enabled
// project, not those of the disabled home project, and works on the
// picked rule in its project; a new rule's name must be new in every
// enabled project.
func TestFirewallEnsurePickAcrossProjects(t *testing.T) {
	h, _ := interactiveGCP(t, nil)
	h.enableProjects("proj", "proj", "p2", "p3")
	h.disableProjects("proj")
	h.gce.addVPCs()
	h.gce.mu.Lock()
	for _, pr := range []string{"p2", "p3"} {
		net := *h.gce.networks["proj/default"]
		h.gce.networks[pr+"/default"] = &net
	}
	h.gce.mu.Unlock()
	h.addFirewallIn("proj", "home-only")
	h.addFirewallIn("p2", "web")
	h.addFirewallIn("p3", "taken")
	p := h.answer(prompttest.Label("project p2"), []string{"tcp:443"}, []string{})
	if err := h.run("compute", "firewall", "ensure"); err != nil {
		t.Fatalf("ensure: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	l := prompttest.Labels(p.Asked[0].Options)
	if strings.Contains(l, "home-only") || !strings.Contains(l, "web") || !strings.Contains(l, "project p3") {
		t.Errorf("rules offered:\n%s", l)
	}
	if rep := h.report(); rep.Target.Project != "p2" {
		t.Errorf("ensure target = %+v", rep.Target)
	}
	h.gce.mu.Lock()
	fw := h.gce.firewalls["p2/web"]
	h.gce.mu.Unlock()
	if fw == nil || !strings.Contains(allowedLabel(fw.Allowed), "443") {
		t.Errorf("rule of p2 = %+v", fw)
	}

	// A new rule's name taken in p3 is refused as it is typed.
	p = h.answer(prompttest.Label("Create a new rule..."), "taken", prompttest.Abort{})
	if err := h.run("compute", "firewall", "ensure"); err == nil {
		t.Fatal("abort = nil")
	}
	inputs := 0
	for _, a := range p.Asked {
		if a.Kind == "input" {
			inputs++
		}
	}
	if inputs != 2 {
		t.Errorf("a name taken in p3 was accepted: asked %v", p.Titles())
	}
}

func (h *gcpHarness) addCertIn(project, scope, name string, chain []byte) {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	sc := &compute.SslCertificate{Name: name, Certificate: string(chain)}
	h.gce.fillCert(project, scope, sc)
	h.gce.lb().certs[project+"/"+scope+"/"+name] = sc
}

// Certificates: the list covers every enabled project; a certificate two
// projects hold in one scope is exit code 5 unless --project chooses.
func TestSSLCertificateAcrossProjects(t *testing.T) {
	h := twoProjects(t)
	p := newPair(t, []string{"example.com"}, 90)
	h.addCertIn("proj", "global", "web", p.chain)
	h.addCertIn("p2", "global", "web", p.chain)
	h.addCertIn("p2", "us-central1", "regional", p.chain)
	if err := h.run("compute", "ssl-certificate", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []sslCertView
	h.jsonOut(&rows)
	got := ""
	for _, r := range rows {
		got += r.Project + "/" + r.Name + " "
	}
	if got != "p2/web p2/regional proj/web " && got != "p2/regional p2/web proj/web " {
		t.Errorf("list = %s", got)
	}
	err := h.run("compute", "ssl-certificate", "delete", "web", "--global", "--yes")
	if exitClass(err) != "ambiguous" || !has(err, "project p2", "project proj", "--project <id>") {
		t.Fatalf("delete of a certificate of two projects = %v", err)
	}
	if err := h.run("compute", "ssl-certificate", "delete", "web", "--global", "--yes", "--project", "p2"); err != nil {
		t.Fatalf("delete --project p2 = %v", err)
	}
	h.gce.mu.Lock()
	_, inP2 := h.gce.lb().certs["p2/global/web"]
	_, inProj := h.gce.lb().certs["proj/global/web"]
	h.gce.mu.Unlock()
	if inP2 || !inProj {
		t.Errorf("after delete --project p2: p2 %v, proj %v", inP2, inProj)
	}
	// One holder: found without the flag, in its project.
	if err := h.run("compute", "ssl-certificate", "delete", "regional", "--region", "us-central1", "--yes"); err != nil {
		t.Errorf("delete of a certificate of one project = %v", err)
	}
	if rep := h.report(); rep.Target.Project != "p2" {
		t.Errorf("target = %+v", rep.Target)
	}
	// The inventory keeps certificates of one name in two projects apart.
	h.addCertIn("p2", "global", "web", p.chain)
	if _, err := h.sync(platform.ResCertificate); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(h.rowsOf(platform.ResCertificate), "; "); got != "p2/global/web p2; proj/global/web proj" {
		t.Errorf("rows = %s", got)
	}
}

func (h *gcpHarness) addRuleIn(project, region, name, ip string) {
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	if h.gce.forwardingRules == nil {
		h.gce.forwardingRules = map[string][]*compute.ForwardingRule{}
	}
	h.gce.forwardingRules[project] = append(h.gce.forwardingRules[project], &compute.ForwardingRule{Name: name, IPAddress: ip, IPProtocol: "TCP", PortRange: "80-80",
		LoadBalancingScheme: "EXTERNAL", Region: apiBase + "projects/" + project + "/regions/" + region,
		SelfLink: selfLink(project, region, "forwardingRules", name), Labels: map[string]string{lbLabel: name}})
}

// Load balancers and their components: lists cover every enabled project,
// and a name two projects hold is exit code 5 naming --project, a pick in
// the interactive flow.
func TestLoadBalancerAcrossProjects(t *testing.T) {
	h := twoProjects(t)
	h.addRuleIn("proj", "us-central1", "lb-x", "34.1.1.1")
	h.addRuleIn("p2", "us-central1", "lb-x", "34.2.2.2")
	if err := h.run("compute", "load-balancer", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []lbRow
	h.jsonOut(&rows)
	if len(rows) != 2 || rows[0].Project != "p2" || rows[0].IPAddress != "34.2.2.2" || rows[1].Project != "proj" {
		t.Errorf("list = %+v", rows)
	}
	err := h.run("compute", "load-balancer", "get", "lb-x")
	if exitClass(err) != "ambiguous" || !has(err, "gcp/lab, project p2, region us-central1", "gcp/lab, project proj, region us-central1", "pass --project <id> to choose") {
		t.Fatalf("a load balancer of two projects = %v", err)
	}
	var d lbDetail
	if err := h.run("compute", "load-balancer", "get", "lb-x", "--project", "p2"); err != nil {
		t.Fatalf("--project p2 = %v", err)
	}
	if h.jsonOut(&d); d.Project != "p2" || len(d.ForwardingRules) != 1 || d.ForwardingRules[0].IPAddress != "34.2.2.2" {
		t.Errorf("get --project p2 = %+v", d)
	}
	p := h.interactive(prompttest.Label("project proj"))
	if err := h.run("compute", "load-balancer", "get", "lb-x"); err != nil {
		t.Fatalf("interactive = %v", err)
	}
	p.Done()
	if h.jsonOut(&d); d.Project != "proj" {
		t.Errorf("interactive get = %+v", d)
	}
	h.nonInteractive()

	// A component (the forwarding rule) follows the same rule.
	err = h.run("compute", "forwarding-rule", "get", "lb-x")
	if exitClass(err) != "ambiguous" || !has(err, "project p2", "project proj", "pass --project <id> to choose") {
		t.Fatalf("a forwarding rule of two projects = %v", err)
	}
	if err := h.run("compute", "forwarding-rule", "get", "lb-x", "--project", "proj"); err != nil || !strings.Contains(h.stdout.String(), `"project": "proj"`) || !strings.Contains(h.stdout.String(), "34.1.1.1") {
		t.Errorf("forwarding-rule get --project proj = %v\n%s", err, h.stdout.String())
	}
	if err := h.run("compute", "forwarding-rule", "list"); err != nil || strings.Count(h.stdout.String(), `"project"`) != 2 {
		t.Errorf("forwarding-rule list = %v\n%s", err, h.stdout.String())
	}
	// The inventory keeps both rules, each under its project.
	rows2 := h.rowsOf(platform.ResLoadBalancer)
	if len(rows2) != 2 || !strings.HasSuffix(rows2[0], " p2/us-central1") && !strings.HasSuffix(rows2[1], " p2/us-central1") {
		t.Errorf("rows = %v", rows2)
	}
}

// The lists of a project in which the API is not enabled are empty,
// instead of failing the whole list: with several projects enabled and
// with that project alone. The user is told once per run.
func TestListsSkipProjectWithoutTheAPI(t *testing.T) {
	h := twoProjects(t)
	h.gce.addVPCs()
	h.addFirewallIn("proj", "allow-ssh")
	off := func(e fakeErr) {
		h.gce.mu.Lock()
		h.gce.fail = map[string]fakeErr{"/projects/p2/": e}
		h.gce.mu.Unlock()
	}
	off(fakeErr{code: 403, reason: "accessNotConfigured", message: "Compute Engine API has not been used in project p2 before or it is disabled."})
	if err := h.run("compute", "firewall", "list"); err != nil || !strings.Contains(h.stdout.String(), "allow-ssh") {
		t.Errorf("firewall list = %v\n%s", err, h.stdout.String())
	}
	want := "note: gcp/lab: skipped 1 project(s) in which an API is not enabled or billing is off: p2 (Compute Engine API); they hold nothing there. To stop asking them: polyctl gcp project disable p2 --profile lab\n"
	if got := h.stderr.String(); !strings.Contains(got, want) {
		t.Errorf("stderr = %q\nwant it to hold %q", got, want)
	}
	// The status line counts the project that answered alone.
	if got := h.stderr.String(); !strings.Contains(got, "1 firewall rule via gcp/lab, project proj") {
		t.Errorf("stderr = %q\nwant the status line to name the project that answered", got)
	}
	// The second sweep of the run skips it again and does not repeat the
	// note.
	if err := h.run("compute", "network", "list"); err != nil || strings.Contains(h.stderr.String(), "skipped") {
		t.Errorf("network list = %v, stderr %q; want the note once per run", err, h.stderr.String())
	}
	if reps, err := h.sync(platform.ResInstance); err != nil || reps[0].Err != nil {
		t.Errorf("sync = %+v, %v", reps, err)
	}
	if err := h.run("compute", "firewall", "get", "allow-ssh"); err != nil {
		t.Errorf("get = %v", err)
	}
	// Pinned to it, the answer is the error it is.
	if err := h.run("compute", "firewall", "list", "--project", "p2"); exitClass(err) != "auth" {
		t.Errorf("list --project p2 = %v", err)
	}

	// That project alone, its billing off: every sweep is empty, exit
	// code 0, and the default project is not offered to be disabled.
	resetOffNotes()
	h.enableProjects("p2", "p2")
	off(fakeErr{code: 403, reason: "billingNotEnabled", message: "This API method requires billing to be enabled."})
	for _, args := range [][]string{
		{"compute", "firewall", "list"},
		{"compute", "network", "list"},
		{"compute", "subnet", "list"},
		{"compute", "load-balancer", "list"},
		{"compute", "ssl-certificate", "list"},
		{"compute", "instance", "list"},
	} {
		h.rt.Flags.Refresh = args[1] == "instance"
		if err := h.run(args...); err != nil {
			t.Errorf("%v with one project whose billing is off = %v, want no error", args, err)
		}
		if out := strings.TrimSpace(h.stdout.String()); out != "[]" && !strings.Contains(out, `"instances": []`) {
			t.Errorf("%v printed %s, want an empty list", args, out)
		}
	}
	h.rt.Flags.Refresh = false
	if err := h.run("compute", "firewall", "list"); err != nil || strings.Contains(h.stderr.String(), "skipped") {
		t.Errorf("stderr of a later sweep = %q (%v); want the note once per run", h.stderr.String(), err)
	}
	resetOffNotes()
	if err := h.run("compute", "firewall", "list"); err != nil {
		t.Fatal(err)
	}
	want = "note: gcp/lab: skipped 1 project(s) in which an API is not enabled or billing is off: p2 (an API); they hold nothing there.\n"
	if got := h.stderr.String(); !strings.HasPrefix(got, want) {
		t.Errorf("stderr = %q\nwant it to start with %q", got, want)
	}
	if reps, err := h.sync(platform.ResInstance, platform.ResLoadBalancer, platform.ResEIP, platform.ResCertificate); err != nil {
		t.Errorf("sync = %v", err)
	} else {
		for _, r := range reps {
			if r.Err != nil || r.Count != 0 {
				t.Errorf("sync of %s = %d rows, %v; want nothing and no error", r.Type, r.Count, r.Err)
			}
		}
	}
	// Any other refusal is still the failure it is.
	off(fakeErr{code: 403, reason: "forbidden", message: "Required 'compute.firewalls.list' permission for 'projects/p2'"})
	if err := h.run("compute", "firewall", "list"); exitClass(err) != "auth" {
		t.Errorf("permission denied = %v, want an authentication error", err)
	}
	if err := h.run("compute", "firewall", "list", "--project", "p2"); exitClass(err) != "auth" {
		t.Errorf("pinned, permission denied = %v", err)
	}
}

// cert deploy covers every enabled project: a due certificate of a proxy
// in the second project is replaced there, and its rows name the project.
func TestCertDeployCoversEnabledProjects(t *testing.T) {
	d := newGCPDeploy(t)
	d.h.enableProjects("proj", "proj", "p2")
	c, err := openProfile(t.Context(), d.h.rt, "lab")
	if err != nil {
		t.Fatal(err)
	}
	d.c = c
	g := d.h.gce
	due := newPair(t, []string{"example.com", "*.example.com"}, 20)
	d.h.addCertIn("p2", "us-central1", "example-com-old", due.chain)
	g.mu.Lock()
	g.lb().httpsProxies["p2/us-central1/proxy-web"] = &compute.TargetHttpsProxy{Name: "proxy-web", Region: apiBase + "projects/p2/regions/us-central1",
		UrlMap: selfLink("p2", "us-central1", "urlMaps", "lb-web"), SelfLink: selfLink("p2", "us-central1", "targetHttpsProxies", "proxy-web"),
		SslCertificates: []string{selfLink("p2", "us-central1", "sslCertificates", "example-com-old")}}
	if g.forwardingRules == nil {
		g.forwardingRules = map[string][]*compute.ForwardingRule{}
	}
	g.forwardingRules["p2"] = append(g.forwardingRules["p2"], &compute.ForwardingRule{Name: "fr-web", IPAddress: "34.1.2.3", IPProtocol: "TCP", PortRange: "443",
		LoadBalancingScheme: "EXTERNAL_MANAGED", Region: apiBase + "projects/p2/regions/us-central1",
		Target: selfLink("p2", "us-central1", "targetHttpsProxies", "proxy-web"), SelfLink: selfLink("p2", "us-central1", "forwardingRules", "fr-web")})
	g.mu.Unlock()
	d.bundle("example.com", 90)

	rep, err := d.run(cert.DeployOptions{})
	if err != nil {
		t.Fatalf("deploy: %v\n%s", err, strings.Join(reportRows(rep), "\n"))
	}
	g.mu.Lock()
	p := g.lb().httpsProxies["p2/us-central1/proxy-web"]
	_, old := g.lb().certs["p2/us-central1/example-com-old"]
	_, created := g.lb().certs["p2/us-central1/cert-example-com-20260401"]
	_, inDefault := g.lb().certs["proj/us-central1/cert-example-com-20260401"]
	g.mu.Unlock()
	if len(p.SslCertificates) != 1 || lastSegment(p.SslCertificates[0]) != "cert-example-com-20260401" || old || !created || inDefault {
		t.Errorf("proxy of p2 = %v (old %v, created in p2 %v, in proj %v)", p.SslCertificates, old, created, inDefault)
	}
	rows := reportRows(rep)
	for _, w := range []string{
		"gcp-lb/lab/p2/us-central1/ssl-certificate/cert-example-com-20260401 created regional, us-central1, expires 2026-04-01",
		"gcp-lb/lab/p2/us-central1/proxy-web updated example-com-old -> cert-example-com-20260401",
	} {
		found := false
		for _, r := range rows {
			found = found || r == w
		}
		if !found {
			t.Errorf("missing row %q in\n%s", w, strings.Join(rows, "\n"))
		}
	}
}

// find reports the project of a match and links its console page in that
// project, not in the default project of the account; a row stored before
// rows carried their project is of the default one.
func TestFindMatchCarriesItsProject(t *testing.T) {
	p := &provider{}
	meta := map[string]string{"project": "proj", "projects": "proj,p2"}
	match := func(rt platform.ResourceType, data any) *platform.FindMatch {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		m := &platform.FindMatch{Type: rt, Name: "web", Data: b}
		if err := p.DescribeMatch(meta, m); err != nil {
			t.Fatal(err)
		}
		m.URL = p.ConsoleURL(meta, m)
		return m
	}
	m := match(platform.ResInstance, Instance{Name: "web", ID: "7", Project: "p2", Zone: "us-central1-a"})
	if m.Project != "p2" || !strings.HasSuffix(m.URL, "/instances/web?project=p2") {
		t.Errorf("instance of p2: project %q, url %s", m.Project, m.URL)
	}
	m = match(platform.ResInstance, Instance{Name: "web", ID: "7", Zone: "us-central1-a"})
	if m.Project != "proj" || !strings.HasSuffix(m.URL, "?project=proj") {
		t.Errorf("row without a project: project %q, url %s", m.Project, m.URL)
	}
	m = match(platform.ResLoadBalancer, ForwardingRule{Name: "web", Project: "p2", Region: "us-central1", IPAddress: "34.1.1.1"})
	if m.Project != "p2" || !strings.HasSuffix(m.URL, "?project=p2") {
		t.Errorf("forwarding rule of p2: project %q, url %s", m.Project, m.URL)
	}
	m = match(platform.ResEIP, StaticAddress{Name: "web", Project: "p2", Address: "34.1.1.1", Status: "IN_USE",
		Users: []string{apiBase + "projects/p2/zones/us-central1-a/instances/web"}})
	if m.Project != "p2" || !strings.HasSuffix(m.URL, "?project=p2") {
		t.Errorf("address of p2: project %q, url %s", m.Project, m.URL)
	}
}

// find --detail reads the subnetwork in the project of the instance.
func TestNetworkDetailReadsTheInstancesProject(t *testing.T) {
	h := twoProjects(t)
	h.gce.mu.Lock()
	h.gce.subnets["p2/us-central1"] = []*compute.Subnetwork{{Name: "default", Network: apiBase + "projects/p2/global/networks/default",
		Region: apiBase + "projects/p2/regions/us-central1", IpCidrRange: "10.99.0.0/24", GatewayAddress: "10.99.0.1"}}
	h.gce.mu.Unlock()
	in := h.gce.addInstance("p2", "us-central1-a", "web", "10.99.0.5", "")
	c, err := openAccount(t.Context(), h.rt, "lab")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c.inProject("p2").instanceOf(in))
	d, err := c.NetworkDetail(t.Context(), &platform.FindMatch{Type: platform.ResInstance, Data: b, Matched: "10.99.0.5"})
	if err != nil || d.SubnetCIDR != "10.99.0.0/24" {
		t.Errorf("detail = %+v, %v; want the subnetwork of p2", d, err)
	}
}

// The stored Windows credentials are kept by zone and id, without their
// project: password shows the project of each candidate of a name two
// projects hold, names --project among what chooses, and --project leaves
// out the instance of the other project.
func TestStoredPasswordAcrossProjects(t *testing.T) {
	h := twoProjects(t)
	a := h.gce.addInstance("proj", "us-central1-a", "win", "10.0.0.1", "")
	b := h.gce.addInstance("p2", "us-central1-a", "win", "10.0.0.2", "")
	if _, err := h.sync(platform.ResInstance); err != nil {
		t.Fatal(err)
	}
	if err := h.rt.PrepareSecrets(); err != nil {
		t.Fatal(err)
	}
	st, err := h.rt.Secrets()
	if err != nil {
		t.Fatal(err)
	}
	idA, idB := strconv.FormatUint(a.Id, 10), strconv.FormatUint(b.Id, 10)
	for id, pw := range map[string]string{idA: "pw-proj", idB: "pw-p2"} {
		if err := st.Put(t.Context(), secrets.Credentials{Ref: secrets.Ref{Platform: platform.GCP, Profile: "lab", Location: "us-central1-a", InstanceID: id},
			Name: "win", User: "admin", Password: pw}); err != nil {
			t.Fatal(err)
		}
	}
	show := func(args ...string) (string, error) {
		err := h.run(append([]string{"compute", "instance", "password"}, args...)...)
		return h.stdout.String(), err
	}
	_, err = show("win")
	if exitClass(err) != "ambiguous" || !has(err, idA+" (project proj us-central1-a)", idB+" (project p2 us-central1-a)", "pass the instance id, --project or --zone") {
		t.Fatalf("a name stored for two projects = %v", err)
	}
	if out, err := show("win", "--project", "p2"); err != nil || !strings.Contains(out, "pw-p2") || strings.Contains(out, "pw-proj") {
		t.Errorf("--project p2 = %v\n%s", err, out)
	}
	if out, err := show("win", "--project", "proj"); err != nil || !strings.Contains(out, "pw-proj") {
		t.Errorf("--project proj = %v\n%s", err, out)
	}
	// The id of an instance of another project than --project is not found.
	if out, err := show(idA, "--project", "p2"); exitClass(err) != "notfound" || strings.Contains(out, "pw-proj") {
		t.Errorf("an id of another project = %v\n%s", err, out)
	}
	// The interactive flow asks, showing the project of each.
	p := h.interactive(prompttest.Label("project p2"))
	if out, err := show("win"); err != nil || !strings.Contains(out, "pw-p2") {
		t.Fatalf("interactive = %v\n%s", err, out)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "project proj") || !strings.Contains(l, "project p2") {
		t.Errorf("offered:\n%s", l)
	}
}

// listedInstance is a row of instance list in json: the instance, with
// the profile and whether the inventory answered.
type listedInstance struct {
	Profile string `json:"profile"`
	Cached  bool   `json:"cached"`
	Instance
}

// With two profiles, a command on a firewall rule finds the profile that
// holds it live (no inventory keeps firewall rules), and an ensure of it
// works there too; a rule no profile holds is not found.
func TestFirewallCommandsFindTheProfileOfTheRule(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.addProfile()
	h.addFirewallIn("other", "only-p2")
	net := *h.gce.networks["proj/default"]
	h.gce.networks["other/vpc-p2"] = &net
	if err := h.run("compute", "network", "get", "vpc-p2"); err != nil {
		t.Fatalf("network get: %v\n%s", err, h.stderr.String())
	}
	if err := h.run("compute", "firewall", "get", "only-p2"); err != nil {
		t.Fatalf("get: %v\n%s", err, h.stderr.String())
	}
	h.gce.networks["other/default"] = &net
	if err := h.run("compute", "firewall", "ensure", "only-p2", "--allow", "tcp:22", "--source-range", "10.0.0.0/8"); err != nil {
		t.Fatalf("ensure: %v\n%s", err, h.stderr.String())
	}
	if err := h.run("compute", "firewall", "delete", "only-p2", "--yes"); err != nil {
		t.Fatalf("delete: %v\n%s", err, h.stderr.String())
	}
	if h.gce.firewalls["other/only-p2"] != nil {
		t.Error("the rule of prod is still there")
	}
	if err := h.run("compute", "firewall", "get", "nope"); exitClass(err) != "notfound" {
		t.Errorf("get of a rule nowhere = %v, want not found", err)
	}
	h2 := newGCPHarness(t, app.Flags{}, nil)
	h2.addProfile()
	if err := h2.run("compute", "firewall", "ensure", "new-rule", "--allow", "tcp:22", "--source-range", "10.0.0.0/8"); exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "profile for gcp") {
		t.Errorf("ensure of a new rule = %v, want the choice of a profile", err)
	}
}

// With two profiles, deleting a certificate goes to the profile that holds
// it.
func TestSSLCertificateDeleteFindsTheProfile(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.addProfile()
	p := newPair(t, []string{"example.com"}, 90)
	h.addCertIn("other", "global", "web", p.chain)
	if err := h.run("compute", "ssl-certificate", "delete", "web", "--global", "--yes"); err != nil {
		t.Fatalf("delete: %v\n%s", err, h.stderr.String())
	}
	if rep := h.report(); rep.Target.Profile != "prod" || rep.Target.Project != "other" {
		t.Errorf("target = %+v", rep.Target)
	}
}

// firewall ensure --preset lb-health-check without --instance, with two
// enabled projects: a rule one project holds is ensured there without a
// --project; a rule no project holds is a create, which asks for one.
func TestFirewallEnsurePresetFindsTheProjectOfTheRule(t *testing.T) {
	h := twoProjects(t)
	h.gce.addVPCs()
	preset := []string{"compute", "firewall", "ensure", "--preset", "lb-health-check", "--network", "net-a", "--region", "us-central1"}
	if err := h.run(append(preset, "--project", "proj")...); err != nil {
		t.Fatalf("create: %v\n%s", err, h.stderr.String())
	}
	if err := h.run(preset...); err != nil {
		t.Fatalf("ensure of the existing rule: %v\n%s", err, h.stderr.String())
	}
	if rep := h.report(); rep.Target.Project != "proj" || !strings.Contains(rows(rep)[0], "unchanged") {
		t.Errorf("ensure of the existing rule = %+v %v", rep.Target, rows(rep))
	}
	if err := h.run("compute", "firewall", "ensure", "--preset", "lb-health-check", "--network", "net-a-2", "--region", "us-central1"); exitClass(err) != "ambiguous" {
		t.Errorf("ensure of a new rule = %v, want the choice of a project", err)
	}
}

// project current, which neither creates nor changes anything, covers the
// login of every profile without asking for one.
func TestProjectCurrentCoversEveryProfile(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, nil)
	h.addProfile()
	if err := h.run("project", "current"); err != nil {
		t.Fatalf("current: %v\n%s", err, h.stderr.String())
	}
	var rows []currentProject
	if h.jsonOut(&rows); len(rows) != 2 || rows[0].Profile != "lab" || rows[1].Profile != "prod" {
		t.Errorf("current = %+v", rows)
	}
}
