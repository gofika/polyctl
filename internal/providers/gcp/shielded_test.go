package gcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
)

// shieldedHarness has lua-work running with the vTPM and integrity
// monitoring on, as create makes it, a static external IP and an
// ephemeral internal one. Its console holds the output of the boot it
// ran, login prompt included.
func shieldedHarness(t *testing.T) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, app.Flags{}, nil)
	in := h.gce.addInstance("proj", "us-central1-a", "lua-work", "10.128.0.5", "34.1.0.5")
	h.gce.mu.Lock()
	in.ShieldedInstanceConfig = &compute.ShieldedInstanceConfig{EnableVtpm: true, EnableIntegrityMonitoring: true}
	h.gce.mu.Unlock()
	h.gce.addAddress("us-central1", &compute.Address{Name: "lua-work-external-ip", Address: "34.1.0.5", AddressType: addrExternal})
	h.gce.consoleOf("us-central1-a", "lua-work", 1).buf = strings.Repeat("[   12.345678] the system before\r\n", 20) +
		"\r\nDebian GNU/Linux 12 lua-work ttyS0\r\n\r\nlua-work login: "
	return h
}

// bootsOnStart makes the console of lua-work show a boot after each
// start: firmware output at the first read after it, then the end of the
// boot (done) at the second. With reset, the console starts over with the
// start, else it keeps what it held.
func bootsOnStart(h *gcpHarness, reset bool, done string) {
	c := h.gce.consoleOf("us-central1-a", "lua-work", 1)
	started := -1
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	h.gce.onRequest = func(f *fakeCompute, method, path string) {
		if method == "POST" && strings.HasSuffix(path, "/instances/lua-work/start") {
			started = c.reads
			if reset {
				c.buf, c.dropped = "", 0
			}
		}
	}
	c.onRead = func(n int) {
		switch {
		case started < 0:
		case n == started+1:
			c.buf += "BdsDxe: starting Boot0001 \"UEFI Google PersistentDisk\"\r\n[    0.000000] Linux version 6.12.0-cloud-amd64\r\n"
		case n == started+2:
			c.buf += done
		}
	}
}

const loginPrompt = "[  OK  ] Started ssh.service - OpenBSD Secure Shell server.\r\n\r\nDebian GNU/Linux 13 lua-work ttyS0\r\n\r\nlua-work login: "

func (h *gcpHarness) shieldedOf() shielded {
	h.t.Helper()
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	return shieldedOf(h.gce.instances["proj/us-central1-a/lua-work"])
}

// Secure Boot on: as for resize, the internal IP is made static, the
// instance stopped, changed and started again. The three options are sent,
// false included.
func TestInstanceUpdateShielded(t *testing.T) {
	h := shieldedHarness(t)
	h.rt.Flags.DryRun = true
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot"); err != nil || len(h.gce.writes()) != 0 {
		t.Fatalf("dry run = %v, writes %v", err, h.gce.writes())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{
		"address/lua-work-external-ip unchanged 34.1.0.5 already static",
		"address/lua-work-internal-ip would_create promote 10.128.0.5 to a static internal address",
		"instance/lua-work/stop would_update stop",
		"instance/lua-work/shielded-vm would_update secure boot false -> true",
		"instance/lua-work/start would_update start",
	}) {
		t.Errorf("dry run rows = %v", r)
	}
	h.rt.Flags.DryRun = false
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot"); exitClass(err) != "usage" || len(h.gce.writes()) != 0 {
		t.Errorf("no --yes = %v, writes %v", err, h.gce.writes())
	}
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got, want := h.gce.writes(), []string{"POST addresses", "POST instances/lua-work/stop", "PATCH instances/lua-work/updateShieldedInstanceConfig",
		"POST instances/lua-work/start"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	if got := h.shieldedOf(); got != (shielded{true, true, true}) {
		t.Errorf("options = %v", got)
	}
	if in := h.gce.instance("us-central1-a", "lua-work"); in.Status != statusRunning {
		t.Errorf("status = %s", in.Status)
	}
	if r := rows(h.report()); len(r) != 5 || r[3] != "instance/lua-work/shielded-vm updated secure boot false -> true" || r[4] != "instance/lua-work/start updated start; RUNNING" {
		t.Errorf("rows = %v", r)
	}
	if !strings.Contains(h.stderr.String(), "instance lua-work updated via gcp/lab") || len(h.gce.learnt) != 0 {
		t.Errorf("stderr = %s, learnt %v", h.stderr.String(), h.gce.learnt)
	}

	// Set already: unchanged, nothing written.
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--vtpm"); err != nil || len(h.gce.writes()) != 0 {
		t.Errorf("unchanged = %v, writes %v", err, h.gce.writes())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/shielded-vm unchanged secure boot true, vtpm true, integrity monitoring true"}) {
		t.Errorf("unchanged rows = %v", r)
	}

	// The vTPM off takes integrity monitoring with it, and false is sent.
	if err := h.run("compute", "instance", "update", "lua-work", "--vtpm=false", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if got := h.shieldedOf(); got != (shielded{true, false, false}) {
		t.Errorf("options = %v", got)
	}
	if body := h.gce.shieldedBodies[len(h.gce.shieldedBodies)-1]; !strings.Contains(body, `"enableVtpm":false`) || !strings.Contains(body, `"enableIntegrityMonitoring":false`) || !strings.Contains(body, `"enableSecureBoot":true`) {
		t.Errorf("body = %s", body)
	}
	if r := rows(h.report()); !slices.Contains(r, "instance/lua-work/shielded-vm updated vtpm true -> false, integrity monitoring true -> false") {
		t.Errorf("rows = %v", r)
	}
	if !strings.Contains(h.stderr.String(), "integrity monitoring of instance lua-work goes off with the vTPM") {
		t.Errorf("stderr = %s", h.stderr.String())
	}

	// A stopped instance stays stopped; --start starts it.
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Status = statusTerminated
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "update", "lua-work", "--vtpm"); err != nil {
		t.Fatal(err)
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/shielded-vm updated vtpm false -> true"}) || !strings.Contains(h.stderr.String(), "stays stopped") {
		t.Errorf("rows = %v\n%s", r, h.stderr.String())
	}
	if err := h.run("compute", "instance", "update", "lua-work", "--integrity-monitoring", "--start"); err != nil {
		t.Fatal(err)
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/shielded-vm updated integrity monitoring false -> true", "instance/lua-work/start updated start; RUNNING"}) {
		t.Errorf("rows = %v", r)
	}
}

func TestInstanceUpdateShieldedUsage(t *testing.T) {
	h := shieldedHarness(t)
	for _, args := range [][]string{
		{},
		{"--vtpm=false", "--integrity-monitoring"},
		{"--learn-integrity-policy", "--integrity-monitoring=false"},
		{"--learn-integrity-policy", "--vtpm=false"},
		{"--secure-boot", "--wait-port", "70000"},
		{"--secure-boot", "--timeout", "0s"},
	} {
		if err := h.run(append([]string{"compute", "instance", "update", "lua-work"}, args...)...); exitClass(err) != "usage" {
			t.Errorf("%v = %v", args, err)
		}
	}
	// Integrity monitoring on an instance without the vTPM needs --vtpm.
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].ShieldedInstanceConfig = nil
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "update", "lua-work", "--integrity-monitoring", "--yes"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "pass --vtpm too") {
		t.Errorf("no vtpm = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("writes = %v", w)
	}
}

// On a running instance that is not restarted, the baseline is learnt at
// once, from the boot it ran.
func TestInstanceUpdateLearn(t *testing.T) {
	h := shieldedHarness(t)
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/shielded-integrity-policy updated learnt from the last boot"}) {
		t.Errorf("rows = %v", r)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"PATCH instances/lua-work/setShieldedInstanceIntegrityPolicy"}) || h.countCalls("serialPort") != 0 {
		t.Errorf("writes = %v, console reads %d", w, h.countCalls("serialPort"))
	}
	// --learn-integrity-policy=false alone: nothing to do.
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy=false"); err != nil || len(h.gce.writes()) != 0 || len(h.gce.learnt) != 1 {
		t.Errorf("=false = %v, writes %v", err, h.gce.writes())
	}
	// A stopped instance: --start, or exit code 1; --start=false contradicts.
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Status = statusTerminated
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy"); exitClass(err) != "general" || !strings.Contains(err.Error(), "pass --start") {
		t.Errorf("stopped = %v", err)
	}
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy", "--start=false"); exitClass(err) != "usage" {
		t.Errorf("--start=false = %v", err)
	}
	// Without integrity monitoring there is nothing to learn: skipped.
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Status = statusRunning
	h.gce.instances["proj/us-central1-a/lua-work"].ShieldedInstanceConfig = &compute.ShieldedInstanceConfig{EnableVtpm: true}
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy"); err != nil {
		t.Fatal(err)
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/shielded-integrity-policy skipped integrity monitoring is off"}) || len(h.gce.writes()) != 0 {
		t.Errorf("rows = %v, writes %v", r, h.gce.writes())
	}
}

// After a restart, the baseline is learnt once the console shows the end
// of the new boot, not from the login prompt of the boot before, whether
// the console keeps what it held or starts over.
func TestInstanceUpdateLearnAfterBoot(t *testing.T) {
	for _, reset := range []bool{false, true} {
		h := shieldedHarness(t)
		bootsOnStart(h, reset, loginPrompt)
		if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--learn-integrity-policy", "--yes"); err != nil {
			t.Fatalf("reset %v: %v\n%s", reset, err, h.stderr.String())
		}
		// Read 1 is the mark before the stop; the end of the boot is
		// there from read 3 on.
		if !slices.Equal(h.gce.learnt, []string{"lua-work@3"}) {
			t.Errorf("reset %v: learnt %v\n%s", reset, h.gce.learnt, h.stderr.String())
		}
		r := rows(h.report())
		if len(r) != 6 || r[5] != "instance/lua-work/shielded-integrity-policy updated learnt from the last boot" {
			t.Errorf("reset %v: rows = %v", reset, r)
		}
		if !strings.Contains(h.stderr.String(), "the system of instance lua-work has booted: its console shows it") {
			t.Errorf("reset %v: stderr = %s", reset, h.stderr.String())
		}
	}
	// systemd reaching the multi-user target counts too, and so does the
	// guest agent starting, which Windows prints as well.
	for _, done := range []string{
		"[\x1b[0;32m  OK  \x1b[0m] Reached target \x1b[0;1;39mmulti-user.target\x1b[0m - Multi-User System.\r\n",
		"2026/12/18 10:00:00 GCEGuestAgent: GCE Agent Started (version 20261201.00)\r\n",
	} {
		h := shieldedHarness(t)
		bootsOnStart(h, false, done)
		if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--learn-integrity-policy", "--yes"); err != nil || !slices.Equal(h.gce.learnt, []string{"lua-work@3"}) {
			t.Errorf("%q = %v, learnt %v", done, err, h.gce.learnt)
		}
	}
}

// A stopped instance started by --start: its console could not be read
// before, so what it holds at the first read after the start does not
// count.
func TestInstanceUpdateLearnStopped(t *testing.T) {
	h := shieldedHarness(t)
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Status = statusTerminated
	h.gce.mu.Unlock()
	bootsOnStart(h, false, loginPrompt)
	if err := h.run("compute", "instance", "update", "lua-work", "--learn-integrity-policy", "--start"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if !slices.Equal(h.gce.learnt, []string{"lua-work@2"}) {
		t.Errorf("learnt %v\n%s", h.gce.learnt, h.stderr.String())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"instance/lua-work/start updated start; RUNNING",
		"instance/lua-work/shielded-integrity-policy updated learnt from the last boot"}) {
		t.Errorf("rows = %v", r)
	}
}

// When the end of the boot does not show within --timeout, or the console
// cannot be read, the baseline is skipped with a note (exit code 0); an
// open --wait-port counts as the end of the boot.
func TestInstanceUpdateLearnUnsure(t *testing.T) {
	h := shieldedHarness(t)
	bootsOnStart(h, false, "still booting\r\n")
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--learn-integrity-policy", "--timeout", "1m", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	r := rows(h.report())
	if len(r) != 6 || r[5] != "instance/lua-work/shielded-integrity-policy skipped the system of instance lua-work did not show the end of its boot within 1m0s" || len(h.gce.learnt) != 0 {
		t.Errorf("rows = %v, learnt %v", r, h.gce.learnt)
	}
	if !strings.Contains(h.stderr.String(), "`polyctl gcp compute instance update lua-work --learn-integrity-policy`") {
		t.Errorf("stderr = %s", h.stderr.String())
	}

	h = shieldedHarness(t)
	h.gce.fail["serialPort"] = fakeErr{403, "forbidden", "Required 'compute.instances.getSerialPortOutput' permission"}
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--learn-integrity-policy", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if r := rows(h.report()); len(r) != 6 || !strings.HasPrefix(r[5], "instance/lua-work/shielded-integrity-policy skipped the console of instance lua-work cannot be read") {
		t.Errorf("rows = %v", r)
	}

	// The port answers: learnt without the console.
	dialTCP = func(_ context.Context, addr string, _ time.Duration) error {
		if addr == "34.1.0.5:22" {
			return nil
		}
		return errors.New("refused")
	}
	h = shieldedHarness(t)
	h.gce.fail["serialPort"] = fakeErr{403, "forbidden", "Required 'compute.instances.getSerialPortOutput' permission"}
	if err := h.run("compute", "instance", "update", "lua-work", "--secure-boot", "--learn-integrity-policy", "--wait-port", "22", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if len(h.gce.learnt) != 1 || !strings.Contains(h.stderr.String(), "has booted: port 22 of 34.1.0.5:22 accepts connections") {
		t.Errorf("learnt %v\n%s", h.gce.learnt, h.stderr.String())
	}
}

// With integrity monitoring, reinstall learns the baseline once the new
// system has booted: the last step, in the dry run too. Without a start,
// or with --learn-integrity-policy=false, a note names the command.
func TestReinstallLearnsIntegrity(t *testing.T) {
	newHarness := func() *gcpHarness {
		h := reinstallHarness(t, app.Flags{})
		h.gce.mu.Lock()
		h.gce.instances["proj/us-central1-a/lua-work"].ShieldedInstanceConfig = &compute.ShieldedInstanceConfig{EnableVtpm: true, EnableIntegrityMonitoring: true}
		h.gce.mu.Unlock()
		h.gce.consoleOf("us-central1-a", "lua-work", 1).buf = strings.Repeat("GCEGuestAgent: GCE Agent Started\r\n", 20)
		return h
	}
	h := newHarness()
	if err := h.runDry("compute", "instance", "reinstall", "lua-work", "--os", "debian"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if r := rows(h.report()); len(r) == 0 || r[len(r)-1] != "instance/lua-work/shielded-integrity-policy would_update learn the integrity baseline once the system has booted" {
		t.Errorf("dry run rows = %v", r)
	}
	if !strings.Contains(h.stderr.String(), "  integrity      a new baseline, learnt once the new system has booted (Shielded VM)") || len(h.gce.writes()) != 0 {
		t.Errorf("stderr = %s, writes %v", h.stderr.String(), h.gce.writes())
	}

	bootsOnStart(h, false, loginPrompt)
	if err := h.run("compute", "instance", "reinstall", "lua-work", "--os", "debian", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if !slices.Equal(h.gce.learnt, []string{"lua-work@3"}) {
		t.Errorf("learnt %v\n%s", h.gce.learnt, h.stderr.String())
	}
	w := h.gce.writes()
	if len(w) == 0 || w[len(w)-1] != "PATCH instances/lua-work/setShieldedInstanceIntegrityPolicy" {
		t.Errorf("writes = %v", w)
	}
	if r := rows(h.report()); r[len(r)-1] != "instance/lua-work/shielded-integrity-policy updated learnt from the last boot" {
		t.Errorf("rows = %v", r)
	}
	if strings.Contains(h.stderr.String(), "gcloud") || strings.Contains(h.stderr.String(), "fail the baseline") {
		t.Errorf("stderr = %s", h.stderr.String())
	}

	for _, c := range []struct{ flag, when string }{
		{"--learn-integrity-policy=false", "once it has booted"},
		{"--start=false", "once it runs and has booted"},
	} {
		h := newHarness()
		if err := h.run("compute", "instance", "reinstall", "lua-work", "--os", "debian", c.flag, "--yes"); err != nil {
			t.Fatalf("%s: %v\n%s", c.flag, err, h.stderr.String())
		}
		for _, r := range rows(h.report()) {
			if strings.Contains(r, "shielded-integrity-policy") {
				t.Errorf("%s: row %s", c.flag, r)
			}
		}
		if note := "until it learns one, " + c.when + ": `polyctl gcp compute instance update lua-work --learn-integrity-policy`"; !strings.Contains(h.stderr.String(), note) || len(h.gce.learnt) != 0 {
			t.Errorf("%s: learnt %v, stderr lacks %q:\n%s", c.flag, h.gce.learnt, note, h.stderr.String())
		}
	}
}
