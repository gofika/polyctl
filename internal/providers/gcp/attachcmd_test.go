package gcp

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// setStatus sets the status of an instance of the fake.
func (f *fakeCompute) setStatus(zone, name, status string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances["proj/"+zone+"/"+name].Status = status
}

func TestAttachDisk(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "data-2", SizeGb: 50})
	// A data disk is attached to a running instance.
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "data-2"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST instances/app-prod/attachDisk"}) {
		t.Errorf("writes = %v", w)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/data-2 updated attach to app-prod as data disk"}) {
		t.Errorf("report = %v", rows)
	}
	if !strings.Contains(h.stderr.String(), "/dev/disk/by-id/google-persistent-disk-2") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	// Again: unchanged; --auto-delete changes the setting only.
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "data-2"); err != nil {
		t.Fatal(err)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/data-2 unchanged attached to app-prod already, data disk, device persistent-disk-2"}) {
		t.Errorf("report = %v", rows)
	}
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "data-2", "--auto-delete"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST instances/app-prod/setDiskAutoDelete"}) {
		t.Errorf("writes = %v", w)
	}
	if ad := attachedAs(h.gce.instance("us-central1-a", "app-prod"), "projects/proj/zones/us-central1-a/disks/data-2"); ad == nil || !ad.AutoDelete {
		t.Errorf("attachment = %+v", ad)
	}

	// Refused before anything is written: a disk of another zone, of
	// another instance, a missing one, a boot disk of a running instance.
	h.gce.addInstance("proj", "us-central1-a", "other", "10.128.0.9", "203.0.113.9")
	for _, c := range []struct {
		args       []string
		want, text string
	}{
		{[]string{"app-prod", "spare"}, "general", "disk spare is in gcp/lab, project proj, zone us-central1-b"},
		{[]string{"app-prod", "other-boot"}, "general", "attached to instance other: detach it first"},
		{[]string{"app-prod", "nosuch"}, "notfound", `disk "nosuch" in gcp/lab, project proj, zone us-central1-a`},
		{[]string{"app-prod", "data-2", "--boot"}, "general", "attached to instance app-prod"},
	} {
		err := h.run(append([]string{"compute", "instance", "attach-disk"}, c.args...)...)
		if exitClass(err) != c.want || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%v = %v, want %s %q", c.args, err, c.want, c.text)
		}
		if w := h.gce.writes(); len(w) != 0 {
			t.Errorf("%v wrote %v", c.args, w)
		}
	}
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "debian-boot", SizeGb: 10, Architecture: "X86_64",
		GuestOsFeatures: []*compute.GuestOsFeature{{Type: "UEFI_COMPATIBLE"}}})
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "debian-boot", "--boot"); exitClass(err) != "general" || !strings.Contains(err.Error(), "stop it first") {
		t.Errorf("running = %v", err)
	}
	h.gce.setStatus("us-central1-a", "app-prod", statusTerminated)
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "debian-boot", "--boot"); exitClass(err) != "general" || !strings.Contains(err.Error(), "has the boot disk app-prod-boot") {
		t.Errorf("with a boot disk = %v", err)
	}
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "app-prod-boot", "--yes"); err != nil {
		t.Fatal(err)
	}
	h.gce.writes()

	// The architecture and, with Shielded VM, UEFI must fit.
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "arm-boot", SizeGb: 10, Architecture: "ARM64"})
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "arm-boot", "--boot"); exitClass(err) != "general" || !strings.Contains(err.Error(), "disk arm-boot is arm64") {
		t.Errorf("arm disk = %v", err)
	}
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/app-prod"].ShieldedInstanceConfig = &compute.ShieldedInstanceConfig{EnableVtpm: true}
	h.gce.mu.Unlock()
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "bios-boot", SizeGb: 10})
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "bios-boot", "--boot"); exitClass(err) != "general" || !strings.Contains(err.Error(), "uses Shielded VM") {
		t.Errorf("BIOS disk = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("refusals wrote %v", w)
	}
	// A dry run writes nothing; then the boot disk is attached.
	if err := h.runDry("compute", "instance", "attach-disk", "app-prod", "debian-boot", "--boot", "--auto-delete"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	if err := h.run("compute", "instance", "attach-disk", "app-prod", "debian-boot", "--boot", "--auto-delete", "--device-name", "persistent-disk-0"); err != nil {
		t.Fatal(err)
	}
	b := bootDisk(h.gce.instance("us-central1-a", "app-prod"))
	if b == nil || lastSegment(b.Source) != "debian-boot" || !b.AutoDelete || b.DeviceName != "persistent-disk-0" {
		t.Errorf("boot disk = %+v", b)
	}
	if !strings.Contains(h.stderr.String(), "start it with `polyctl gcp compute instance start app-prod`") {
		t.Errorf("stderr: %s", h.stderr.String())
	}

	// On a terminal, the disks of the zone no instance uses are offered.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("bios-boot"))
	if err := h.run("compute", "instance", "attach-disk", "app-prod"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "app-prod-disk") || strings.Contains(l, "spare") || !strings.Contains(l, "arm-boot") {
		t.Errorf("offered: %s", l)
	}
}

func TestDetachDisk(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	// In scripts the detach needs --yes.
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "app-prod-disk"); exitClass(err) != "usage" {
		t.Errorf("without --yes = %v", err)
	}
	// By its device name, from a running instance.
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "data", "--yes"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST instances/app-prod/detachDisk"}) {
		t.Errorf("writes = %v", w)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/app-prod-disk updated detach from app-prod"}) {
		t.Errorf("report = %v", rows)
	}
	if !strings.Contains(h.stderr.String(), "Unmount the disk inside the instance first") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	// A disk that is not attached is unchanged; one that does not exist
	// is not found.
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "app-prod-disk", "--yes"); err != nil {
		t.Fatal(err)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/app-prod-disk unchanged not attached to app-prod"}) {
		t.Errorf("report = %v", rows)
	}
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "nosuch", "--yes"); exitClass(err) != "notfound" {
		t.Errorf("missing = %v", err)
	}
	// The boot disk of a running instance is refused; of a stopped one it
	// is detached, with a note.
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "app-prod-boot", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "stop it first") {
		t.Errorf("boot of a running instance = %v", err)
	}
	h.gce.setStatus("us-central1-a", "app-prod", statusTerminated)
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "app-prod-boot", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "has no boot disk now") || !strings.Contains(h.stderr.String(), "no longer deleted with the instance") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if bootDisk(h.gce.instance("us-central1-a", "app-prod")) != nil {
		t.Error("the boot disk is still attached")
	}

	// On a terminal, the disks of the instance are offered.
	h.gce.addInstance("proj", "us-central1-a", "web", "10.128.0.9", "203.0.113.9")
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("web-boot"))
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "instance", "detach-disk", "web"); exitClass(err) != "general" {
		t.Errorf("boot disk of a running instance, picked = %v", err)
	}
	p.Done()
}

// A disk called as the device of another: the name wins.
func TestDetachDiskNameFirst(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "data", SizeGb: 10})
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/app-prod"]
	in.Disks = slices.Insert(in.Disks, 1, &compute.AttachedDisk{Type: "PERSISTENT", DeviceName: "other", Mode: "READ_WRITE",
		Source: apiBase + "projects/proj/zones/us-central1-a/disks/data"})
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "detach-disk", "app-prod", "data", "--yes"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ad := range h.gce.instance("us-central1-a", "app-prod").Disks {
		got = append(got, lastSegment(ad.Source))
	}
	if !slices.Equal(got, []string{"app-prod-boot", "app-prod-disk"}) {
		t.Errorf("disks = %v", got)
	}
}
