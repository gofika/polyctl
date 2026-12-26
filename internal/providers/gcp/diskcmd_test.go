package gcp

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// diskHarness is the fake with the instance app-prod (boot disk
// app-prod-boot, Windows) and its data disk app-prod-disk attached, and a
// detached disk spare in another zone.
func diskHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, flags, nil)
	in := h.gce.addInstance("proj", "us-central1-a", "app-prod", "10.128.0.3", "203.0.113.3")
	h.gce.mu.Lock()
	boot := h.gce.disks["proj/us-central1-a/app-prod-boot"]
	boot.SizeGb, boot.Licenses = 120, []string{apiBase + "projects/windows-cloud/global/licenses/windows-server-2022-dc"}
	boot.SourceImage = apiBase + "projects/windows-cloud/global/images/windows-server-2022-dc-v20240101"
	in.Disks = append(in.Disks, &compute.AttachedDisk{AutoDelete: false, Type: "PERSISTENT", DeviceName: "data", Mode: "READ_WRITE",
		Source: apiBase + "projects/proj/zones/us-central1-a/disks/app-prod-disk"})
	h.gce.mu.Unlock()
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "app-prod-disk", SizeGb: 200, Type: "zones/us-central1-a/diskTypes/pd-ssd"})
	h.gce.addDisk("us-central1-b", &compute.Disk{Name: "spare", SizeGb: 30})
	return h
}

func TestDiskList(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	if err := h.run("compute", "disk", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []diskView
	h.jsonOut(&rows)
	if len(rows) != 3 {
		t.Fatalf("rows = %+v", rows)
	}
	boot, data, spare := rows[0], rows[1], rows[2]
	if boot.Name != "app-prod-boot" || boot.Profile != "lab" || boot.Project != "proj" || boot.Zone != "us-central1-a" || boot.SizeGB != 120 ||
		boot.System != "windows" || boot.SourceImage != "projects/windows-cloud/global/images/windows-server-2022-dc-v20240101" {
		t.Errorf("boot disk = %+v", boot)
	}
	if len(boot.Attachments) != 1 || boot.Attachments[0] != (diskAttachment{Instance: "app-prod", Boot: true, AutoDelete: true, DeviceName: "persistent-disk-0", Mode: "READ_WRITE"}) {
		t.Errorf("boot attachments = %+v", boot.Attachments)
	}
	if data.Name != "app-prod-disk" || data.Type != "pd-ssd" || len(data.Attachments) != 1 || data.Attachments[0].Boot || data.Attachments[0].AutoDelete || data.Attachments[0].DeviceName != "data" {
		t.Errorf("data disk = %+v", data)
	}
	if spare.Name != "spare" || spare.Zone != "us-central1-b" || len(spare.Users) != 0 || len(spare.Attachments) != 0 || spare.System != "" {
		t.Errorf("spare disk = %+v", spare)
	}

	// A table: the project folds into the heading.
	h = diskHarness(t, app.Flags{Output: "table"})
	if err := h.run("compute", "disk", "list", "--zone", "us-central1-a"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "NAME           SIZE   TYPE         STATUS  SCHEDULE  SYSTEM   IMAGE                             USED-BY   BOOT  AUTO-DELETE") ||
		!strings.Contains(out, "app-prod-boot  120GB  pd-balanced  READY   none      windows  windows-server-2022-dc-v20240101  app-prod  yes   yes") ||
		!strings.Contains(out, "app-prod-disk  200GB  pd-ssd       READY   none      -        -                                 app-prod  no    no") || strings.Contains(out, "spare") {
		t.Errorf("table:\n%s", out)
	}
	if !strings.Contains(h.stderr.String(), "2 disks via gcp/lab, project proj, zone us-central1-a") {
		t.Errorf("heading: %s", h.stderr.String())
	}
}

func TestDiskGet(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	if err := h.run("compute", "disk", "get", "app-prod-disk"); err != nil {
		t.Fatal(err)
	}
	var v diskView
	h.jsonOut(&v)
	if v.Name != "app-prod-disk" || v.SizeGB != 200 || len(v.Attachments) != 1 || v.Attachments[0].Instance != "app-prod" || v.Attachments[0].AutoDelete {
		t.Errorf("view = %+v", v)
	}
	if !strings.Contains(h.stderr.String(), "disk app-prod-disk via gcp/lab, project proj, zone us-central1-a") {
		t.Errorf("stderr: %s", h.stderr.String())
	}

	if err := h.run("compute", "disk", "get", "nosuch"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), `disk "nosuch" in gcp/lab, project proj`) {
		t.Errorf("missing disk = %v", err)
	}
	if err := h.run("compute", "disk", "get", "Bad_Name"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}

	// One name in two zones: exit code 5 naming --zone; --zone chooses.
	h.gce.addDisk("us-central1-a", &compute.Disk{Name: "spare", SizeGb: 40})
	err := h.run("compute", "disk", "get", "spare")
	if exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "--zone <zone>") {
		t.Fatalf("same name in two zones = %v", err)
	}
	if err := h.run("compute", "disk", "get", "spare", "--zone", "us-central1-a"); err != nil {
		t.Fatal(err)
	}
	h.jsonOut(&v)
	if v.Zone != "us-central1-a" || v.SizeGB != 40 {
		t.Errorf("--zone = %+v", v)
	}
	// A terminal asks which one.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("us-central1-b"))
	if err := h.run("compute", "disk", "get", "spare"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	h.jsonOut(&v)
	if v.Zone != "us-central1-b" {
		t.Errorf("picked = %+v", v)
	}
}

func TestDiskCreate(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	// From the latest Debian image, of its minimum size.
	if err := h.run("compute", "disk", "create", "web-2-boot", "--zone", "us-central1-a", "--os", "debian"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST disks"}) {
		t.Errorf("writes = %v", w)
	}
	d := h.gce.disk("us-central1-a", "web-2-boot")
	if d == nil || d.SizeGb != 10 || !strings.HasSuffix(d.SourceImage, "/debian-13-trixie-v20261116") || !strings.HasSuffix(d.Type, "/diskTypes/pd-balanced") {
		t.Fatalf("disk = %+v", d)
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/web-2-boot created 10GB pd-balanced, image debian-13-trixie-v20261116"}) {
		t.Errorf("report = %v", rows)
	}

	// An existing name, a size below the image's, flags that exclude each
	// other, an empty disk without a size: nothing is written.
	for _, c := range []struct {
		args []string
		want string
		text string
	}{
		{[]string{"web-2-boot", "--zone", "us-central1-a", "--size", "20"}, "general", "disk web-2-boot already exists"},
		{[]string{"tiny", "--zone", "us-central1-a", "--os", "windows", "--size", "20"}, "usage", "smaller than the 50 GB image"},
		{[]string{"x", "--zone", "us-central1-a", "--os", "debian", "--from-snapshot", "s1"}, "usage", "mutually exclusive"},
		{[]string{"x", "--zone", "us-central1-a"}, "usage", "an empty disk needs --size"},
		{[]string{"x", "--size", "10"}, "usage", "--zone is required"},
		{[]string{"x", "--zone", "us-central1-a", "--os-version", "12"}, "usage", "--os-version needs --os"},
		{[]string{"x", "--zone", "us-central1-a", "--size", "10", "--type", "pd-fast"}, "usage", `--type "pd-fast"`},
	} {
		err := h.run(append([]string{"compute", "disk", "create"}, c.args...)...)
		if exitClass(err) != c.want || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%v = %v, want %s %q", c.args, err, c.want, c.text)
		}
		if w := h.gce.writes(); len(w) != 0 {
			t.Errorf("%v wrote %v", c.args, w)
		}
	}

	// An empty disk; a dry run writes nothing.
	if err := h.runDry("compute", "disk", "create", "data-2", "--zone", "us-central1-b", "--size", "200", "--type", "pd-ssd"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	if err := h.run("compute", "disk", "create", "data-2", "--zone", "us-central1-b", "--size", "200", "--type", "pd-ssd"); err != nil {
		t.Fatal(err)
	}
	if d := h.gce.disk("us-central1-b", "data-2"); d == nil || d.SizeGb != 200 || d.SourceImage != "" || !strings.HasSuffix(d.Type, "/pd-ssd") {
		t.Errorf("empty disk = %+v", d)
	}

	// From a snapshot, of its size.
	h.gce.addSnapshot("spare-snap", "us-central1-b", "spare", 30, fakeDiskTime(20))
	if err := h.run("compute", "disk", "create", "restored", "--zone", "us-central1-b", "--from-snapshot", "spare-snap"); err != nil {
		t.Fatal(err)
	}
	if d := h.gce.disk("us-central1-b", "restored"); d == nil || d.SizeGb != 30 || !strings.HasSuffix(d.SourceSnapshot, "/global/snapshots/spare-snap") {
		t.Errorf("restored disk = %+v", d)
	}
	if err := h.run("compute", "disk", "create", "r2", "--zone", "us-central1-b", "--from-snapshot", "spare-snap", "--size", "10"); exitClass(err) != "usage" {
		t.Errorf("smaller than the snapshot = %v", err)
	}
	if err := h.run("compute", "disk", "create", "r3", "--zone", "us-central1-b", "--from-snapshot", "nosuch"); exitClass(err) != "notfound" {
		t.Errorf("missing snapshot = %v", err)
	}
}

// On a terminal, disk create asks the zone, the name (checked as it is
// typed) and the content.
func TestDiskCreateAsks(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.rt.Flags.NonInteractive = false
	p := h.answer("us-central1-a", "app-prod-disk", "new-disk", prompttest.Label("ubuntu"))
	if err := h.run("compute", "disk", "create"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if len(p.Asked) != 4 || p.Asked[0].Title != "Zone" || p.Asked[3].Title != "Content of the disk" {
		t.Fatalf("asked %+v", p.Asked)
	}
	if d := h.gce.disk("us-central1-a", "new-disk"); d == nil || !strings.Contains(d.SourceImage, "/ubuntu-os-cloud/") {
		t.Errorf("disk = %+v", d)
	}
	// An empty disk, of the size typed.
	p = h.answer(prompttest.Label("Empty disk"), "0", "25")
	if err := h.run("compute", "disk", "create", "blank", "--zone", "us-central1-a"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if d := h.gce.disk("us-central1-a", "blank"); d == nil || d.SizeGb != 25 {
		t.Errorf("empty disk = %+v", d)
	}
}

func TestDiskDelete(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	// An attached disk is refused, naming detach-disk.
	err := h.run("compute", "disk", "delete", "app-prod-disk", "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "polyctl gcp compute instance detach-disk app-prod app-prod-disk") {
		t.Errorf("attached = %v", err)
	}
	// In scripts the deletion needs --yes; a dry run writes nothing.
	if err := h.run("compute", "disk", "delete", "spare"); exitClass(err) != "usage" {
		t.Errorf("without --yes = %v", err)
	}
	if err := h.runDry("compute", "disk", "delete", "spare"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "WARNING: the disk has no snapshot") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	h.gce.addSnapshot("spare-old", "us-central1-b", "spare", 30, fakeDiskTime(10))
	h.gce.addSnapshot("spare-new", "us-central1-b", "spare", 30, fakeDiskTime(20))
	if err := h.run("compute", "disk", "delete", "spare", "--yes"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "newest snapshot spare-new") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"DELETE disks/spare"}) {
		t.Errorf("writes = %v", w)
	}
	if h.gce.disk("us-central1-b", "spare") != nil {
		t.Error("the disk is still there")
	}
	if rows := rows(h.report()); !slices.Equal(rows, []string{"disk/spare deleted 30GB pd-balanced"}) {
		t.Errorf("report = %v", rows)
	}
	// On a terminal, without <disk>, the detached disks are offered.
	h.gce.addDisk("us-central1-b", &compute.Disk{Name: "spare-2", SizeGb: 10})
	h.rt.Flags.NonInteractive = false
	p := h.answer("0")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "disk", "delete"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "app-prod") || !strings.Contains(l, "spare-2") {
		t.Errorf("offered: %s", l)
	}
}

// runDry runs `polyctl gcp <args>` with --dry-run, a root flag.
func (h *gcpHarness) runDry(args ...string) error {
	h.t.Helper()
	h.rt.Flags.DryRun = true
	defer func() { h.rt.Flags.DryRun = false }()
	return h.run(args...)
}

// A disk view in JSON names every field, empty lists included.
func TestDiskViewJSON(t *testing.T) {
	b, err := json.Marshal(diskFromAPI(&compute.Disk{Name: "d"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`"licenses":[]`, `"users":[]`, `"attachments":[]`, `"snapshot_schedules":[]`, `"guest_os_features":[]`, `"system":""`} {
		if !strings.Contains(string(b), f) {
			t.Errorf("%s lacks %s", b, f)
		}
	}
}

// autoDeleteOf is the auto-delete setting of a disk of app-prod.
func (h *gcpHarness) autoDeleteOf(disk string) bool {
	h.t.Helper()
	ad := attachedAs(h.gce.instance("us-central1-a", "app-prod"), apiBase+"projects/proj/zones/us-central1-a/disks/"+disk)
	if ad == nil {
		h.t.Fatalf("app-prod does not hold %s", disk)
	}
	return ad.AutoDelete
}

// update changes the auto-delete setting of an attached disk in place.
func TestDiskUpdate(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	if err := h.run("compute", "disk", "update", "app-prod-disk"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--auto-delete=false") {
		t.Errorf("no flag = %v", err)
	}
	if err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete=false"); err != nil || len(h.gce.writes()) != 0 {
		t.Errorf("unchanged = %v, writes %v", err, h.gce.writes())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"disk/app-prod-disk unchanged auto-delete no on instance app-prod"}) {
		t.Errorf("unchanged rows = %v", r)
	}
	if err := h.runDry("compute", "disk", "update", "app-prod-disk", "--auto-delete"); err != nil || len(h.gce.writes()) != 0 {
		t.Errorf("dry run = %v, writes %v", err, h.gce.writes())
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"disk/app-prod-disk would_update auto-delete no -> yes on instance app-prod"}) {
		t.Errorf("dry run rows = %v", r)
	}
	if err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || h.autoDeleteOf("app-prod-disk") {
		t.Errorf("no --yes = %v", err)
	}
	if err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete", "--yes"); err != nil || !h.autoDeleteOf("app-prod-disk") {
		t.Fatalf("on = %v", err)
	}
	if err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete=false", "--yes"); err != nil || h.autoDeleteOf("app-prod-disk") {
		t.Fatalf("off = %v", err)
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"disk/app-prod-disk updated auto-delete yes -> no on instance app-prod"}) {
		t.Errorf("rows = %v", r)
	}
	if got := h.gce.writes(); !slices.Equal(got, []string{"POST instances/app-prod/setDiskAutoDelete"}) {
		t.Errorf("writes = %v", got)
	}
	if !strings.Contains(h.stderr.String(), "attached to app-prod as data disk, device data, deleted with the instance") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
}

// The API takes the device name of an attachment. When that stands for
// another disk by the time the question is answered, nothing is sent.
func TestDiskUpdateReplacedMeanwhile(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.interactive()
	h.rt.Stdin = &meanwhile{change: func() {
		in := h.gce.instance("us-central1-a", "app-prod")
		h.gce.mu.Lock()
		defer h.gce.mu.Unlock()
		attachedAs(in, apiBase+"projects/proj/zones/us-central1-a/disks/app-prod-disk").Source = apiBase + "projects/proj/zones/us-central1-a/disks/spare"
	}}
	err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "the disks of the instance have changed since you were asked") {
		t.Errorf("err = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("writes = %v", w)
	}
}

// A zone that could not be read may hold the disk: that is no "there is
// none", which a query would answer with exit code 0.
func TestDiskGetUnreachable(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.gce.unreachable = "zones/europe-west1-b"
	if err := h.run("compute", "disk", "get", "nope"); !errors.Is(err, platform.ErrUnanswered) || !strings.Contains(err.Error(), "zones/europe-west1-b of gcp/lab, project proj could not be reached") {
		t.Errorf("a disk not found = %v", err)
	}
	if err := h.run("compute", "disk", "get", "app-prod-disk"); err != nil {
		t.Errorf("a disk found = %v", err)
	}
}

// A disk no instance uses has no such setting: keeping it is unchanged,
// deleting it with an instance needs one.
func TestDiskUpdateDetached(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	if err := h.run("compute", "disk", "update", "spare", "--auto-delete=false"); err != nil {
		t.Errorf("off = %v", err)
	}
	if r := rows(h.report()); !slices.Equal(r, []string{"disk/spare unchanged attached to no instance"}) {
		t.Errorf("rows = %v", r)
	}
	if err := h.run("compute", "disk", "update", "spare", "--auto-delete", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "attach-disk <instance> spare --auto-delete") {
		t.Errorf("on = %v", err)
	}
	if len(h.gce.writes()) != 0 {
		t.Errorf("writes %v", h.gce.writes())
	}
}

// A disk several instances hold (read-only) is changed on each of them.
func TestDiskUpdateShared(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	in := h.gce.addInstance("proj", "us-central1-a", "app-2", "10.128.0.4", "")
	h.gce.mu.Lock()
	in.Disks = append(in.Disks, &compute.AttachedDisk{AutoDelete: true, Type: "PERSISTENT", DeviceName: "shared", Mode: "READ_ONLY",
		Source: apiBase + "projects/proj/zones/us-central1-a/disks/app-prod-disk"})
	h.gce.mu.Unlock()
	if err := h.run("compute", "disk", "update", "app-prod-disk", "--auto-delete=false", "--yes"); err != nil {
		t.Fatal(err)
	}
	r := rows(h.report())
	slices.Sort(r)
	if !slices.Equal(r, []string{"disk/app-prod-disk unchanged auto-delete no on instance app-prod", "disk/app-prod-disk updated auto-delete yes -> no on instance app-2"}) {
		t.Errorf("rows = %v", r)
	}
}

// On a terminal the attached disks are offered, then on or off with the
// current value marked, and the change is confirmed.
func TestDiskUpdateAsks(t *testing.T) {
	h := diskHarness(t, app.Flags{})
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("app-prod-boot"), "off")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "disk", "update"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "spare") {
		t.Errorf("a detached disk is offered: %s", l)
	}
	if l := prompttest.Labels(p.Asked[1].Options); !strings.Contains(l, "On  (current)") {
		t.Errorf("labels %s", l)
	}
	if s := h.stderr.String(); !strings.Contains(s, "Keep disk app-prod-boot (") || !strings.Contains(s, "when instance app-prod is deleted?") {
		t.Errorf("stderr = %s", s)
	}
	if h.autoDeleteOf("app-prod-boot") {
		t.Error("the boot disk is still deleted with the instance")
	}
}
