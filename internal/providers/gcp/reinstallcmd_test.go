package gcp

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// reinstallHarness is metadataHarness with app-prod a Windows instance
// whose IPs are static (app-prod-pub-ip, app-prod-priv-ip) and whose boot
// disk supports UEFI, as the Debian images do.
func reinstallHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := metadataHarness(t, flags)
	h.gce.mu.Lock()
	boot := h.gce.disks["proj/us-central1-a/app-prod-boot"]
	boot.GuestOsFeatures = []*compute.GuestOsFeature{{Type: "UEFI_COMPATIBLE"}, {Type: "WINDOWS"}}
	for _, img := range h.gce.images["debian-cloud"] {
		img.GuestOsFeatures = []*compute.GuestOsFeature{{Type: "UEFI_COMPATIBLE"}, {Type: "GVNIC"}}
	}
	h.gce.mu.Unlock()
	h.gce.addAddress("us-central1", &compute.Address{Name: "app-prod-pub-ip", Address: "203.0.113.3", AddressType: addrExternal})
	h.gce.addAddress("us-central1", &compute.Address{Name: "app-prod-priv-ip", Address: "10.128.0.3", AddressType: addrInternal, Subnetwork: "default"})
	return h
}

// startupScript writes a startup script for --startup-script-file.
func startupScript(t *testing.T) (path, content string) {
	t.Helper()
	content = "#!/bin/sh\napt-get install -y dante-server\n"
	path = filepath.Join(t.TempDir(), "setup.sh")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, content
}

// attached says how app-prod holds its disks: "name:device:boot,auto".
func (h *gcpHarness) attached() []string {
	h.t.Helper()
	var out []string
	for _, ad := range h.gce.instance("us-central1-a", "app-prod").Disks {
		s := lastSegment(ad.Source) + ":" + ad.DeviceName
		if ad.Boot {
			s += ":boot"
		}
		if ad.AutoDelete {
			s += ":auto"
		}
		out = append(out, s)
	}
	return out
}

// Windows to Debian: the new disk is made before the stop, the snapshots
// are taken while the instance is stopped, the disks are swapped, the
// startup script is written before the start, and the keys of Windows
// leave the metadata once Debian runs. Everything else stays.
func TestReinstall(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	script, content := startupScript(t)
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--os-version", "13", "--detach-data-disks", "--snapshot",
		"--startup-script-file", script, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	in := h.gce.instance("us-central1-a", "app-prod")
	if in.Status != statusRunning {
		t.Errorf("status = %s", in.Status)
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot-20260101:persistent-disk-0:boot:auto"}) {
		t.Errorf("disks = %v", got)
	}
	if internal, external := ips(in); internal != "10.128.0.3" || external != "203.0.113.3" {
		t.Errorf("IPs = %s %s", internal, external)
	}
	if in.Tags == nil || !slices.Equal(in.Tags.Items, []string{"web"}) {
		t.Errorf("tags = %+v", in.Tags)
	}
	d := h.gce.disk("us-central1-a", "app-prod-boot-20260101")
	if d == nil || d.SizeGb != 10 || lastSegment(d.Type) != "pd-balanced" || !strings.HasSuffix(d.SourceImage, "/debian-13-trixie-v20261116") {
		t.Errorf("new disk = %+v", d)
	}
	old, data := h.gce.disk("us-central1-a", "app-prod-boot"), h.gce.disk("us-central1-a", "app-prod-disk")
	if len(old.Users) != 0 || old.Labels[oldBootLabel] != "app-prod" {
		t.Errorf("old boot disk = %+v", old)
	}
	if len(data.Users) != 0 || data.Labels[detachedLabel] != "app-prod" {
		t.Errorf("data disk = %+v", data)
	}
	for _, s := range []string{"app-prod-boot-20260101-000000", "app-prod-disk-20260101-000000"} {
		if h.gce.snapshots["proj/"+s] == nil {
			t.Errorf("no snapshot %s", s)
		}
	}
	md := h.metadataOf()
	if md[startupScriptKey] != content || md["env"] != "prod" {
		t.Errorf("metadata = %v", md)
	}
	for _, k := range []string{windowsKeysKey, windowsStartupScriptKey, "sysprep-specialize-script-cmd"} {
		if _, ok := md[k]; ok {
			t.Errorf("%s is still set: %v", k, md)
		}
	}
	want := []string{
		"POST disks",
		"POST instances/app-prod/stop",
		"POST snapshots", "POST snapshots",
		"POST instances/app-prod/detachDisk", "POST instances/app-prod/detachDisk",
		"POST instances/app-prod/attachDisk",
		"POST instances/app-prod/setMetadata",
		"POST instances/app-prod/start",
		"POST instances/app-prod/setMetadata", "POST instances/app-prod/setMetadata", "POST instances/app-prod/setMetadata",
		"POST disks/app-prod-boot/setLabels", "POST disks/app-prod-disk/setLabels",
	}
	if got := h.gce.writes(); !slices.Equal(got, want) {
		t.Errorf("writes:\n%s", strings.Join(got, "\n"))
	}
	errOut := h.stderr.String()
	for _, s := range []string{
		"instance app-prod via gcp/lab, project proj, zone us-central1-a is RUNNING, with windows on boot disk app-prod-boot (120GB pd-balanced)",
		"note: no SSH key given: the instance accepts the SSH keys of the project metadata",
		"instance app-prod reinstalled with debian 13 (debian-13-trixie-v20261116)",
		"  boot disk  app-prod-boot-20260101 (10GB pd-balanced)",
		"  IPs        internal 10.128.0.3 (app-prod-priv-ip), external 203.0.113.3 (app-prod-pub-ip)",
		"  tags       web",
		"  kept       disks app-prod-boot (the old boot disk), app-prod-disk (detached)",
		"  snapshots  app-prod-boot-20260101-000000, app-prod-disk-20260101-000000",
		"`polyctl gcp compute instance serial-output app-prod --follow` shows its output",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q:\n%s", s, errOut)
		}
	}
	if strings.Contains(errOut, "known_hosts") {
		t.Errorf("a Windows instance had no SSH host keys:\n%s", errOut)
	}
}

// A dry run lists every step and writes nothing.
func TestReinstallDryRun(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	if err := h.runDry("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--detach-data-disks", "--snapshot"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	want := []string{
		"address/app-prod-pub-ip unchanged 203.0.113.3 already static",
		"address/app-prod-priv-ip unchanged 10.128.0.3 already static",
		"disk/app-prod-boot-20260101 would_create 10GB pd-balanced, image debian-13-trixie-v20261116",
		"instance/app-prod/stop would_update stop",
		"snapshot/app-prod-boot-20260101-000000 would_create of disk app-prod-boot (120GB), the old boot disk",
		"snapshot/app-prod-disk-20260101-000000 would_create of disk app-prod-disk (0GB), a data disk it detaches",
		"disk/app-prod-disk would_update detach from app-prod (data disk, device data)",
		"disk/app-prod-boot would_update detach from app-prod (the old boot disk)",
		"disk/app-prod-boot-20260101 would_update attach to app-prod as boot disk, device persistent-disk-0, auto-delete",
		"instance/app-prod/start would_update start from disk app-prod-boot-20260101",
		"instance/app-prod/metadata/windows-keys would_delete a key of the Windows system",
		"instance/app-prod/metadata/windows-startup-script-ps1 would_delete a key of the Windows system",
		"instance/app-prod/metadata/sysprep-specialize-script-cmd would_delete a key of the Windows system",
		"disk/app-prod-boot would_update label polyctl-old-boot-of=app-prod",
		"disk/app-prod-disk would_update label polyctl-detached-from=app-prod",
	}
	if got := rows(h.report()); !slices.Equal(got, want) {
		t.Errorf("rows:\n%s", strings.Join(got, "\n"))
	}
	if !strings.Contains(h.stderr.String(), "  downtime       from the stop to the start") {
		t.Errorf("stderr:\n%s", h.stderr.String())
	}
}

// Two long disk names that are cut alike get two snapshot names.
func TestReinstallSnapshotNames(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	long := strings.Repeat("d", 50)
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/app-prod"]
	for _, n := range []string{"1", "2"} {
		in.Disks = append(in.Disks, &compute.AttachedDisk{Type: "PERSISTENT", DeviceName: "data-" + n, Mode: "READ_WRITE",
			Source: apiBase + "projects/proj/zones/us-central1-a/disks/" + long + "-" + n})
	}
	h.gce.mu.Unlock()
	for _, n := range []string{"1", "2"} {
		h.gce.addDisk("us-central1-a", &compute.Disk{Name: long + "-" + n, SizeGb: 10})
	}
	if err := h.runDry("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--detach-data-disks", "--snapshot"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	var snaps []string
	for _, r := range rows(h.report()) {
		if s, ok := strings.CutPrefix(r, "snapshot/"); ok {
			snaps = append(snaps, strings.Fields(s)[0])
		}
	}
	want := []string{"app-prod-boot-20260101-000000", "app-prod-disk-20260101-000000",
		strings.Repeat("d", 47) + "-20260101-000000", strings.Repeat("d", 45) + "-20260101-000000-2"}
	if !slices.Equal(snaps, want) {
		t.Errorf("snapshots = %v", snaps)
	}
}

// A new boot disk that cannot be attached: the old disks go back, the
// instance runs again, the new disk is kept, and the keys of Windows stay.
func TestReinstallRollbackAttach(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.opFailOnce["attachDisk"] = compute.OperationErrorErrors{Code: "INVALID_USAGE", Message: "the disk cannot be attached"}
	h.gce.mu.Unlock()
	script, _ := startupScript(t)
	err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--detach-data-disks", "--startup-script-file", script, "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "rolled back: instance app-prod has its old disks again") {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	if in := h.gce.instance("us-central1-a", "app-prod"); in.Status != statusRunning {
		t.Errorf("status = %s", in.Status)
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot:persistent-disk-0:boot:auto", "app-prod-disk:data"}) {
		t.Errorf("disks = %v", got)
	}
	if d := h.gce.disk("us-central1-a", "app-prod-boot-20260101"); d == nil || len(d.Users) != 0 {
		t.Errorf("new disk = %+v", d)
	}
	md := h.metadataOf()
	if _, ok := md[startupScriptKey]; ok || md[windowsKeysKey] == "" {
		t.Errorf("metadata = %v", md)
	}
	got := rows(h.report())
	for _, s := range []string{
		"disk/app-prod-boot-20260101 failed",
		"disk/app-prod-boot updated rollback: attached to app-prod as boot disk, device persistent-disk-0, auto-delete",
		"disk/app-prod-disk updated rollback: attached to app-prod as data disk, device data",
		"instance/app-prod/start updated rollback: started",
	} {
		if !slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, s) }) {
			t.Errorf("rows lack %q:\n%s", s, strings.Join(got, "\n"))
		}
	}
	if !strings.Contains(h.stderr.String(), "note: the new disk app-prod-boot-20260101 is kept: delete it with `polyctl gcp compute disk delete app-prod-boot-20260101`") {
		t.Errorf("stderr:\n%s", h.stderr.String())
	}
}

// A start that fails: the old boot disk goes back, the startup script
// written for the new system is removed, and the instance runs again.
func TestReinstallRollbackStart(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.opFailOnce["start"] = compute.OperationErrorErrors{Code: "ZONE_RESOURCE_POOL_EXHAUSTED", Message: "The zone does not have enough resources"}
	h.gce.mu.Unlock()
	script, _ := startupScript(t)
	err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--startup-script-file", script, "--yes")
	if exitClass(err) != "general" || !strings.Contains(err.Error(), "ZONE_RESOURCE_POOL_EXHAUSTED") || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	if in := h.gce.instance("us-central1-a", "app-prod"); in.Status != statusRunning {
		t.Errorf("status = %s", in.Status)
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot:persistent-disk-0:boot:auto", "app-prod-disk:data"}) {
		t.Errorf("disks = %v", got)
	}
	if _, ok := h.metadataOf()[startupScriptKey]; ok {
		t.Errorf("metadata = %v", h.metadataOf())
	}
	got := rows(h.report())
	for _, s := range []string{
		"disk/app-prod-boot-20260101 updated rollback: detached from app-prod",
		"instance/app-prod/metadata updated rollback: restored startup-script",
	} {
		if !slices.Contains(got, s) {
			t.Errorf("rows lack %q:\n%s", s, strings.Join(got, "\n"))
		}
	}
}

// A temporary external IP: a script decides with --promote-ips, and
// --promote-ips=false lets it change.
func TestReinstallTemporaryIP(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	delete(h.gce.addresses, "proj/us-central1/app-prod-pub-ip")
	h.gce.mu.Unlock()
	args := []string{"compute", "instance", "reinstall", "app-prod", "--os", "debian", "--yes"}
	if err := h.run(args...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--promote-ips") {
		t.Fatalf("err = %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("wrote %v", w)
	}
	if err := h.run(append(args, "--promote-ips")...); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if a := h.gce.address("us-central1", "app-prod-external-ip"); a == nil || a.Address != "203.0.113.3" {
		t.Errorf("address = %+v", a)
	}
	if _, external := ips(h.gce.instance("us-central1-a", "app-prod")); external != "203.0.113.3" {
		t.Errorf("external IP = %s", external)
	}

	h = reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	delete(h.gce.addresses, "proj/us-central1/app-prod-pub-ip")
	h.gce.mu.Unlock()
	if err := h.run(append(args, "--promote-ips=false")...); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if _, external := ips(h.gce.instance("us-central1-a", "app-prod")); external == "203.0.113.3" || external == "" {
		t.Errorf("external IP = %q", external)
	}
	errOut := h.stderr.String()
	for _, s := range []string{
		"warning: the external IP 203.0.113.3 is temporary: the instance gets another one when it starts",
		"  kept           internal IP 10.128.0.3; network tags web;",
		"  changes        the temporary external IP 203.0.113.3: the instance gets another one when it starts",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q:\n%s", s, errOut)
		}
	}
}

// A temporary external IP of another network interface changes too: a
// warning, and the summary says so.
func TestReinstallOtherInterface(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/app-prod"]
	in.NetworkInterfaces = append(in.NetworkInterfaces, &compute.NetworkInterface{Name: "nic1", NetworkIP: "10.130.0.5",
		AccessConfigs: []*compute.AccessConfig{{Type: "ONE_TO_ONE_NAT", Name: "External NAT", NatIP: "198.51.100.7"}}})
	h.gce.mu.Unlock()
	if err := h.runDry("compute", "instance", "reinstall", "app-prod", "--os", "debian"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	errOut := h.stderr.String()
	for _, s := range []string{
		"warning: the temporary external IP 198.51.100.7 of network interface nic1 changes when the instance stops: polyctl makes only the first external IP (203.0.113.3) static",
		"  kept           IPs 10.128.0.3, 203.0.113.3; network tags web;",
		"  changes        the temporary external IP 198.51.100.7: the instance gets another one when it starts",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q:\n%s", s, errOut)
		}
	}
}

// The internal IP stays with the instance through the stop: one that
// --promote-ips cannot make static is a skipped row, and the reinstall
// goes on.
func TestReinstallInternalPromote(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	delete(h.gce.addresses, "proj/us-central1/app-prod-priv-ip")
	h.gce.mu.Unlock()
	h.gce.addAddress("us-central1", &compute.Address{Name: "app-prod-internal-ip", Address: "10.128.0.9", AddressType: addrInternal, Subnetwork: "default"})
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--promote-ips", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	want := "address/app-prod-internal-ip skipped address app-prod-internal-ip already exists with IP 10.128.0.9, while the instance uses 10.128.0.3"
	if got := rows(h.report()); !slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, want) }) {
		t.Errorf("rows lack %q:\n%s", want, strings.Join(got, "\n"))
	}
	if internal, _ := ips(h.gce.instance("us-central1-a", "app-prod")); internal != "10.128.0.3" {
		t.Errorf("internal IP = %s", internal)
	}
}

// On a terminal, a temporary external IP is offered to be made static,
// and the reinstall is confirmed.
func TestReinstallAsks(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	delete(h.gce.addresses, "proj/us-central1/app-prod-pub-ip")
	h.gce.mu.Unlock()
	h.rt.Flags.NonInteractive = false
	p := h.answer("debian")
	h.rt.Stdin = strings.NewReader("y\ny\n")
	if err := h.run("compute", "instance", "reinstall", "app-prod"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "windows") || !strings.Contains(l, "debian") || p.Asked[0].Default != "debian" {
		t.Errorf("offered: %s (default %s)", l, p.Asked[0].Default)
	}
	errOut := h.stderr.String()
	if !strings.Contains(errOut, "The external IP 203.0.113.3 of instance app-prod (gcp/lab, project proj, zone us-central1-a) is temporary") ||
		!strings.Contains(errOut, "Reinstall instance app-prod (gcp/lab, project proj, zone us-central1-a) with debian (debian-13-trixie-v20261116)?") {
		t.Errorf("stderr:\n%s", errOut)
	}
	if a := h.gce.address("us-central1", "app-prod-external-ip"); a == nil || a.Address != "203.0.113.3" {
		t.Errorf("address = %+v", a)
	}
}

// What reinstall refuses, before it writes anything.
func TestReinstallRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *gcpHarness)
		args  []string
		class string
		want  string
	}{
		{"windows", nil, []string{"--os", "windows"}, "unsupported", "reinstall installs Linux systems"},
		{"windows image", nil, []string{"--image", "projects/windows-cloud/global/images/family/windows-2022"}, "unsupported", "reinstall installs Linux systems"},
		{"no system", nil, nil, "usage", "--os or --image is required"},
		{"small disk", nil, []string{"--os", "debian", "--boot-disk-size", "5"}, "usage", "smaller than the 10 GB"},
		{"no yes", nil, []string{"--os", "debian", "--no-yes"}, "usage", "--yes"},
		{"arm image", nil, []string{"--image", "projects/debian-cloud/global/images/debian-13-trixie-arm64-v20261116"}, "general", "cannot boot instance app-prod"},
		{"managed", func(h *gcpHarness) {
			setMetadataItem(h.gce.instances["proj/us-central1-a/app-prod"].Metadata, "created-by", "projects/1/zones/us-central1-a/instanceGroupManagers/web")
		}, []string{"--os", "debian"}, "general", "managed instance group web"},
		{"suspended", func(h *gcpHarness) { h.gce.instances["proj/us-central1-a/app-prod"].Status = "SUSPENDED" }, []string{"--os", "debian"}, "general", "is SUSPENDED"},
		{"delete old without a start", func(h *gcpHarness) { h.gce.instances["proj/us-central1-a/app-prod"].Status = statusTerminated },
			[]string{"--os", "debian", "--delete-old-boot-disk"}, "usage", "--delete-old-boot-disk deletes the old boot disk once instance app-prod runs from the new disk"},
		{"delete old, --start=false", nil, []string{"--os", "debian", "--delete-old-boot-disk", "--start=false"}, "usage", "pass --start"},
		{"customer key", func(h *gcpHarness) {
			h.gce.disks["proj/us-central1-a/app-prod-boot"].DiskEncryptionKey = &compute.CustomerEncryptionKey{Sha256: "c2hh"}
		}, []string{"--os", "debian"}, "unsupported", "customer-supplied key"},
		{"customer key, data disk detached", func(h *gcpHarness) {
			h.gce.disks["proj/us-central1-a/app-prod-disk"].DiskEncryptionKey = &compute.CustomerEncryptionKey{Sha256: "c2hh"}
		}, []string{"--os", "debian", "--detach-data-disks"}, "unsupported", "disk app-prod-disk of instance app-prod (gcp/lab, project proj, zone us-central1-a) is encrypted with a customer-supplied key, which polyctl does not take, and a rollback attaches it again only when given the key: detach it first (`polyctl gcp compute instance detach-disk app-prod app-prod-disk`)"},
		{"customer key, data disk kept", func(h *gcpHarness) {
			h.gce.disks["proj/us-central1-a/app-prod-disk"].DiskEncryptionKey = &compute.CustomerEncryptionKey{Sha256: "c2hh"}
		}, []string{"--os", "debian"}, "unsupported", "the instance starts with it attached only when given the key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := reinstallHarness(t, app.Flags{})
			if tc.setup != nil {
				h.gce.mu.Lock()
				tc.setup(h)
				h.gce.mu.Unlock()
			}
			args := append([]string{"compute", "instance", "reinstall", "app-prod"}, tc.args...)
			if !slices.Contains(tc.args, "--no-yes") {
				args = append(args, "--yes")
			} else {
				args = slices.DeleteFunc(args, func(a string) bool { return a == "--no-yes" })
			}
			err := h.run(args...)
			if exitClass(err) != tc.class || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v (%s)", err, exitClass(err))
			}
			if w := h.gce.writes(); len(w) != 0 {
				t.Errorf("wrote %v", w)
			}
		})
	}
}

// --delete-old-boot-disk deletes the old boot disk once the instance runs
// from the new one, after a snapshot of it unless --snapshot=false.
func TestReinstallDeleteOld(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--delete-old-boot-disk", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if h.gce.disk("us-central1-a", "app-prod-boot") != nil {
		t.Error("the old boot disk is still there")
	}
	if h.gce.snapshots["proj/app-prod-boot-20260101-000000"] == nil {
		t.Error("no snapshot of the old boot disk")
	}
	w := h.gce.writes()
	if len(w) == 0 || w[len(w)-1] != "DELETE disks/app-prod-boot" || slices.Index(w, "POST instances/app-prod/start") > slices.Index(w, "DELETE disks/app-prod-boot") {
		t.Errorf("writes:\n%s", strings.Join(w, "\n"))
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot-20260101:persistent-disk-0:boot:auto", "app-prod-disk:data"}) {
		t.Errorf("disks = %v", got)
	}
	if errOut := h.stderr.String(); strings.Contains(errOut, "(the old boot disk)") || !strings.Contains(errOut, "app-prod-disk: stays attached") {
		t.Errorf("stderr:\n%s", errOut)
	}

	h = reinstallHarness(t, app.Flags{})
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--delete-old-boot-disk", "--snapshot=false", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if h.gce.disk("us-central1-a", "app-prod-boot") != nil || h.countCalls("/snapshots") != 0 {
		t.Errorf("old disk %+v, snapshot calls %d", h.gce.disk("us-central1-a", "app-prod-boot"), h.countCalls("/snapshots"))
	}
}

// A stopped instance stays stopped, without a stop or a start, unless
// --start says otherwise. A data disk with a customer-supplied key that
// stays attached needs no key then.
func TestReinstallStopped(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/app-prod"].Status = statusTerminated
	h.gce.disks["proj/us-central1-a/app-prod-disk"].DiskEncryptionKey = &compute.CustomerEncryptionKey{Sha256: "c2hh"}
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if h.countCalls("/stop") != 0 || h.countCalls("/start") != 0 || h.gce.instance("us-central1-a", "app-prod").Status != statusTerminated {
		t.Errorf("writes: %v", h.gce.writes())
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot-20260101:persistent-disk-0:boot:auto", "app-prod-disk:data"}) {
		t.Errorf("disks = %v", got)
	}
	if _, ok := h.metadataOf()[windowsKeysKey]; ok {
		t.Errorf("metadata = %v", h.metadataOf())
	}

	h = reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/app-prod"].Status = statusTerminated
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--start", "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if h.countCalls("/stop") != 0 || h.gce.instance("us-central1-a", "app-prod").Status != statusRunning {
		t.Errorf("writes: %v", h.gce.writes())
	}
}

// The SSH keys given go into the ssh-keys metadata of the instance, unless
// the project holds them.
func TestReinstallSSHKeys(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	deploy := "deploy:" + testPublicKey(t, "deploy")
	ops, _ := metadataValue(h.gce.projectMeta["proj"], sshKeysItem)
	if err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--ssh-key", deploy, "--ssh-key", ops, "--yes"); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	if v := h.metadataOf()[sshKeysItem]; !strings.HasPrefix(v, "deploy:ssh-ed25519 ") || strings.Contains(v, "ops:") {
		t.Errorf("ssh-keys = %q", v)
	}
	got := rows(h.report())
	if !slices.ContainsFunc(got, func(r string) bool { return strings.HasPrefix(r, "ssh-key/ops unchanged present in project metadata") }) ||
		!slices.Contains(got, "instance/app-prod/metadata/ssh-keys created add 1 SSH key(s): deploy") {
		t.Errorf("rows:\n%s", strings.Join(got, "\n"))
	}
}

// hookReader runs hook before its first read.
type hookReader struct {
	r    io.Reader
	hook func()
}

func (h *hookReader) Read(p []byte) (int, error) {
	if h.hook != nil {
		h.hook()
		h.hook = nil
	}
	return h.r.Read(p)
}

// An instance that changes while the question waits is left as it is:
// the reinstall reads it again before the first change.
func TestReinstallChangedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(in *compute.Instance)
		want   string
	}{
		{"stopped", func(in *compute.Instance) { in.Status = statusTerminated }, "it is TERMINATED now, not RUNNING"},
		{"disk", func(in *compute.Instance) { in.Disks = in.Disks[:1] }, "its disks are not those of the plan"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := reinstallHarness(t, app.Flags{})
			h.rt.Flags.NonInteractive = false
			h.answer()
			h.rt.Stdin = &hookReader{r: strings.NewReader("y\n"), hook: func() {
				h.gce.mu.Lock()
				tc.change(h.gce.instances["proj/us-central1-a/app-prod"])
				h.gce.mu.Unlock()
			}}
			err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian")
			if exitClass(err) != "general" || !strings.Contains(err.Error(), "changed since the plan: "+tc.want+"; nothing was changed") {
				t.Errorf("err = %v\n%s", err, h.stderr.String())
			}
			if w := h.gce.writes(); len(w) != 0 {
				t.Errorf("wrote %v", w)
			}
		})
	}
}

// Ctrl-C while the startup script is being written: the rollback waits for
// that write before it reads the metadata, so the old system does not boot
// with the script of the new one. The way back is printed before it starts.
func TestReinstallRollbackLateWrite(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.gce.mu.Lock()
	h.gce.late["setMetadata"] = cancel
	h.gce.mu.Unlock()
	script, _ := startupScript(t)
	err := h.runContext(ctx, "compute", "instance", "reinstall", "app-prod", "--os", "debian", "--startup-script-file", script, "--yes")
	if err == nil || !strings.Contains(err.Error(), "rolled back: instance app-prod has its old disks again") {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	if _, ok := h.metadataOf()[startupScriptKey]; ok {
		t.Errorf("the old system boots with the startup script of the new one: %v", h.metadataOf())
	}
	if got := h.attached(); !slices.Equal(got, []string{"app-prod-boot:persistent-disk-0:boot:auto", "app-prod-disk:data"}) {
		t.Errorf("disks = %v", got)
	}
	if in := h.gce.instance("us-central1-a", "app-prod"); in.Status != statusRunning {
		t.Errorf("status = %s", in.Status)
	}
	for _, s := range []string{
		"rolling back: instance app-prod gets its old disks back; if this is cut short, these commands finish it:\n" +
			"  polyctl gcp compute instance detach-disk app-prod app-prod-boot-20260101 --zone us-central1-a\n" +
			"  polyctl gcp compute instance attach-disk app-prod app-prod-boot --boot --auto-delete --device-name persistent-disk-0 --zone us-central1-a\n" +
			"  polyctl gcp compute instance metadata remove app-prod startup-script --zone us-central1-a\n" +
			"  polyctl gcp compute instance start app-prod --zone us-central1-a\n",
	} {
		if !strings.Contains(h.stderr.String(), s) {
			t.Errorf("stderr lacks %q:\n%s", s, h.stderr.String())
		}
	}
}

// Ctrl-C right after the new disk is asked for: the instance is not
// touched, and the disk the create made all the same is named.
func TestReinstallInterruptedCreate(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.gce.afterRequest = func(f *fakeCompute, method, path string) {
		if method == "POST" && strings.HasSuffix(path, "/zones/us-central1-a/disks") {
			cancel()
		}
	}
	err := h.runContext(ctx, "compute", "instance", "reinstall", "app-prod", "--os", "debian", "--yes")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	if w := h.gce.writes(); !slices.Equal(w, []string{"POST disks"}) {
		t.Errorf("writes: %v", w)
	}
	if want := "note: the new disk app-prod-boot-20260101 is kept: delete it with `polyctl gcp compute disk delete app-prod-boot-20260101`"; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
	}
}

// An instance the rollback cannot read: every command of the way back is
// printed.
func TestReinstallRollbackUnread(t *testing.T) {
	h := reinstallHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.opFailOnce["attachDisk"] = compute.OperationErrorErrors{Code: "INVALID_USAGE", Message: "the disk cannot be attached"}
	h.gce.mu.Unlock()
	h.gce.onRequest = func(f *fakeCompute, method, path string) {
		if method == "POST" && strings.HasSuffix(path, "/attachDisk") {
			f.fail["GET /projects/proj/zones/us-central1-a/instances/app-prod"] = fakeErr{403, "forbidden", "Required 'compute.instances.get' permission"}
		}
	}
	err := h.run("compute", "instance", "reinstall", "app-prod", "--os", "debian", "--detach-data-disks", "--yes")
	if err == nil || !strings.Contains(err.Error(), "the rollback failed too: read instance app-prod") {
		t.Fatalf("err = %v\n%s", err, h.stderr.String())
	}
	want := "these commands give it its old disks back:\n" +
		"  polyctl gcp compute instance stop app-prod --zone us-central1-a\n" +
		"  polyctl gcp compute instance detach-disk app-prod app-prod-boot-20260101 --zone us-central1-a\n" +
		"  polyctl gcp compute instance attach-disk app-prod app-prod-boot --boot --auto-delete --device-name persistent-disk-0 --zone us-central1-a\n" +
		"  polyctl gcp compute instance attach-disk app-prod app-prod-disk --device-name data --zone us-central1-a\n" +
		"  polyctl gcp compute instance start app-prod --zone us-central1-a\n"
	if !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
	}
}
