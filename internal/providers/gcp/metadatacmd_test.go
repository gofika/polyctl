package gcp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// metadataHarness is diskHarness with metadata on lua-work: a startup
// script, the items of Windows and env=prod.
func metadataHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := diskHarness(t, flags)
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/lua-work"]
	md := &compute.Metadata{Fingerprint: "md-1"}
	setMetadataItem(md, "env", "prod")
	setMetadataItem(md, windowsKeysKey, `{"userName":"admin"}`)
	setMetadataItem(md, windowsStartupScriptKey, "Write-Output hi\r\nWrite-Output bye\r\n")
	setMetadataItem(md, "sysprep-specialize-script-cmd", "echo hi")
	in.Metadata = md
	h.gce.mu.Unlock()
	return h
}

// metadataOf is the metadata of lua-work in the fake, by key.
func (h *gcpHarness) metadataOf() map[string]string {
	h.t.Helper()
	h.gce.mu.Lock()
	defer h.gce.mu.Unlock()
	out := map[string]string{}
	in := h.gce.instances["proj/us-central1-a/lua-work"]
	if in.Metadata == nil {
		return out
	}
	for _, it := range in.Metadata.Items {
		out[it.Key] = *it.Value
	}
	return out
}

func TestMetadataList(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	if err := h.run("compute", "instance", "metadata", "list", "lua-work"); err != nil {
		t.Fatal(err)
	}
	var rows []metadataRow
	h.jsonOut(&rows)
	var keys []string
	for _, r := range rows {
		keys = append(keys, r.Key)
		if r.Profile != "lab" || r.Project != "proj" || r.Zone != "us-central1-a" || r.Instance != "lua-work" {
			t.Errorf("row = %+v", r)
		}
	}
	if !slices.Equal(keys, []string{"env", "sysprep-specialize-script-cmd", windowsKeysKey, windowsStartupScriptKey}) {
		t.Errorf("keys = %v", keys)
	}
	if rows[3].Value != "Write-Output hi\r\nWrite-Output bye\r\n" {
		t.Errorf("JSON value = %q", rows[3].Value)
	}

	h = metadataHarness(t, app.Flags{Output: "table"})
	if err := h.run("compute", "instance", "metadata", "list", "lua-work"); err != nil {
		t.Fatal(err)
	}
	out := h.stdout.String()
	for _, want := range []string{
		"KEY                            SIZE  VALUE",
		"env                            4B    prod",
		"windows-startup-script-ps1     35B   Write-Output hi...",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(h.stderr.String(), "4 metadata items of instance lua-work via gcp/lab, project proj, zone us-central1-a") {
		t.Errorf("heading: %s", h.stderr.String())
	}

	// No metadata: the heading says so, and no table follows.
	h.gce.mu.Lock()
	h.gce.instances["proj/us-central1-a/lua-work"].Metadata = nil
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "metadata", "list", "lua-work"); err != nil {
		t.Fatal(err)
	}
	if h.stdout.String() != "" || !strings.Contains(h.stderr.String(), "no metadata items of instance lua-work via gcp/lab") {
		t.Errorf("empty: stdout %q, stderr %q", h.stdout.String(), h.stderr.String())
	}
}

func TestMetadataGet(t *testing.T) {
	h := metadataHarness(t, app.Flags{Output: "table"})
	if err := h.run("compute", "instance", "metadata", "get", "lua-work", windowsStartupScriptKey); err != nil {
		t.Fatal(err)
	}
	// The value as it is (a buffer is no terminal: \r is kept).
	if got := h.stdout.String(); got != "Write-Output hi\r\nWrite-Output bye\r\n" {
		t.Errorf("value = %q", got)
	}
	if err := h.run("compute", "instance", "metadata", "get", "lua-work", "env"); err != nil || h.stdout.String() != "prod\n" {
		t.Errorf("env: %v %q", err, h.stdout.String())
	}

	err := h.run("compute", "instance", "metadata", "get", "lua-work", "nope")
	if exitClass(err) != "notfound" || !strings.Contains(err.Error(), "instance lua-work (gcp/lab, project proj, zone us-central1-a) has no metadata key nope") {
		t.Errorf("missing key: %v", err)
	}
	if err := h.run("compute", "instance", "metadata", "get", "lua-work", "bad key"); exitClass(err) != "usage" {
		t.Errorf("bad key: %v", err)
	}
	if err := h.run("compute", "instance", "metadata", "get", "lua-work"); err == nil || !strings.Contains(err.Error(), "accepts 2 arg(s)") {
		t.Errorf("no key in a script: %v", err)
	}

	// JSON is the row.
	h.rt.Flags.Output = "json"
	if err := h.rt.Init(); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "metadata", "get", "lua-work", "env"); err != nil {
		t.Fatal(err)
	}
	var it metadataRow
	h.jsonOut(&it)
	if it.Key != "env" || it.Value != "prod" || it.Instance != "lua-work" || it.Project != "proj" {
		t.Errorf("row = %+v", it)
	}

	// On a terminal the key is chosen.
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("env"))
	if err := h.run("compute", "instance", "metadata", "get", "lua-work"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); !strings.Contains(l, "windows-startup-script-ps1  35B  Write-Output hi...") {
		t.Errorf("offered:\n%s", l)
	}
}

func TestMetadataSet(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	script := filepath.Join(t.TempDir(), "setup.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\napt-get install -y dante-server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "env=prod", "tier=web", "--from-file", "startup-script="+script); err != nil {
		t.Fatal(err)
	}
	got := rows(h.report())
	want := []string{
		"instance/lua-work/metadata/env unchanged 4B",
		"instance/lua-work/metadata/tier created 3B",
		"instance/lua-work/metadata/startup-script created 44B, from " + script,
	}
	if !slices.Equal(got, want) {
		t.Errorf("report = %q", got)
	}
	md := h.metadataOf()
	if md["tier"] != "web" || md["env"] != "prod" || md[startupScriptKey] != "#!/bin/bash\napt-get install -y dante-server\n" || md[windowsKeysKey] == "" {
		t.Errorf("metadata = %v", md)
	}
	if !strings.Contains(h.stderr.String(), "note: the startup script runs whenever instance lua-work boots; `polyctl gcp compute instance reboot lua-work` runs it now") {
		t.Errorf("note: %s", h.stderr.String())
	}

	// A value that is set already: nothing is written.
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "tier=web"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 || !slices.Equal(rows(h.report()), []string{"instance/lua-work/metadata/tier unchanged 3B"}) {
		t.Errorf("unchanged: writes %v, report %q", w, rows(h.report()))
	}
	// A changed value is updated; a dry run writes nothing.
	if err := h.runDry("compute", "instance", "metadata", "set", "lua-work", "tier=db"); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 || !slices.Equal(rows(h.report()), []string{"instance/lua-work/metadata/tier would_update 2B"}) {
		t.Errorf("dry run: writes %v, report %q", w, rows(h.report()))
	}
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "tier=db"); err != nil || h.metadataOf()["tier"] != "db" {
		t.Errorf("update: %v %v", err, h.metadataOf())
	}

	// A value may hold =.
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "opts=a=b"); err != nil || h.metadataOf()["opts"] != "a=b" {
		t.Errorf("= in value: %v %v", err, h.metadataOf())
	}

	for _, args := range [][]string{
		{"lua-work"},                   // nothing to set
		{"lua-work", "ssh-keys=x"},     // written by ssh-key add
		{"lua-work", "windows-keys=x"}, // written by password --reset
		{"lua-work", "a=1", "a=2"},     // twice
		{"lua-work", "bad key=1"},      // not a key
		{"lua-work", "novalue"},        // no =
		{"lua-work", "--from-file", "x=/nonexistent/file"},
	} {
		err := h.run(append([]string{"compute", "instance", "metadata", "set"}, args...)...)
		if exitClass(err) != "usage" {
			t.Errorf("%v: %v", args, err)
		}
	}
	big := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(big, []byte(strings.Repeat("x", metadataValueMax+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "--from-file", "big="+big); exitClass(err) != "usage" || !strings.Contains(err.Error(), "more than the 256 KB") {
		t.Errorf("big: %v", err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("usage errors wrote %v", w)
	}
}

// A startup script for the other system is warned about.
func TestMetadataSetScriptOfOtherSystem(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	h.gce.mu.Lock()
	in := h.gce.instances["proj/us-central1-a/lua-work"]
	in.Disks[0].Licenses = []string{apiBase + "projects/windows-cloud/global/licenses/windows-server-2022-dc"}
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "startup-script=echo hi"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "warning: instance lua-work runs Windows, which runs windows-startup-script-ps1 and not startup-script") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	h.gce.mu.Lock()
	in.Disks[0].Licenses = nil
	h.gce.mu.Unlock()
	if err := h.run("compute", "instance", "metadata", "set", "lua-work", "windows-startup-script-ps1=Write-Output hi"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "warning: instance lua-work does not run Windows; it runs startup-script and not windows-startup-script-ps1") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}

// On a terminal, set without a value asks for one key and value.
func TestMetadataSetAsks(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	h.rt.Flags.NonInteractive = false
	p := h.answer("ssh-keys", "tier", "web")
	if err := h.run("compute", "instance", "metadata", "set", "lua-work"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if h.metadataOf()["tier"] != "web" {
		t.Errorf("metadata = %v", h.metadataOf())
	}
	if len(p.Asked) != 3 {
		t.Errorf("asked %d times: %+v", len(p.Asked), p.Asked)
	}
}

func TestMetadataRemove(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	args := []string{"compute", "instance", "metadata", "remove", "lua-work", windowsKeysKey, "windows-startup-script-*", "sysprep-specialize-script-*", "nope"}
	if err := h.run(args...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without --yes: %v", err)
	}
	if err := h.runDry(append(args, "--yes")...); err != nil {
		t.Fatal(err)
	}
	if w := h.gce.writes(); len(w) != 0 {
		t.Errorf("dry run wrote %v", w)
	}
	if err := h.run(append(args, "--yes")...); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"instance/lua-work/metadata/sysprep-specialize-script-cmd deleted 7B",
		"instance/lua-work/metadata/windows-keys deleted 20B",
		"instance/lua-work/metadata/windows-startup-script-ps1 deleted 35B",
	}
	if got := rows(h.report()); !slices.Equal(got, want) {
		t.Errorf("report = %q", got)
	}
	if md := h.metadataOf(); len(md) != 1 || md["env"] != "prod" {
		t.Errorf("metadata = %v", md)
	}
	if !strings.Contains(h.stderr.String(), "metadata of instance lua-work via gcp/lab, project proj, zone us-central1-a:\n  sysprep-specialize-script-cmd (7B)") {
		t.Errorf("stderr: %s", h.stderr.String())
	}

	// Nothing left to remove is not an error.
	if err := h.run(append(args, "--yes")...); exitClass(err) != "nothing" || len(h.gce.writes()) != 0 {
		t.Errorf("again: %v", err)
	}
	if err := h.run("compute", "instance", "metadata", "remove", "lua-work", "bad[key", "--yes"); exitClass(err) != "usage" {
		t.Errorf("bad pattern: %v", err)
	}
	if err := h.run("compute", "instance", "metadata", "remove", "lua-work"); err == nil || !strings.Contains(err.Error(), "accepts between 2") {
		t.Errorf("no key in a script: %v", err)
	}
}

// An item that comes in between the list and the write is kept, though
// the pattern matches it: only the items listed and confirmed go.
func TestMetadataRemoveListedOnly(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	added := false
	h.gce.onRequest = func(f *fakeCompute, method, path string) {
		if method == "POST" && strings.HasSuffix(path, "/setMetadata") && !added {
			added = true
			md := f.instances["proj/us-central1-a/lua-work"].Metadata
			setMetadataItem(md, "windows-startup-script-cmd", "echo late")
			md.Fingerprint = "md-late"
		}
	}
	if err := h.run("compute", "instance", "metadata", "remove", "lua-work", "windows-startup-script-*", "--yes"); err != nil {
		t.Fatal(err)
	}
	md := h.metadataOf()
	if _, ok := md[windowsStartupScriptKey]; ok || md["windows-startup-script-cmd"] != "echo late" {
		t.Errorf("metadata = %v", md)
	}
}

// On a terminal, remove without <key> lists the items to tick.
func TestMetadataRemovePick(t *testing.T) {
	h := metadataHarness(t, app.Flags{})
	h.rt.Flags.NonInteractive = false
	p := h.answer([]string{"env", windowsKeysKey})
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("compute", "instance", "metadata", "remove", "lua-work"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	md := h.metadataOf()
	if _, ok := md["env"]; ok || md[windowsKeysKey] != "" || md[windowsStartupScriptKey] == "" {
		t.Errorf("metadata = %v", md)
	}
}

// create writes --metadata and --startup-script-file with the SSH keys; the
// script goes to the key of the system of the image.
func TestInstanceCreateMetadata(t *testing.T) {
	h := newGCPHarness(t, app.Flags{}, defaultsUS())
	dir := t.TempDir()
	script := filepath.Join(dir, "setup.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\necho hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := testPublicKey(t, "alice@example.com")
	if err := h.run("compute", "instance", "create", "web-1", "--ssh-key", "alice:"+key, "--metadata", "env=prod",
		"--startup-script-file", script); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	in := h.gce.instance("us-central1-a", "web-1")
	var keys []string
	for _, it := range in.Metadata.Items {
		keys = append(keys, it.Key)
	}
	if !slices.Equal(keys, []string{sshKeysItem, "env", startupScriptKey}) {
		t.Errorf("keys = %v", keys)
	}
	if v, _ := metadataValue(in.Metadata, startupScriptKey); v != "#!/bin/bash\necho hi\n" {
		t.Errorf("script = %q", v)
	}
	if r := rows(h.report()); !slices.ContainsFunc(r, func(s string) bool {
		return strings.HasPrefix(s, "instance/web-1 created ") && strings.Contains(s, "ssh keys alice, metadata env,startup-script,")
	}) {
		t.Errorf("rows = %v", r)
	}

	for _, args := range [][]string{
		{"--metadata", "ssh-keys=x"},
		{"--metadata", "a=1", "--metadata", "a=2"},
		{"--metadata", "startup-script=x", "--startup-script-file", script},
		{"--startup-script-file", filepath.Join(dir, "missing.sh")},
	} {
		err := h.run(append([]string{"compute", "instance", "create", "web-2", "--ssh-key", "alice:" + key}, args...)...)
		if exitClass(err) != "usage" || len(h.gce.writes()) != 0 {
			t.Errorf("%v: %v, writes %v", args, err, h.gce.writes())
		}
	}

	// Windows: the script is windows-startup-script-ps1, and a Linux one
	// is warned about.
	h = winHarness(t, app.Flags{})
	if err := h.run(append(winCreate, "--startup-script-file", script, "--metadata", "startup-script=echo")...); err == nil {
		t.Fatal("both set the script")
	}
	ps1 := filepath.Join(dir, "setup.ps1")
	if err := os.WriteFile(ps1, []byte("Write-Output hi\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.run(append(winCreate, "--startup-script-file", ps1, "--metadata", "x=1")...); err != nil {
		t.Fatalf("%v\n%s", err, h.stderr.String())
	}
	in = h.gce.instance("us-central1-a", "win-1")
	if v, _ := metadataValue(in.Metadata, windowsStartupScriptKey); v != "Write-Output hi\r\n" {
		t.Errorf("windows script = %q (%+v)", v, in.Metadata.Items)
	}
	if _, ok := metadataValue(in.Metadata, windowsKeysKey); !ok {
		t.Errorf("the password request dropped: %+v", in.Metadata.Items)
	}
	h = winHarness(t, app.Flags{})
	if err := h.run(append(winCreate, "--metadata", "startup-script=echo hi")...); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stderr.String(), "warning: the new instance runs Windows, which runs windows-startup-script-ps1 and not startup-script") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
}
