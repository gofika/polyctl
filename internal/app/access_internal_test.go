package app

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
)

// fakeAccess is an AccessBackend over one in-memory group.
type fakeAccess struct {
	others   []platform.SecurityGroup
	group    *AccessGroup
	attached bool
	full     bool
	writes   []string
}

func (f *fakeAccess) Kind() string { return "security-group" }

func (f *fakeAccess) InstanceGroups(context.Context) ([]platform.SecurityGroup, error) {
	return f.others, nil
}

func (f *fakeAccess) FindGroup(_ context.Context, name string, _ int) (*AccessGroup, error) {
	if f.group == nil || f.group.Name != name {
		return nil, nil
	}
	g := *f.group
	return &g, nil
}

func (f *fakeAccess) CreateGroup(_ context.Context, name string, _ int, entries []platform.AccessEntry) (string, error) {
	f.writes = append(f.writes, "create "+name)
	f.group = &AccessGroup{ID: "g-1", Name: name, Entries: entries}
	return "g-1", nil
}

func (f *fakeAccess) UpdateGroup(_ context.Context, g AccessGroup, _ int, add, remove []platform.AccessEntry) error {
	f.writes = append(f.writes, "update")
	d := platform.AccessDiff{Add: add, Remove: remove}
	f.group.Entries = d.Apply(f.group.Entries)
	return nil
}

func (f *fakeAccess) Attachment(AccessGroup) (bool, error) {
	if !f.attached && f.full {
		return false, errors.New("the instance has 5 groups")
	}
	return f.attached, nil
}

func (f *fakeAccess) Attach(_ context.Context, g AccessGroup) error {
	f.writes = append(f.writes, "attach "+g.ID)
	f.attached = true
	return nil
}

func runAccess(t *testing.T, f *fakeAccess, src platform.AccessSource, dry bool) ([]platform.Change, AccessPlan) {
	t.Helper()
	var plan platform.Plan
	ap, err := AddAccessSteps(context.Background(), &plan, AccessRequest{Backend: f, Source: src, Instance: "instance/web", Attach: true})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := plan.Run(context.Background(), dry)
	if err != nil {
		t.Fatal(err)
	}
	return ch, ap
}

func rows(ch []platform.Change) string {
	var b []string
	for _, c := range ch {
		b = append(b, c.Resource+" "+string(c.Action)+" "+c.Detail)
	}
	return strings.Join(b, "\n")
}

func TestAccessStepsCreateReplaceKeep(t *testing.T) {
	me := platform.AccessSource{Owner: "me@h", Sources: []string{"203.0.113.7/32"}}
	f := &fakeAccess{}
	// Dry run: nothing is written.
	ch, ap := runAccess(t, f, me, true)
	if len(f.writes) != 0 || ap.Name != "polyctl-bastion-ssh" || !ap.Needed {
		t.Fatalf("dry run wrote %v", f.writes)
	}
	want := "security-group/polyctl-bastion-ssh would_create login port tcp:22 of polyctl instances\n" +
		"security-group/polyctl-bastion-ssh/rule would_create tcp:22 from 203.0.113.7/32 (me@h)\n" +
		"instance/web would_update polyctl-bastion-ssh attached"
	if got := rows(ch); got != want {
		t.Errorf("dry run rows:\n%s", got)
	}
	ch, _ = runAccess(t, f, me, false)
	if strings.Join(f.writes, ",") != "create polyctl-bastion-ssh,attach g-1" || ch[0].ID != "g-1" {
		t.Fatalf("writes = %v, %s", f.writes, rows(ch))
	}

	// Again: unchanged.
	f.writes = nil
	ch, _ = runAccess(t, f, me, false)
	if len(f.writes) != 0 || !strings.Contains(rows(ch), "rule unchanged tcp:22 from 203.0.113.7/32 (me@h)") || !strings.Contains(rows(ch), "already attached") {
		t.Errorf("again = %v\n%s", f.writes, rows(ch))
	}

	// Another machine adds its entry; then my IP changes: mine is replaced.
	runAccess(t, f, platform.AccessSource{Owner: "bob@pc", Sources: []string{"198.51.100.2/32"}}, false)
	f.writes = nil
	ch, _ = runAccess(t, f, platform.AccessSource{Owner: "me@h", Sources: []string{"203.0.113.9/32"}}, false)
	got := rows(ch)
	if !strings.Contains(got, "rule created tcp:22 from 203.0.113.9/32 (me@h)") || !strings.Contains(got, "rule deleted tcp:22 from 203.0.113.7/32 (me@h), replaced") {
		t.Errorf("replace rows:\n%s", got)
	}
	if len(f.writes) != 1 || len(f.group.Entries) != 2 || f.group.Entries[0].Owner != "bob@pc" {
		t.Errorf("after replace: %v %+v", f.writes, f.group.Entries)
	}
}

func TestAccessStepsSkipAndLimit(t *testing.T) {
	src := platform.AccessSource{Owner: "me@h", Sources: []string{"203.0.113.7/32"}}
	open := []platform.SecurityGroup{{ID: "sg-1", Name: "web", Ingress: []platform.SecurityGroupRule{{Protocol: "tcp", FromPort: 22, ToPort: 22, Source: "0.0.0.0/0"}}}}
	f := &fakeAccess{others: open}
	ch, ap := runAccess(t, f, src, false)
	if ap.Needed || len(ch) != 1 || ch[0].Action != platform.Skipped || !strings.Contains(ch[0].Detail, "already allowed by web") || len(f.writes) != 0 {
		t.Errorf("skip = %s", rows(ch))
	}
	// RDP is not open: a Windows instance gets its own group.
	var plan platform.Plan
	ap, err := AddAccessSteps(context.Background(), &plan, AccessRequest{Backend: f, Windows: true, Source: src, Instance: "instance/w", Attach: true})
	if err != nil || ap.Name != "polyctl-bastion-rdp" || !ap.Needed {
		t.Errorf("rdp = %+v, %v", ap, err)
	}
	// A full instance is refused before anything is written.
	f = &fakeAccess{full: true}
	if _, err := AddAccessSteps(context.Background(), &plan, AccessRequest{Backend: f, Source: src, Instance: "instance/w", Attach: true}); err == nil || len(f.writes) != 0 {
		t.Errorf("full = %v %v", err, f.writes)
	}
}

type fixedDetector []netip.Addr

func (d fixedDetector) PublicAddrs(context.Context) ([]netip.Addr, error) { return d, nil }

func TestAccessSource(t *testing.T) {
	rt := New(Flags{ConfigDir: t.TempDir()}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	// Tests never reach the network: without a detector it fails.
	if _, err := rt.AccessSource(context.Background(), ""); !errors.Is(err, errNoDetectorInTests) {
		t.Errorf("no detector = %v", err)
	}
	rt.IPDetector = fixedDetector{netip.MustParseAddr("203.0.113.7")}
	src, err := rt.AccessSource(context.Background(), "")
	if err != nil || len(src.Sources) != 1 || src.Sources[0] != "203.0.113.7/32" || src.Owner != platform.SourceIdentity() {
		t.Errorf("detected = %+v, %v", src, err)
	}
	if src, err = rt.AccessSource(context.Background(), "2001:db8::1"); err != nil || src.Sources[0] != "2001:db8::1/128" {
		t.Errorf("--ip = %+v, %v", src, err)
	}
	if _, err := rt.AccessSource(context.Background(), "203.0.113.0/24"); !errors.Is(err, ErrUsage) {
		t.Errorf("--ip cidr = %v", err)
	}
}

// The name of this machine's entries is stored on first use, so a
// hostname that changes later (DHCP, another network) keeps replacing the
// same entries.
func TestAccessOwnerIsStored(t *testing.T) {
	dir := inventorytest.TempDir(t)
	rt := New(Flags{ConfigDir: dir}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	if got := rt.AccessOwner(); got != platform.SourceIdentity() {
		t.Fatalf("first = %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, accessOwnerFile), []byte("akira@first-name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := rt.AccessOwner(); got != "akira@first-name" {
		t.Errorf("stored = %q", got)
	}
	// Something else in the file: a name is made and stored again.
	if err := os.WriteFile(filepath.Join(dir, accessOwnerFile), []byte("not a name"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := rt.AccessOwner(); got != platform.SourceIdentity() {
		t.Errorf("invalid = %q", got)
	}
}

// v4Access is a fakeAccess whose group takes IPv4 ranges only.
type v4Access struct{ *fakeAccess }

func (v4Access) AccessSource(src platform.AccessSource) (platform.AccessSource, error) {
	out := platform.AccessSource{Owner: src.Owner}
	for _, s := range src.Sources {
		if !strings.Contains(s, ":") {
			out.Sources = append(out.Sources, s)
		}
	}
	if len(out.Sources) == 0 {
		return out, UsageErrf("IPv4 only")
	}
	return out, nil
}

func TestAccessStepsSourceFilter(t *testing.T) {
	f := v4Access{&fakeAccess{}}
	var plan platform.Plan
	src := platform.AccessSource{Owner: "me@h", Sources: []string{"203.0.113.7/32", "2001:db8::1/128"}}
	if _, err := AddAccessSteps(context.Background(), &plan, AccessRequest{Backend: f, Source: src, Instance: "instance/w", Attach: true}); err != nil {
		t.Fatal(err)
	}
	for _, s := range plan.Steps {
		if strings.Contains(s.Desc, "2001:db8") {
			t.Errorf("IPv6 kept: %+v", s)
		}
	}
	src.Sources = []string{"2001:db8::1/128"}
	if _, err := AddAccessSteps(context.Background(), &plan, AccessRequest{Backend: f, Source: src, Instance: "instance/w", Attach: true}); !errors.Is(err, ErrUsage) {
		t.Errorf("IPv6 only = %v", err)
	}
}
