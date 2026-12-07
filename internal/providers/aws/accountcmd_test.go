package aws

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
)

func (h *multiHarness) labMeta() map[string]string {
	h.t.Helper()
	cfg, err := config.Load(h.dir + "/config.yaml")
	if err != nil {
		h.t.Fatal(err)
	}
	return cfg.Profiles["lab"].Platforms[platform.AWS].Metadata
}

func TestAccountCommands(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()

	if err := h.run("account", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []accountRow
	h.jsonOut(&rows)
	if len(rows) != 2 || rows[0].AccountID != acctMain || !rows[0].Default || rows[1].Profile != "prod" || !rows[1].Enabled {
		t.Fatalf("list = %+v", rows)
	}

	if err := h.run("account", "disable", "prod"); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != acctProd {
		t.Errorf("after disable: %v", m)
	}
	// The default account is not disabled without a successor.
	if err := h.run("account", "disable", "default"); !errors.Is(err, app.ErrUsage) {
		t.Errorf("disable the default = %v, want a usage error", err)
	}
	if err := h.run("account", "enable", acctProd); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != "" {
		t.Errorf("after enable: %v", m)
	}
	if err := h.run("account", "use", "prod"); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaAWSProfile] != "prod" {
		t.Errorf("after use: %v", m)
	}
	if err := h.run("account", "use", "nope"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("use nope = %v, want not found", err)
	}
}

func TestAccountWritesNeedAProfileLogin(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.setMeta(metaMethod, methodKeys, metaAWSProfile, "")
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	if err := h.run("account", "disable", acctProd); !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("disable with a keys login = %v, want not supported", err)
	}
}

func TestDefaultAccountIsNotDisabledUnknown(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.rt.Flags.Profile, h.rt.Flags.Offline = "lab", true
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Offline = "", false }()
	// Nothing was asked of AWS yet: the default account is not known.
	if err := h.run("account", "disable", acctMain); !errors.Is(err, app.ErrOffline) {
		t.Errorf("offline disable with the default account unknown = %v, want offline", err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != "" || m[metaAWSProfile] != "default" {
		t.Errorf("metadata changed: %v", m)
	}
	// Online the default account is asked: disabling it needs a successor.
	h.rt.Flags.Offline = false
	if err := h.run("account", "disable", acctMain); !errors.Is(err, app.ErrUsage) {
		t.Errorf("disable the default = %v, want a usage error", err)
	}
	// A default no profile is known to reach is not stored.
	b := &accountBook{rt: h.rt, profile: "lab", def: acctMain}
	if err := b.Save(context.Background(), "333333333333", nil); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("Save of an unknown default = %v, want not found", err)
	}
}

func TestAccountListProfiles(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, "prod-admin=KEY"+acctProd+"@eu-west-1")
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	if err := h.run("account", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []accountRow
	h.jsonOut(&rows)
	if len(rows) != 2 || !slices.Equal(rows[0].Profiles, []string{"default"}) || !slices.Equal(rows[1].Profiles, []string{"prod", "prod-admin"}) {
		t.Fatalf("aws_profiles = %+v", rows)
	}
	g := accountGrid(rows)
	if g.Headers[2] != "OTHER_PROFILES" || g.Rows[0][2] != "" || g.Rows[1][2] != "prod-admin" {
		t.Errorf("grid = %v %v", g.Headers, g.Rows)
	}
}

func TestAccountDefaultFlagTakesAProfile(t *testing.T) {
	h := newMultiHarness(t, app.Flags{}, "prod-admin=KEY"+acctProd+"@eu-west-1")
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	if err := h.run("account", "disable", "default", "--default", "prod-admin"); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaAWSProfile] != "prod-admin" || m[metaDisabledAccounts] != acctMain {
		t.Errorf("after disable --default prod-admin: %v", m)
	}
}
