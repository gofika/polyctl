package aws

import (
	"errors"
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
