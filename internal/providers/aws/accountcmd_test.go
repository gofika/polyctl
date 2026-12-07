package aws

import (
	"errors"
	"slices"
	"strings"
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
	if len(rows) != 2 || rows[0].AccountID != acctMain || !rows[0].Enabled || rows[1].Profile != "prod" || !rows[1].Enabled {
		t.Fatalf("list = %+v", rows)
	}

	if err := h.run("account", "disable", "prod"); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != acctProd {
		t.Errorf("after disable: %v", m)
	}
	// The last enabled account is not disabled.
	if err := h.run("account", "disable", "default"); !errors.Is(err, app.ErrUsage) {
		t.Errorf("disable of the last enabled account = %v, want a usage error", err)
	}
	if err := h.run("account", "enable", acctProd); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != "" {
		t.Errorf("after enable: %v", m)
	}
	// The account of the home profile is disabled like any other, and the
	// home profile stays.
	if err := h.run("account", "disable", "default"); err != nil {
		t.Fatal(err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != acctMain || m[metaAWSProfile] != "default" {
		t.Errorf("after disable of the home account: %v", m)
	}
	if err := h.run("account", "enable", "nope"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("enable nope = %v, want not found", err)
	}
	// An account id no profile reaches is a typo, not something to store.
	if err := h.run("account", "disable", "111111111112"); !errors.Is(err, platform.ErrNotFound) {
		t.Errorf("disable of an account no profile reaches = %v, want not found", err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != acctMain {
		t.Errorf("after the refused disable: %v", m)
	}
	root := accountCmd(h.rt)
	if c, _, err := root.Find([]string{"use"}); err == nil && c.Name() == "use" {
		t.Error("account use is gone: no account is a default")
	}
	for _, sub := range []string{"enable", "disable"} {
		if c, _, err := root.Find([]string{sub}); err != nil || c.Flags().Lookup("default") != nil {
			t.Errorf("account %s: %v, or it still has --default", sub, err)
		}
	}
}

func TestAccountWritesNeedAProfileLogin(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.setMeta(metaMethod, methodKeys, metaAWSProfile, "")
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	err := h.run("account", "disable", acctProd)
	if !errors.Is(err, platform.ErrNotSupported) {
		t.Errorf("disable with a keys login = %v, want not supported", err)
	}
	// The hint names a command that runs: auth login takes the method
	// through --set.
	if err == nil || !strings.Contains(err.Error(), "polyctl auth login aws --set method=profile") {
		t.Errorf("hint of %v, want the --set method=profile login", err)
	}
}

func TestAccountDisableOffline(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.rt.Flags.Profile, h.rt.Flags.Offline = "lab", true
	defer func() { h.rt.Flags.Profile, h.rt.Flags.Offline = "", false }()
	// Nothing was asked of AWS yet: an account id is taken as it is.
	if err := h.run("account", "disable", acctMain); err != nil {
		t.Errorf("offline disable = %v", err)
	}
	if m := h.labMeta(); m[metaDisabledAccounts] != acctMain || m[metaAWSProfile] != "default" {
		t.Errorf("metadata: %v", m)
	}
	// Online every account cannot be disabled.
	h.rt.Flags.Offline = false
	if err := h.run("account", "disable", acctProd); !errors.Is(err, app.ErrUsage) {
		t.Errorf("disable of every account = %v, want a usage error", err)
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
