package app

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
)

// countingNamer is an AccountNamer that counts how often its names are read.
type countingNamer struct {
	reads int
	name  string
}

func (n *countingNamer) AccountNames(context.Context, *Runtime, string) func(string) (string, bool) {
	n.reads++
	name := n.name
	return func(string) (string, bool) { return name, false }
}

// The names of the accounts of a login are read once for all the rows of a
// list, and again once the inventory or the login they come from changed.
func TestAccountNamesAreReadOnce(t *testing.T) {
	dir := inventorytest.TempDir(t)
	t.Setenv(config.EnvConfigDir, dir)
	t.Setenv("POLYCTL_INVENTORY_DB", "")
	cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	meta := map[string]string{"account_id": "acc1"}
	cfg.Profiles = map[string]*config.Profile{"a": {Platforms: map[platform.ID]*config.Account{platform.Cloudflare: {Metadata: meta}}}}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	rt := New(Flags{ConfigDir: dir}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err := rt.Init(); err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if _, err := rt.DB(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	n := &countingNamer{name: "Acme"}
	check := func(what, account, name string, reads int) {
		t.Helper()
		got, _ := rt.accountName(ctx, n, platform.Target{Platform: platform.Cloudflare, Profile: "a", Account: account})
		if got != name || n.reads != reads {
			t.Errorf("%s: name %q after %d reads, want %q after %d", what, got, n.reads, name, reads)
		}
	}
	check("first", "acc1", "Acme", 1)
	check("again", "acc1", "Acme", 1)
	check("another account", "acc2", "Acme", 1)

	n.name = "Renamed"
	if err := rt.Memo(platform.Cloudflare, "a").Put(ctx, "k", "v"); err != nil {
		t.Fatal(err)
	}
	check("after a write", "acc1", "Renamed", 2)

	n.name = "Moved"
	c, err := rt.Config()
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Account("a", platform.Cloudflare)
	if err != nil {
		t.Fatal(err)
	}
	a.Metadata["account_id"] = "acc2"
	check("after a login", "acc1", "Moved", 3)
	check("again", "acc1", "Moved", 3)
}
