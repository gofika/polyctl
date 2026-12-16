package inventory_test

import (
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

func TestMemoGetPut(t *testing.T) {
	db, _ := openDB(t)
	if _, _, ok, err := db.GetMemo(ctx, platform.AWS, "a", "accounts"); err != nil || ok {
		t.Fatalf("GetMemo of nothing = %v, %v", ok, err)
	}
	for _, v := range []string{"one", "two"} {
		if err := db.PutMemo(ctx, platform.AWS, "a", "accounts", v); err != nil {
			t.Fatal(err)
		}
	}
	v, upd, ok, err := db.GetMemo(ctx, platform.AWS, "a", "accounts")
	if err != nil || !ok || v != "two" || upd.IsZero() {
		t.Fatalf("GetMemo = %q, %v, %v, %v", v, upd, ok, err)
	}
	if _, _, ok, _ := db.GetMemo(ctx, platform.GCP, "a", "accounts"); ok {
		t.Error("the memo of one platform is read for another")
	}
}

func TestMemoPurgeAndRename(t *testing.T) {
	db, _ := openDB(t)
	_ = db.PutMemo(ctx, platform.AWS, "a", "k", "va")
	_ = db.PutMemo(ctx, platform.AWS, "b", "k", "vb")
	if err := db.RenameProfile(ctx, platform.AWS, "a", "c"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := db.GetMemo(ctx, platform.AWS, "a", "k"); ok {
		t.Error("the memo stayed under the old name")
	}
	if v, _, ok, _ := db.GetMemo(ctx, platform.AWS, "c", "k"); !ok || v != "va" {
		t.Errorf("the memo did not move: %q %v", v, ok)
	}
	if err := db.Purge(ctx, platform.AWS, "c"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := db.GetMemo(ctx, platform.AWS, "c", "k"); ok {
		t.Error("Purge left the memo")
	}
	if _, _, ok, _ := db.GetMemo(ctx, platform.AWS, "b", "k"); !ok {
		t.Error("Purge dropped the memo of another profile")
	}
}

// Writes changes with every write of the cached rows and of the memos, and
// with no read.
func TestWritesCountsWrites(t *testing.T) {
	d, _ := openDB(t)
	set := inventory.Set{Platform: platform.Cloudflare, Profile: "a", Type: platform.ResZone}
	row := platform.Resource{Type: platform.ResZone, ID: "z1", Name: "example.com", Domain: "example.com"}
	for _, s := range []struct {
		what  string
		write bool
		do    func() error
	}{
		{"Replace", true, func() error { return d.Replace(ctx, set, []platform.Resource{row}, time.Hour) }},
		{"List", false, func() error { _, err := d.List(ctx, inventory.Query{Platform: platform.Cloudflare}); return err }},
		{"Upsert", true, func() error { return d.Upsert(ctx, set, row, time.Hour) }},
		{"PutMemo", true, func() error { return d.PutMemo(ctx, platform.Cloudflare, "a", "k", "v") }},
		{"GetMemo", false, func() error { _, _, _, err := d.GetMemo(ctx, platform.Cloudflare, "a", "k"); return err }},
		{"Delete", true, func() error { return d.Delete(ctx, set, platform.ResZone, "z1") }},
		{"RenameProfile", true, func() error { return d.RenameProfile(ctx, platform.Cloudflare, "a", "b") }},
		{"PurgeTree", true, func() error { return d.PurgeTree(ctx, platform.Cloudflare, "b", "t") }},
		{"Purge", true, func() error { return d.Purge(ctx, platform.Cloudflare, "b") }},
	} {
		before := d.Writes()
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.what, err)
		}
		if changed := d.Writes() != before; changed != s.write {
			t.Errorf("%s: changed the count: %v, want %v", s.what, changed, s.write)
		}
	}
}
