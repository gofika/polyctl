package inventory_test

import (
	"testing"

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
