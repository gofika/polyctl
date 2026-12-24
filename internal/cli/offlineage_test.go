package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// --offline answers from expired data too, and says then how old it is.
func TestOfflineTellsOldData(t *testing.T) {
	cfgPath := placeZone(t, "acct-z")
	list := func() string {
		t.Helper()
		code, _, stderr := mainRun(cfgPath, "dns", "list", "example.com", "--offline")
		if code != ExitOK {
			t.Fatalf("exit %d\n%s", code, stderr)
		}
		return stderr
	}
	const note = "note: --offline answered from data synced up to just now; without it, polyctl fetches what is out of date\n"
	if got := list(); strings.Contains(got, "note: --offline") {
		t.Errorf("fresh data: %s", got)
	}
	db := openInventory(t, filepath.Dir(cfgPath))
	if err := db.Expire(context.Background(), fakePlatform, "a"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if got := list(); strings.Count(got, note) != 1 || !strings.HasSuffix(got, note) {
		t.Errorf("expired data: %q\nwant %q at its end", got, note)
	}
}
