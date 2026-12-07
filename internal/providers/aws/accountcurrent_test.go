package aws

import (
	"testing"

	"github.com/gofika/polyctl/internal/app"
)

// account current, which neither creates nor changes anything, covers the
// login of every profile without asking for one.
func TestAccountCurrentCoversEveryProfile(t *testing.T) {
	h := newInstanceHarness(t, app.Flags{})
	h.addProfile(t)
	if err := h.run("account", "current"); err != nil {
		t.Fatalf("current: %v\n%s", err, h.stderr.String())
	}
	var rows []currentAccount
	if h.jsonOut(&rows); len(rows) != 2 || rows[1].Profile != "prod" || rows[0].Disabled == nil {
		t.Errorf("current = %+v", rows)
	}
}
