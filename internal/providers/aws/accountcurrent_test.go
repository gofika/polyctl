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

// account current shows the access key polyctl created with a console
// sign-in, and its IAM user.
func TestAccountCurrentShowsCreatedKey(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	h.setMeta(metaMethod, methodKeys, metaAWSProfile, "", metaAccountID, acctMain,
		metaKeyID, "AKIAPOLY", metaIAMUser, "polyctl-login-akira@mac", metaKeyCreatedBy, keyCreatedByConsole)
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()
	if err := h.run("account", "current"); err != nil {
		t.Fatalf("current: %v\n%s", err, h.stderr.String())
	}
	var rows []currentAccount
	if h.jsonOut(&rows); len(rows) != 1 || rows[0].Method != methodKeys || rows[0].Account != acctMain || rows[0].AccessKey != "AKIAPOLY" ||
		rows[0].IAMUser != "polyctl-login-akira@mac" || rows[0].CreatedBy != keyCreatedByConsole {
		t.Errorf("current = %+v", rows)
	}
	g := currentGrid(rows[0])
	if got := g.Rows[0][4]; got != "AKIAPOLY (created by polyctl)" {
		t.Errorf("ACCESS_KEY cell %q", got)
	}
}
