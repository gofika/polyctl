package aws

import (
	"errors"
	"testing"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func TestKeyPairEnsureFindsTheAccountHoldingTheKey(t *testing.T) {
	h := newMultiHarness(t, app.Flags{})
	ed := genED25519(t)
	h.prod.mu.Lock()
	h.prod.regions["eu-west-1"] = append(h.prod.regions["eu-west-1"], newFakeKeyPair("ops", ed))
	h.prod.mu.Unlock()
	h.rt.Flags.Profile = "lab"
	defer func() { h.rt.Flags.Profile = "" }()

	// A key held in prod: prod is used, nothing asked, nothing imported.
	if err := h.run("ec2", "key-pair", "ensure", "--ssh-key-file", writeKeyFile(t, h.dir, "ed.pub", ed)); err != nil {
		t.Fatal(err)
	}
	rep := h.report()
	if len(rep.Changes) != 1 || rep.Changes[0].Resource != "key-pair/ops" || rep.Changes[0].Action != platform.Unchanged {
		t.Fatalf("report = %+v", rep)
	}
	if h.ec2.count("ImportKeyPair") != 0 || h.prod.count("ImportKeyPair") != 0 {
		t.Error("a held key must not be imported")
	}

	// A key no account holds needs the account of the new key pair: exit
	// code 5 in scripts with two enabled accounts.
	other := writeKeyFile(t, h.dir, "other.pub", genED25519(t))
	var amb *app.AmbiguousError
	if err := h.run("ec2", "key-pair", "ensure", "new", "--ssh-key-file", other); !errors.As(err, &amb) {
		t.Errorf("new key in two accounts = %v, want ambiguous", err)
	}
}
