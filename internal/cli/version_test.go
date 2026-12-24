package cli

import (
	"os"
	"testing"
)

// `polyctl version` prints what --version prints, whatever the settings.
func TestVersionCommand(t *testing.T) {
	_, cfgPath := setup(t, false)
	flag, _, err := run(t, cfgPath, "--version")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("output: [broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, stderr, err := run(t, cfgPath, "version")
	if err != nil || got != flag || got != "polyctl version "+Version+"\n" || stderr != "" {
		t.Errorf("version = %q, %q, %v; --version = %q", got, stderr, err, flag)
	}
}
