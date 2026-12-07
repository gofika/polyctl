package cli

import (
	"bytes"
	"strings"
	"testing"
)

// Main asks for a flag given without its value; in scripts that is the
// usage error of a flag without its value (exit code 2).
func TestMainBareFlagInScripts(t *testing.T) {
	var out, errb bytes.Buffer
	code := Main([]string{"--config-dir", t.TempDir(), "--non-interactive", "auth", "list", "-o"}, strings.NewReader(""), &out, &errb)
	if code != ExitUsage || !strings.Contains(errb.String(), "flag needs an argument: --output") {
		t.Errorf("exit %d, stderr %q", code, errb.String())
	}
}
