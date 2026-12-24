package cli

import (
	"os"
	"strings"
	"testing"
)

// A mistyped key of config.yaml is told once, on stderr, and stops nothing.
func TestUnknownConfigKeyIsTold(t *testing.T) {
	_, path := setup(t, false)
	if err := os.WriteFile(path, []byte("outputt: json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := run(t, path, "auth", "list", "-o", "json")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	want := "warning: " + path + ": line 1: unknown key outputt, which is ignored (did you mean output?)\n"
	if strings.Count(stderr, want) != 1 || strings.TrimSpace(out) != "[]" {
		t.Errorf("stdout %q\nstderr %q\nwant %q", out, stderr, want)
	}
}
