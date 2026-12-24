package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// ns set moves the whole domain to another DNS host: it says what was there,
// how to go back, and writes nothing when nothing changes.
func TestNameserversSetSaysTheOldOnes(t *testing.T) {
	_, cfgPath := setup(t, true)
	fc := client("a")
	fc.domains = []platform.Domain{{Name: "example.com", Nameservers: []string{"b.old.example.net", "a.old.example.net"}}}
	back := "to go back: polyctl domain ns set example.com a.old.example.net b.old.example.net\n"
	stdout, stderr, err := run(t, cfgPath, "domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net", "--dry-run")
	if err != nil || !strings.Contains(stdout, "a.old.example.net,b.old.example.net -> ns1.example.net,ns2.example.net") || !strings.HasSuffix(stderr, back) {
		t.Errorf("dry run: %q, %v", stderr, err)
	}
	_, stderr, err = run(t, cfgPath, "domain", "ns", "set", "example.com", "ns1.example.net", "ns2.example.net")
	if err != nil || !strings.Contains(stderr, "changed from a.old.example.net, b.old.example.net to ns1.example.net, ns2.example.net via ") || !strings.Contains(stderr, back) {
		t.Errorf("set: %q, %v", stderr, err)
	}
	sets := fc.count("SetNameservers")
	_, stderr, err = run(t, cfgPath, "domain", "ns", "set", "example.com", "NS2.example.net.", "ns1.example.net")
	if err != nil || !strings.Contains(stderr, "nothing changed") || strings.Contains(stderr, "go back") || fc.count("SetNameservers") != sets {
		t.Errorf("again: %q, %v (%d writes)", stderr, err, fc.count("SetNameservers"))
	}
	for _, bad := range []string{"abc", "203.0.113.53", "ns1 .example.net", "ns1..example.net"} {
		r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "domain", "ns", "set", "example.com", "ns1.example.net", bad)
		if r.code != ExitUsage {
			t.Errorf("nameserver %q: exit %d, %v", bad, r.code, r.err)
		}
	}
}
