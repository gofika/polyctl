package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// A zone the registrar sends nobody to: the commands that read and write
// its records say so, and how to change it. Nameservers in common, or a side
// that is not known, say nothing.
func TestZoneNobodyIsSentTo(t *testing.T) {
	const note = "note: nobody is sent to this zone: "
	for _, tc := range []struct {
		name          string
		zone, regular []string
		want          bool
	}{
		{"other nameservers", []string{"a.ns.example.net", "b.ns.example.net"}, []string{"ns1.old.example.net"}, true},
		{"the same", []string{"a.ns.example.net", "b.ns.example.net"}, []string{"B.ns.example.net.", "a.ns.example.net"}, false},
		{"one in common", []string{"a.ns.example.net", "b.ns.example.net"}, []string{"a.ns.example.net"}, false},
		{"zone side not known", nil, []string{"ns1.old.example.net"}, false},
		{"registrar side not known", []string{"a.ns.example.net"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, cfgPath := setup(t, true)
			zones := []platform.Zone{{ID: "z1", Name: "example.com", Nameservers: tc.zone}}
			seed(t, dir, zones, nil)
			db := openInventory(t, dir)
			set := inventory.Set{Platform: fakePlatform, Profile: "a", Type: platform.ResDomain}
			if err := db.Replace(context.Background(), set, app.DomainResources([]platform.Domain{{Name: "example.com", Nameservers: tc.regular}}), time.Hour); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			client("a").zones = zones
			for _, args := range [][]string{
				{"dns", "list", "example.com"},
				{"dns", "add", "example.com", "www", "A", "203.0.113.10"},
				{"dns", "ensure", "example.com", "www", "A", "203.0.113.11"},
				{"domain", "info", "example.com"},
			} {
				_, stderr, err := run(t, cfgPath, args...)
				if err != nil {
					t.Fatalf("%v: %v", args, err)
				}
				if strings.Contains(stderr, note) != tc.want {
					t.Errorf("%v: %q, want the note: %v", args, stderr, tc.want)
				}
				if tc.want && !strings.Contains(stderr, "polyctl domain ns set example.com a.ns.example.net b.ns.example.net\n") {
					t.Errorf("%v: %q has no command", args, stderr)
				}
			}
		})
	}
}
