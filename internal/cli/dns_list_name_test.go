package cli

import (
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// dns list takes the name after the domain, as the commands that write
// records do; --name says the same.
func TestDNSListOfAName(t *testing.T) {
	_, cfgPath, _ := ensureZone(t,
		platform.Record{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "192.0.2.1", TTL: 300},
		platform.Record{ID: "r2", ZoneID: "z1", Name: "www.example.com", Type: "TXT", Value: "note", TTL: 300},
		platform.Record{ID: "r3", ZoneID: "z1", Name: "api.example.com", Type: "A", Value: "192.0.2.3", TTL: 300})
	for _, c := range []struct {
		args []string
		ids  string
	}{
		{[]string{"example.com", "www"}, "r1 r2"},
		{[]string{"example.com", "www.example.com"}, "r1 r2"},
		{[]string{"example.com", "www", "--type", "a"}, "r1"},
		{[]string{"example.com", "--name", "www"}, "r1 r2"},
		{[]string{"example.com", "--type", "A"}, "r3 r1"},
		{[]string{"example.com", "@"}, ""},
		{[]string{"www.example.com"}, "r3 r1 r2"},
	} {
		stdout, stderr, err := run(t, cfgPath, append([]string{"dns", "list", "-o", "json"}, c.args...)...)
		var ids []string
		for _, l := range strings.Split(stdout, "\n") {
			if _, id, ok := strings.Cut(l, `"id": "r`); ok {
				ids = append(ids, "r"+strings.TrimRight(id, `",`))
			}
		}
		if err != nil || strings.Join(ids, " ") != c.ids {
			t.Errorf("dns list %v = %v, %v, want %s", c.args, ids, err, c.ids)
		}
		note := "note: these are all the records of the zone; those of www.example.com alone: polyctl dns list example.com www\n"
		if strings.Contains(stderr, note) != (c.args[0] == "www.example.com") {
			t.Errorf("dns list %v: stderr = %q", c.args, stderr)
		}
	}
	// Finding nothing tells what was looked for: the zone has other records.
	for want, args := range map[string][]string{
		"no records of ftp.example.com":    {"example.com", "ftp"},
		"no MX records of www.example.com": {"example.com", "www", "--type", "mx"},
		"no CAA records":                   {"example.com", "--type", "CAA"},
		"no records of example.com":        {"example.com", "@"},
	} {
		if code, stdout, stderr := mainRun(cfgPath, append([]string{"dns", "list"}, args...)...); code != ExitOK || !strings.Contains(stdout+stderr, want+"\n") {
			t.Errorf("dns list %v: exit %d, %q, %q, want %s", args, code, stdout, stderr, want)
		}
	}
	for _, args := range [][]string{{"example.com", "www", "--name", "api"}, {"example.com", "www.example.org"}, {"example.com", "--name", "www.example.org"}, {"example.com", "www", "api"}} {
		if code, _, stderr := mainRun(cfgPath, append([]string{"dns", "list"}, args...)...); code != ExitUsage {
			t.Errorf("dns list %v: exit %d, %q", args, code, stderr)
		}
	}
}
