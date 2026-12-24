package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/gofika/polyctl/internal/platform"
)

// dns add checks its record before any request: an invalid value or a
// priority that does not belong is exit code 2, a type the platform of the
// zone cannot write exit code 7, and nothing is read or written. A valid
// record is written in its normal form.
func TestDNSAddChecksTheRecordFirst(t *testing.T) {
	_, cfgPath, fc := ensureZone(t, platform.Record{ID: "r1", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "203.0.113.1"})
	fakeRecordTypes = []string{"A", "CNAME", "MX", "TXT", "SRV"}
	defer func() { fakeRecordTypes = nil }()
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"www", "A", "nope"}, ExitUsage, "not an IPv4 address"},
		{[]string{"_sip._tcp", "SRV", "5 5060 sip.example.com", "--priority", "10"}, ExitUsage, "the priority is the first field of the value"},
		{[]string{"_sip._tcp", "SRV", "5 5060 sip.example.com"}, ExitUsage, "e.g. 10 5 5060 sip.example.com"},
		{[]string{"@", "MX", "mail.example.com"}, ExitUsage, "needs a priority"},
		{[]string{"@", "TXT", "x", "--priority", "1"}, ExitUsage, "MX records only"},
		{[]string{"@", "XYZ", "x"}, ExitUsage, "unknown record type"},
		{[]string{"@", "CAA", `0 issue "letsencrypt.org"`}, ExitNotSupported, "cannot write CAA records (it writes A CNAME MX TXT SRV)"},
	} {
		fc.calls = nil
		_, _, err := run(t, cfgPath, append([]string{"dns", "add", "example.com"}, c.args...)...)
		if ExitCodeFor(err) != c.code || err == nil || !strings.Contains(err.Error(), c.want) || len(fc.calls) != 0 {
			t.Errorf("%v: exit %d, %v, calls %v", c.args, ExitCodeFor(err), err, fc.calls)
		}
	}
	// A CNAME beside the A record of its name is refused before the write.
	fc.calls = nil
	if _, _, err := run(t, cfgPath, "dns", "add", "example.com", "www", "CNAME", "target.example.net"); err == nil || !strings.Contains(err.Error(), "already has an A record") || fc.count("CreateRecord") != 0 {
		t.Errorf("CNAME beside A = %v, calls %v", err, fc.calls)
	}
	// Valid records are written in their normal form, the priority of an
	// MX value apart.
	if _, stderr, err := run(t, cfgPath, "dns", "add", "example.com", "_sip._tcp", "srv", "10 5 5060 SIP.Example.com."); err != nil {
		t.Fatalf("SRV: %v (%s)", err, stderr)
	}
	if _, stderr, err := run(t, cfgPath, "dns", "add", "example.com", "@", "MX", "20 Mail.Example.com"); err != nil {
		t.Fatalf("MX: %v (%s)", err, stderr)
	}
	var got []string
	for _, r := range fc.records["z1"] {
		v := r.Type + " " + r.Value
		if r.Priority != nil {
			v += " prio"
		}
		got = append(got, v)
	}
	if strings.Join(got, ",") != "A 203.0.113.1,SRV 10 5 5060 sip.example.com,MX mail.example.com prio" {
		t.Errorf("records = %q", got)
	}
}

// polyctl dns --help lists the types each platform writes and the value
// forms of the common ones, from the checks themselves, and names the
// section of docs/commands.md that has every type; the record
// commands of a platform name its types.
func TestRecordTypesHelp(t *testing.T) {
	_, cfgPath, _ := ensureZone(t)
	code, stdout, stderr := mainRun(cfgPath, "dns", "--help")
	if code != ExitOK {
		t.Fatalf("exit %d, %s", code, stderr)
	}
	// (The fakes stand in for Cloudflare and GoDaddy here, and say no
	// types.)
	// The table wraps at 80 columns: compare it without its line breaks.
	flat := strings.Join(strings.Fields(stdout), " ")
	for _, id := range []platform.ID{platform.AWS, platform.GCP, platform.Aliyun, platform.NameCom, platform.Spaceship} {
		types := platform.WritableRecordTypes(id)
		if len(types) == 0 || !strings.Contains(flat, " "+string(id)+" "+strings.Join(types, " ")+" ") {
			t.Errorf("no line for %s %v in:\n%s", id, types, stdout)
		}
	}
	for _, want := range []string{"SRV <priority> <weight> <port> <target> 10 5 5060 sip.example.com", "MX [<priority>] <host> 10 mail.example.com",
		"All types and value forms: docs/commands.md#record-types", "Details: docs/commands.md#dns"} {
		if !strings.Contains(flat, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	_, stdout, _ = mainRun(cfgPath, "namecom", "dns", "create", "--help")
	if !strings.Contains(stdout, "Record types: A AAAA CNAME ANAME MX NS TXT SRV\n") {
		t.Errorf("namecom dns create help:\n%s", stdout)
	}
}

// A record the name already has is not written a second time: that is said,
// and is no error. With another TTL than the one asked for it is one, that
// names the command that changes it.
func TestDNSAddOfARecordThatExists(t *testing.T) {
	_, cfgPath, fc := ensureZone(t, wwwA, wwwMX)
	for _, args := range [][]string{{"www", "A", "203.0.113.1"}, {"www", "A", "203.0.113.1", "--ttl", "300"}, {"www", "MX", "10 Mail.example.com."}} {
		out, stderr, err := run(t, cfgPath, append([]string{"dns", "add", "example.com"}, args...)...)
		if err != nil || writes(fc) != 0 || !strings.Contains(stderr, "exists already via ") || !strings.Contains(stderr, "nothing was written") || !strings.Contains(out, "www.example.com") {
			t.Errorf("%v: %v, stdout %q, stderr %q, calls %v", args, err, out, stderr, fc.calls)
		}
	}
	out, _, err := run(t, cfgPath, "dns", "add", "example.com", "www", "A", "203.0.113.1", "--dry-run", "-o", "json")
	if rep := decodeReport(t, out); err != nil || dnsReportActions(rep) != "record/www.example.com/A=unchanged" {
		t.Errorf("dry run: %v, %+v", err, rep)
	}
	_, _, err = run(t, cfgPath, "dns", "add", "example.com", "www", "A", "203.0.113.1", "--ttl", "600")
	if ExitCodeFor(err) != ExitError || !strings.Contains(err.Error(), "www.example.com A 203.0.113.1 exists already with ttl 300, not 600") || !strings.Contains(err.Error(), "`polyctl dns ensure`") || writes(fc) != 0 {
		t.Errorf("another TTL: %v, calls %v", err, fc.calls)
	}
	// Another value, and another priority, are records of their own.
	for _, args := range [][]string{{"www", "A", "203.0.113.2"}, {"www", "MX", "20 mail.example.com"}} {
		if _, _, err := run(t, cfgPath, append([]string{"dns", "add", "example.com"}, args...)...); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
	if fc.count("CreateRecord") != 2 {
		t.Errorf("calls %v", fc.calls)
	}
}

// --proxied off Cloudflare is refused before the zone is read.
func TestDNSAddProxiedElsewhere(t *testing.T) {
	cfgPath, gd := gdZone(t)
	r := runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "add", "gd.example", "www", "A", "203.0.113.1", "--proxied")
	if r.code != ExitUsage || !strings.Contains(errString(r.err), "--proxied is for a zone on Cloudflare; gd.example is served by "+string(fakePlatform2)+"/a") || len(gd.calls) != 0 {
		t.Errorf("exit %d, %v, calls %v", r.code, r.err, gd.calls)
	}
	r = runFlow(t, context.Background(), cfgPath, nil, strings.NewReader(""), "dns", "add", "gd.example", "www", "A", "203.0.113.1", "--proxied=false")
	if r.err != nil || writes(gd) != 1 {
		t.Errorf("--proxied=false: %v, calls %v", r.err, gd.calls)
	}
}

// What dns delete and a replacing dns ensure removed can be written again:
// the command is printed.
func TestDeletedRecordsCanBeWrittenAgain(t *testing.T) {
	proxied := wwwA
	proxied.TTL, proxied.Proxied = 1, boolp(true)
	_, cfgPath, _ := ensureZone(t, proxied)
	_, stderr, err := run(t, cfgPath, "dns", "delete", "example.com", "www")
	if want := "to write it again: polyctl dns add example.com www A 203.0.113.1 --proxied --platform " + string(fakePlatform) + " --profile a\n"; err != nil || !strings.Contains(stderr, want) {
		t.Errorf("delete: %v, stderr %q lacks %q", err, stderr, want)
	}
	_, cfgPath, _ = ensureZone(t, wwwA, platform.Record{ID: "a2", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "203.0.113.2"})
	_, stderr, err = run(t, cfgPath, "dns", "delete", "example.com", "www", "--yes")
	if err != nil || !strings.Contains(stderr, "to write them again:\n  polyctl dns add example.com www A 203.0.113.1 --ttl 300 ") || !strings.Contains(stderr, "\n  polyctl dns add example.com www A 203.0.113.2 --platform") {
		t.Errorf("delete of two: %v, stderr %q", err, stderr)
	}
	_, cfgPath, _ = ensureZone(t, wwwTXT)
	_, stderr, err = run(t, cfgPath, "dns", "ensure", "example.com", "www", "A", "203.0.113.9", "--yes")
	if err != nil || !strings.Contains(stderr, "to write it again: polyctl dns add example.com www TXT ") {
		t.Errorf("ensure: %v, stderr %q", err, stderr)
	}
	// Nothing was removed: nothing is printed.
	_, stderr, err = run(t, cfgPath, "dns", "ensure", "example.com", "www", "A", "203.0.113.9")
	if err != nil || strings.Contains(stderr, "write it again") {
		t.Errorf("ensure again: %v, stderr %q", err, stderr)
	}
}

// An update of dns ensure is followed by the command that goes back: with
// the old value, and the TTL and the proxy setting where they changed. A
// record that is one of several, and one left as it was, has none.
func TestUpdatedRecordCanGoBack(t *testing.T) {
	back := func(what string) string {
		return "to go back: polyctl dns ensure example.com www A " + what + " --platform " + string(fakePlatform) + " --profile a\n"
	}
	proxied := wwwA
	proxied.TTL, proxied.Proxied = 1, boolp(true)
	for _, c := range []struct {
		was  platform.Record
		args []string
		want string
	}{
		{wwwA, []string{"203.0.113.9"}, back("203.0.113.1")},
		{wwwA, []string{"203.0.113.9", "--ttl", "600"}, back("203.0.113.1 --ttl 300")},
		{wwwA, []string{"203.0.113.1", "--ttl", "600"}, back("203.0.113.1 --ttl 300")},
		{wwwA, []string{"203.0.113.1"}, ""},
		{wwwA, []string{"203.0.113.9", "--dry-run"}, ""},
		{wwwA, []string{"203.0.113.1", "203.0.113.9", "--ttl", "600"}, ""},
	} {
		_, cfgPath, _ := ensureZone(t, c.was)
		_, stderr, err := run(t, cfgPath, append([]string{"dns", "ensure", "example.com", "www", "A"}, c.args...)...)
		if err != nil || !strings.Contains(stderr, c.want) || (c.want == "" && strings.Contains(stderr, "to go back")) {
			t.Errorf("%v: %v, stderr %q, want %q", c.args, err, stderr, c.want)
		}
	}
}

// A record that cannot share its name is refused with the way out: dns
// ensure replaces the one record of the name; several are deleted first.
func TestDNSAddConflictNamesTheWayOut(t *testing.T) {
	add := func(recs ...platform.Record) string {
		t.Helper()
		_, cfgPath, fc := ensureZone(t, recs...)
		_, _, err := run(t, cfgPath, "dns", "add", "example.com", "www", "CNAME", "target.example.net")
		if err == nil || writes(fc) != 0 {
			t.Fatalf("%v: %v, calls %v", recs, err, fc.calls)
		}
		return err.Error()
	}
	const beside = "www.example.com already has an A record, which a CNAME record cannot share its name with on " + string(fakePlatform) + "; "
	if got := add(wwwA); got != beside+"`polyctl dns ensure` replaces it" {
		t.Errorf("one record: %s", got)
	}
	if got := add(wwwA, platform.Record{ID: "a2", ZoneID: "z1", Name: "www.example.com", Type: "A", Value: "203.0.113.2"}); got != beside+"remove it first with `polyctl dns delete`" {
		t.Errorf("two records: %s", got)
	}
	if got := add(platform.Record{ID: "c1", ZoneID: "z1", Name: "www.example.com", Type: "CNAME", Value: "old.example.net"}); got != "www.example.com already has a CNAME record, and a name has at most one; change it with `polyctl dns ensure`" {
		t.Errorf("a CNAME: %s", got)
	}
}
