package aws

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// setsOf lists the record sets of a zone of the fake as
// "name TYPE ttl value|value", sorted.
func setsOf(f *fakeRoute53, zone string) string {
	var out []string
	for _, s := range f.sets[zone] {
		out = append(out, fmt.Sprintf("%s %s %d %s", awssdk.ToString(s.Name), s.Type, awssdk.ToInt64(s.TTL), strings.Join(setValues(&s), "|")))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// positionalHarness is a non-interactive harness with the zone other.org
// (Z3), and a function that puts its record sets back.
func positionalHarness(t *testing.T) (*awsHarness, *fakeRoute53, func()) {
	t.Helper()
	h, r53, _ := dnsPickHarness(t)
	h.rt.Picker = nil
	h.rt.Flags.NonInteractive = true
	r53.zones = []r53types.HostedZone{hostedZone("Z3", "other.org", false)}
	reset := func() {
		r53.sets["Z3"] = []r53types.ResourceRecordSet{
			valueSet("www.other.org.", "A", 300, "198.51.100.7"),
			valueSet("old.other.org.", "TXT", 300, `"gone"`),
		}
		r53.changes = nil
	}
	reset()
	return h, r53, reset
}

// record upsert and record delete with the record as arguments write what
// the former flags write.
func TestRoute53RecordPositionalMatchesFlagForm(t *testing.T) {
	h, r53, reset := positionalHarness(t)
	h.rt.Flags.Yes = true
	for _, c := range []struct {
		name       string
		verb       string
		positional []string
		flags      []string
	}{
		{"several values replace the set", "upsert", []string{"www", "A", "203.0.113.10", "203.0.113.11"},
			[]string{"--name", "www", "--type", "A", "--value", "203.0.113.10", "--value", "203.0.113.11"}},
		{"apex, lower-case type, priorities in the values", "upsert", []string{"@", "mx", "10 mx1.other.org", "20 mx2.other.org", "--ttl", "600"},
			[]string{"--name", "@", "--type", "mx", "--value", "10 mx1.other.org", "--value", "20 mx2.other.org", "--ttl", "600"}},
		{"full name and --priority", "upsert", []string{"mail.other.org", "MX", "mx1.other.org", "--priority", "5"},
			[]string{"--name", "mail.other.org", "--type", "MX", "--value", "mx1.other.org", "--priority", "5"}},
		{"value after --", "upsert", []string{"new", "TXT", "--", "-dash"}, []string{"--name", "new", "--type", "TXT", "--value=-dash"}},
		{"delete", "delete", []string{"www", "A"}, []string{"--name", "www", "--type", "A"}},
		{"delete, full name and lower-case type", "delete", []string{"old.other.org", "txt"}, []string{"--name", "old.other.org", "--type", "txt"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			for _, form := range [][]string{c.positional, c.flags} {
				reset()
				before := setsOf(r53, "Z3")
				if err := h.run(append([]string{"route53", "record", c.verb, "other.org"}, form...)...); err != nil {
					t.Fatalf("%v: %v\n%s", form, err, h.stderr.String())
				}
				after := setsOf(r53, "Z3")
				if after == before {
					t.Fatalf("%v changed nothing: %s", form, after)
				}
				got = append(got, after)
			}
			if got[0] != got[1] {
				t.Errorf("positional wrote %q, flags wrote %q", got[0], got[1])
			}
		})
	}
	reset()
	if err := h.run("route53", "record", "upsert", "other.org", "www", "A", "203.0.113.10", "203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r53.values("Z3", "www.other.org.", "A"), ","); got != "203.0.113.10,203.0.113.11" {
		t.Errorf("set = %s", got)
	}
}

// Both forms at once, a wrong number of arguments and an empty argument are
// usage errors that show the positional form, and nothing is written.
func TestRoute53RecordPositionalUsage(t *testing.T) {
	h, r53, _ := positionalHarness(t)
	h.rt.Flags.Yes = true
	const upsert = "route53 record upsert <zone> <name> <type> <value>..."
	const del = "route53 record delete <zone> <name> [<type>]"
	before := setsOf(r53, "Z3")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"upsert"}, "usage: aws " + upsert},
		{[]string{"upsert", "other.org"}, "usage: aws " + upsert},
		{[]string{"upsert", "other.org", "www"}, upsert},
		{[]string{"upsert", "other.org", "www", "A"}, upsert},
		{[]string{"upsert", "other.org", "--type", "A"}, upsert},
		{[]string{"upsert", "other.org", "www", "A", "203.0.113.10", "--name", "www"}, "with --name; use one form: usage: aws " + upsert},
		{[]string{"upsert", "other.org", "www", "A", "203.0.113.10", "--type", "A"}, "with --type; use one form"},
		{[]string{"upsert", "other.org", "www", "A", "203.0.113.10", "--value", "203.0.113.11"}, "with --value; use one form"},
		{[]string{"upsert", "other.org", "", "A", "203.0.113.10"}, "<name> must not be empty"},
		{[]string{"upsert", "other.org", "www", "", "203.0.113.10"}, "<type> must not be empty"},
		{[]string{"upsert", "other.org", "www", "A", "203.0.113.10", ""}, "<value> must not be empty"},
		{[]string{"delete"}, "usage: aws " + del},
		{[]string{"delete", "other.org"}, "usage: aws " + del},
		{[]string{"delete", "other.org", "www", "A", "198.51.100.7"}, del},
		{[]string{"delete", "other.org", "www", "A", "--name", "www"}, "with --name; use one form: usage: aws " + del},
		{[]string{"delete", "other.org", "www", "A", "--type", "A"}, "with --type; use one form"},
	} {
		err := h.run(append([]string{"route53", "record"}, c.args...)...)
		if !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v = %v; want a usage error with %q", c.args, err, c.want)
		}
		if len(r53.changes) != 0 || setsOf(r53, "Z3") != before {
			t.Fatalf("%v wrote: %s", c.args, setsOf(r53, "Z3"))
		}
	}
}

// With only the zone, record upsert asks for the name (never taken to be
// the apex), the type and the values, until one is left empty; a record
// that stops after its name or its type is completed.
func TestRoute53RecordUpsertWithOnlyTheZoneAsks(t *testing.T) {
	h, r53, _ := positionalHarness(t)
	h.rt.Flags.NonInteractive = false
	p := prompttest.New(t, "@", "TXT", "hello", "")
	h.rt.Picker = p
	if err := h.run("route53", "record", "upsert", "other.org"); err != nil {
		t.Fatalf("upsert: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	if a := p.Find("Record name in other.org"); prompttest.Labels(a.Options) != "@ (apex)\nold  TXT\nwww  A\nAnother name..." {
		t.Errorf("names offered:\n%s", prompttest.Labels(a.Options))
	}
	if got := r53.values("Z3", "other.org.", "TXT"); len(got) != 1 {
		t.Errorf("apex TXT = %v", got)
	}
	// <zone> <name>: the type of the name is preselected, the current
	// value proposed, and more values are asked.
	p = prompttest.New(t, "A", prompttest.KeepDefault{}, "198.51.100.8", "")
	h.rt.Picker = p
	if err := h.run("route53", "record", "upsert", "other.org", "www"); err != nil {
		t.Fatalf("upsert <name>: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	if a := p.Find("Record type of www.other.org"); a.Default != "A" {
		t.Errorf("type preselected %q", a.Default)
	}
	if got := r53.values("Z3", "www.other.org.", "A"); strings.Join(got, ",") != "198.51.100.7,198.51.100.8" {
		t.Errorf("www A = %v", got)
	}
	// <zone> <name> <type>.
	p = prompttest.New(t, "typed", "")
	h.rt.Picker = p
	if err := h.run("route53", "record", "upsert", "other.org", "new", "txt"); err != nil {
		t.Fatalf("upsert <name> <type>: %v\n%s", err, h.stderr.String())
	}
	p.Done()
	if got := r53.values("Z3", "new.other.org.", "TXT"); len(got) != 1 {
		t.Errorf("new TXT = %v", got)
	}
	// The non-interactive flow asks nothing.
	h.rt.Picker = nil
	h.rt.Flags.NonInteractive = true
	for _, args := range [][]string{{"other.org", "www"}, {"other.org", "www", "A"}} {
		if err := h.run(append([]string{"route53", "record", "upsert"}, args...)...); !errors.Is(err, app.ErrUsage) || !strings.Contains(err.Error(), "<zone> <name> <type> <value>...") {
			t.Errorf("non-interactive %v = %v", args, err)
		}
	}
}

// The help shows the positional form and no longer lists the former flags,
// and the <type> position of upsert completes the record types.
func TestRoute53RecordPositionalHelp(t *testing.T) {
	h, _, _ := positionalHarness(t)
	for verb, use := range map[string]string{"upsert": "upsert <zone> <name> <type> <value>...", "delete": "delete <zone> [<name> [<type>]]"} {
		cmd, _, err := Command(h.rt).Find([]string{"route53", "record", verb})
		if err != nil {
			t.Fatal(err)
		}
		if cmd.Use != use || !strings.Contains(cmd.Example, "record "+verb+" example.com www A") || strings.Contains(cmd.Example, "--type") {
			t.Errorf("use %q, example %q", cmd.Use, cmd.Example)
		}
		for _, name := range []string{"name", "type", "value"} {
			if f := cmd.Flags().Lookup(name); f != nil && !f.Hidden {
				t.Errorf("%s: --%s should be hidden", verb, name)
			}
		}
		if f := cmd.Flags().Lookup("set-identifier"); f == nil || f.Hidden {
			t.Errorf("%s: --set-identifier should be listed", verb)
		}
		if verb == "delete" {
			// delete completes what the zone holds in the inventory.
			continue
		}
		types, dir := cmd.ValidArgsFunction(cmd, []string{"example.com", "www"}, "")
		if dir != cobra.ShellCompDirectiveNoFileComp || !strings.Contains(" "+strings.Join(types, " ")+" ", " CNAME ") {
			t.Errorf("%s: type completion %v, %v", verb, types, dir)
		}
		if vals, dir := cmd.ValidArgsFunction(cmd, []string{"example.com"}, ""); dir != cobra.ShellCompDirectiveNoFileComp || len(vals) != 0 {
			t.Errorf("%s: name completion %v, %v", verb, vals, dir)
		}
	}
}

// record delete completes what the zone holds in the inventory: the names
// and the types of a name, and nothing after the type (a record set is
// deleted whole).
func TestRoute53RecordDeleteCompletion(t *testing.T) {
	h, _, _ := positionalHarness(t)
	if err := h.run("route53", "record", "list", "other.org"); err != nil {
		t.Fatal(err)
	}
	cmd, _, err := Command(h.rt).Find([]string{"route53", "record", "delete"})
	if err != nil {
		t.Fatal(err)
	}
	names, dir := cmd.ValidArgsFunction(cmd, []string{"other.org"}, "")
	if dir != cobra.ShellCompDirectiveNoFileComp || !strings.Contains("\n"+strings.Join(names, "\n"), "\nwww\t") {
		t.Errorf("names %q, %v", names, dir)
	}
	if types, _ := cmd.ValidArgsFunction(cmd, []string{"other.org", "www"}, ""); len(types) == 0 || strings.Contains(strings.Join(types, " "), "CNAME") {
		t.Errorf("types of www %q", types)
	}
	if vals, _ := cmd.ValidArgsFunction(cmd, []string{"other.org", "www", "A"}, ""); len(vals) != 0 {
		t.Errorf("after the type: %q", vals)
	}
}

// The interactive upsert proposes the current value in the form the record
// check takes: an MX value with its priority, an SRV value with all four
// fields. Keeping it writes the set again as it is.
func TestRoute53RecordUpsertProposesCheckableValue(t *testing.T) {
	h, r53, _ := positionalHarness(t)
	h.rt.Flags.NonInteractive = false
	r53.sets["Z3"] = []r53types.ResourceRecordSet{
		valueSet("other.org.", "MX", 300, "10 mail.other.org."),
		valueSet("_sip._tcp.other.org.", "SRV", 300, "10 5 5060 sip.other.org."),
	}
	for _, c := range []struct{ name, typ, def, want string }{
		{"@", "MX", "10 mail.other.org.", "10 mail.other.org"},
		{"_sip._tcp", "SRV", "10 5 5060 sip.other.org.", "10 5 5060 sip.other.org"},
	} {
		p := prompttest.New(t, c.typ, prompttest.KeepDefault{}, "")
		h.rt.Picker = p
		if err := h.run("route53", "record", "upsert", "other.org", c.name); err != nil {
			t.Fatalf("upsert %s %s: %v\n%s", c.name, c.typ, err, h.stderr.String())
		}
		p.Done()
		if a := p.Find("Value of the " + c.typ + " record of " + platform.FQDN(c.name, "other.org")); a == nil || a.Default != c.def {
			t.Errorf("%s default %+v, want %q", c.typ, a, c.def)
		}
		fqdn := "other.org."
		if c.name != "@" {
			fqdn = c.name + ".other.org."
		}
		if got := r53.values("Z3", fqdn, c.typ); len(got) != 1 || strings.TrimSuffix(got[0], ".") != c.want {
			t.Errorf("%s %s = %v, want %q", fqdn, c.typ, got, c.want)
		}
	}
}

// An upsert that replaces values prints the command that sets them again,
// and its dry run what the set holds now; a set it creates, or leaves as it
// is, has no way back.
func TestRoute53RecordUpsertGoesBack(t *testing.T) {
	h, r53, reset := positionalHarness(t)
	reset()
	run := func(args ...string) string {
		t.Helper()
		h.stderr.Reset()
		h.stdout.Reset()
		if err := h.run(append([]string{"route53", "record", "upsert", "other.org"}, args...)...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return h.stderr.String() + h.stdout.String()
	}
	run("www", "A", "203.0.113.10", "203.0.113.11", "--ttl", "120")
	h.rt.Flags.DryRun = true
	if out := run("www", "A", "203.0.113.12"); !strings.Contains(out, "set to 203.0.113.12; now 203.0.113.10,203.0.113.11") {
		t.Errorf("dry run: %s", out)
	}
	h.rt.Flags.DryRun = false
	want := "to go back: polyctl aws route53 record upsert Z3 www A 203.0.113.10 203.0.113.11 --ttl 120 --profile lab\n"
	if out := run("www", "A", "203.0.113.12"); !strings.Contains(out, want) {
		t.Errorf("replaced: %s", out)
	}
	if out := run("www", "A", "203.0.113.12") + run("fresh", "A", "203.0.113.12"); strings.Contains(out, "to go back") {
		t.Errorf("nothing replaced: %s", out)
	}
	if got := strings.Join(r53.values("Z3", "www.other.org.", "A"), ","); got != "203.0.113.12" {
		t.Errorf("set = %s", got)
	}
}
