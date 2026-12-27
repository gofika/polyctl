package gcp

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

func TestSQLTierOf(t *testing.T) {
	for id, want := range map[string]struct {
		edition, words string
		hyperdisk      bool
	}{
		"db-f1-micro":                {sqlEnterprise, "shared vCPU, 0.6GB", false},
		"db-custom-1-3840":           {sqlEnterprise, "1 vCPU, 3.75GB", false},
		"db-custom-N4-4-16384":       {sqlEnterprise, "4 vCPUs, 16GB", true},
		"db-n1-standard-2":           {sqlEnterprise, "2 vCPUs, 7.5GB", false},
		"db-n1-highmem-4":            {sqlEnterprise, "4 vCPUs, 26GB", false},
		"db-perf-optimized-N-128":    {sqlEnterprisePlus, "128 vCPUs, 864GB", false},
		"db-memory-optimized-N-8":    {sqlEnterprisePlus, "8 vCPUs, 256GB", false},
		"db-perf-optimized-C4-4":     {sqlEnterprisePlus, "4 vCPUs, 31GB", true},
		"db-c4a-highmem-72":          {sqlEnterprisePlus, "72 vCPUs, 576GB", true},
		"db-perf-optimized-C4D-8":    {sqlEnterprisePlus, "8 vCPUs, 63GB", true},
		"db-perf-optimized-N-256":    {sqlEnterprisePlus, "256 vCPUs", false},
		"db-something-new-2":         {"", "db-something-new-2", false},
		"db-perf-optimized-N-":       {"", "db-perf-optimized-N-", false},
		"db-perf-optimized-C4D-lots": {"", "db-perf-optimized-C4D-lots", false},
	} {
		got, known := sqlTierOf(id)
		if got.edition != want.edition || got.words() != want.words || got.hyperdisk != want.hyperdisk || known != (want.edition != "") {
			t.Errorf("%s = %+v %q, known %v", id, got, got.words(), known)
		}
	}
}

// A size keeps the kind of machine the instance has, and takes another one
// of its disk when that kind has no such size.
func TestSQLTierForSize(t *testing.T) {
	for _, c := range []struct{ size, edition, like, want string }{
		{"4H16G", sqlEnterprise, "", "db-custom-4-16384"},
		{"4H16G", sqlEnterprise, "db-n1-standard-2", "db-custom-4-16384"},
		{"4H16G", sqlEnterprise, "db-custom-N4-2-8192", "db-custom-N4-4-16384"},
		{"2H16G", sqlEnterprise, "db-custom-N4-2-8192", "db-custom-N4-2-16384"},
		{"3H12G", sqlEnterprise, "db-custom-N4-2-8192", "an even number of vCPUs up to 80"},
		{"4H4G", sqlEnterprise, "db-custom-N4-2-8192", "2 to 8GB of memory for each vCPU"},
		{"2H16G", sqlEnterprise, "db-custom-2-8192", "0.9 to 6.5GB"},
		// A size there is no tier of names the nearest one there is.
		{"2H16G", sqlEnterprise, "db-custom-2-8192", "and 3.75GB or more; the nearest size with 2 vCPUs is 2H13G"},
		{"6H5G", sqlEnterprise, "", "the nearest size with 6 vCPUs is 6H5.5G"},
		{"6H5.4G", sqlEnterprise, "", "the memory is a multiple of 0.25GB; the nearest size with 6 vCPUs is 6H5.5G"},
		{"1H1G", sqlEnterprise, "", "the nearest size with 1 vCPU is 1H3.75G"},
		{"4H4G", sqlEnterprise, "db-custom-N4-2-8192", "the nearest size with 4 vCPUs is 4H8G"},
		{"4H15.1G", sqlEnterprise, "db-custom-4-15360", "the nearest size with 4 vCPUs is 4H15G, which it has already"},
		{"4H15.1G", sqlEnterprise, "db-custom-2-7680", "the nearest size with 4 vCPUs is 4H15G"},
		// So does a number of vCPUs no tier has: the numbers next to it,
		// each with the memory nearest to the one asked for.
		{"3H12G", sqlEnterprise, "", "an even number of them up to 96; the nearest sizes are 2H12G and 4H12G"},
		{"3H12G", sqlEnterprise, "db-custom-N4-2-8192", "an even number of vCPUs up to 80; the nearest sizes are 2H12G and 4H12G"},
		{"3H30G", sqlEnterprise, "", "the nearest sizes are 2H13G and 4H26G"},
		{"3H12G", sqlEnterprise, "db-custom-2-12288", "the nearest sizes are 2H12G, which it has already, and 4H12G"},
		{"3H12G", sqlEnterprise, "db-custom-4-12288", "the nearest sizes are 2H12G and 4H12G, which it has already"},
		{"98H100G", sqlEnterprise, "", "the nearest size is 96H100G"},
		{"1H4G", sqlEnterprise, "db-custom-N4-2-8192", "the nearest size is 2H4G"},
		{"82H200G", sqlEnterprise, "db-custom-N4-2-8192", "the nearest size is 80H200G"},
		// A memory that is next to one a tier has is not rounded to it.
		{"4H15.24999G", sqlEnterprise, "db-custom-2-7680", "the memory is a multiple of 0.25GB; the nearest size with 4 vCPUs is 4H15.25G"},
		{"4H15.25G", sqlEnterprise, "db-custom-2-7680", "db-custom-4-15616"},
		{"4H16.00001G", sqlEnterprise, "db-custom-N4-2-8192", "the memory is a multiple of 0.25GB; the nearest size with 4 vCPUs is 4H16G"},
		{"8H64.00001G", sqlEnterprisePlus, "", "those are 2H16G, 4H32G"},
		{"8H64G", sqlEnterprisePlus, "", "db-perf-optimized-N-8"},
		{"8H256G", sqlEnterprisePlus, "db-perf-optimized-N-8", "db-memory-optimized-N-8"},
		{"8H64G", sqlEnterprisePlus, "db-memory-optimized-N-8", "db-perf-optimized-N-8"},
		{"8H64G", sqlEnterprisePlus, "db-c4a-highmem-4", "db-c4a-highmem-8"},
		{"8H63G", sqlEnterprisePlus, "db-perf-optimized-C4-4", "db-perf-optimized-C4D-8"},
		{"4H31G", sqlEnterprisePlus, "db-perf-optimized-C4D-8", "db-perf-optimized-C4D-4"},
		{"8H256G", sqlEnterprisePlus, "", "those are 2H16G, 4H32G"},
		{"4H16G", sqlEnterprisePlus, "db-memory-optimized-N-8", "those are 4H128G, 8H256G, 16H512G"},
	} {
		size, _, err := platform.ParseTypeShorthand(c.size)
		if err != nil {
			t.Fatal(err)
		}
		got, err := sqlTierForSize("<size>", size, c.edition, c.like)
		if err != nil {
			got = err.Error()
			if exitClass(err) != "usage" || !strings.Contains(got, "<size> "+c.size) {
				t.Errorf("%s of %q = %v", c.size, c.like, err)
			}
		}
		if got != c.want && !strings.Contains(got, c.want) {
			t.Errorf("%s of %q = %s", c.size, c.like, got)
		}
	}
}

// The size a message names as the nearest one is one: of any number of
// vCPUs and any memory, and as it is written it gives that tier.
func TestSQLNearestSize(t *testing.T) {
	for _, n4 := range []bool{false, true} {
		for cores := 1; cores <= 100; cores++ {
			for _, mib := range []int{1, 1024, 3840, 5000, 5530, cores * 921, cores * 1024, cores * 4000, cores * 6656, cores * 7000, cores * 8192, 1 << 20} {
				near, ok := sqlNearestMiB(cores, mib, n4)
				if !ok {
					if fault := sqlCustomFault(cores, mib, n4); !strings.Contains(fault, "vCPU") {
						t.Errorf("%d vCPUs, n4 %v: no nearest size, and the fault is %q", cores, n4, fault)
					}
					// The numbers of vCPUs next to it give sizes there are.
					next := sqlNearestCores(cores, n4)
					if len(next) == 0 {
						t.Errorf("%d vCPUs, n4 %v: no number of vCPUs next to it", cores, n4)
					}
					for _, c := range next {
						m, ok := sqlNearestMiB(c, mib, n4)
						if fault := sqlCustomFault(c, m, n4); !ok || fault != "" {
							t.Errorf("%d vCPUs, %dMiB, n4 %v: %d vCPUs next to it with %dMiB: %v %s", cores, mib, n4, c, m, ok, fault)
						}
					}
					continue
				}
				if fault := sqlCustomFault(cores, near, n4); fault != "" {
					t.Errorf("%d vCPUs, %dMiB, n4 %v: the nearest is %dMiB: %s", cores, mib, n4, near, fault)
				}
				if sqlCustomFault(cores, mib, n4) == "" && mib%256 == 0 && near != mib {
					t.Errorf("%d vCPUs, %dMiB, n4 %v: a size there is has %dMiB as the nearest", cores, mib, n4, near)
				}
				size, short, err := platform.ParseTypeShorthand(fmt.Sprintf("%dH%sG", cores, strconv.FormatFloat(float64(near)/1024, 'f', -1, 64)))
				if !short || err != nil || size.MemoryMiB() != near {
					t.Errorf("%d vCPUs, %dMiB: written as %q it is %dMiB (%v)", cores, near, size.Text, size.MemoryMiB(), err)
				}
			}
		}
	}
}

// A preview shows both sizes and says what the restart means; the change is
// one patch of the tier.
func TestSQLInstanceResize(t *testing.T) {
	h := sqlDiskHarness(t, app.Flags{})
	h.sqlOf("db-3").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "500"}, {Name: "wait_timeout", Value: "600"}}
	const warned = "warning: this restarts Cloud SQL instance db-3, to change it from 2 vCPUs, 7.5GB to 4 vCPUs, 16GB: its connections are closed, and Google says that the database is away for several minutes"
	if err := h.runDry("sql", "instance", "resize", "db-3", "4H16G"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-3/tier would_update db-custom-2-7680 (2 vCPUs, 7.5GB) -> db-custom-4-16384 (4 vCPUs, 16GB); restarts the instance"}) || len(h.sqlSent()) != 0 {
		t.Errorf("dry run = %q, sent %q", got, h.sqlSent())
	}
	// A script reads the same from the report.
	want := map[string]string{"from": "db-custom-2-7680", "to": "db-custom-4-16384", "restart": "true", "downtime": "several minutes",
		"replicas": "db-3-replica", "replicas_restart": "false", "flags_kept": "max_connections", "flags_values": "max_connections:500",
		"flags_default_by_memory": "innodb_buffer_pool_size,performance_schema"}
	if a := h.report().Changes[0].Attrs; !maps.Equal(a, want) {
		t.Errorf("attrs of the dry run = %v", a)
	}
	// What its read replica keeps is said before the question, not after.
	const replica = "note: its read replica db-3-replica keeps the size it has; to change that one too, in a restart of its own: polyctl gcp sql instance resize db-3-replica db-custom-4-16384"
	for _, want := range []string{warned, replica, "note: this database flag holds memory or goes by it, was set by hand and keeps its value with the new memory: max_connections=500 (`polyctl gcp sql flag set db-3 <name>=<value>` changes it); another flag set by hand stays as it is too, and is not named here\n"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("dry run lacks %q:\n%s", want, h.stderr.String())
		}
	}
	if err := h.run("sql", "instance", "resize", "db-3", "4H16G"); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.sqlSent()) != 0 {
		t.Fatalf("without --yes = %v, sent %q", err, h.sqlSent())
	}
	h.gce.state().opPolls = 2
	if err := h.run("sql", "instance", "resize", "db-3", "4H16G", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-3 {"settings":{"tier":"db-custom-4-16384"}}`}) {
		t.Errorf("sent %q", got)
	}
	if out := h.stderr.String(); !strings.Contains(out, warned) || !strings.Contains(out, replica) ||
		!strings.Contains(out, "to go back to 2 vCPUs, 7.5GB, with a restart like this one: polyctl gcp sql instance resize db-3 db-custom-2-7680") {
		t.Errorf("stderr: %s", out)
	}
	if a := h.report().Changes[0].Attrs; !maps.Equal(a, want) {
		t.Errorf("attrs of the change = %v", a)
	}
	// The size it has now, by its size or its name, changes nothing.
	for _, size := range []string{"4H16G", "db-custom-4-16384"} {
		if err := h.run("sql", "instance", "resize", "db-3", size); err != nil {
			t.Fatal(err)
		}
		if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-3/tier unchanged db-custom-4-16384 (4 vCPUs, 16GB)"}) || len(h.sqlSent()) != 1 ||
			!maps.Equal(h.report().Changes[0].Attrs, map[string]string{"from": "db-custom-4-16384", "to": "db-custom-4-16384", "flags_kept": "max_connections", "flags_values": "max_connections:500"}) {
			t.Errorf("%s again = %q, sent %q", size, got, h.sqlSent())
		}
	}
	if err := h.run("sql", "instance", "resize", "db-3", "2H8G", "--yes", "--no-wait"); err != nil {
		t.Fatal(err)
	}
	if out := h.stderr.String(); !strings.Contains(out, "`polyctl gcp sql operation list db-3` shows how it goes") {
		t.Errorf("stderr: %s", out)
	}
	// The report says that it is only requested, and names the operation.
	if c := h.report().Changes[0]; c.Action != platform.UpdateRequested || !strings.HasPrefix(c.Attrs["operation"], "op-") || c.Attrs["from"] != "db-custom-4-16384" || c.Attrs["to"] != "db-custom-2-8192" {
		t.Errorf("a change that was not waited for = %s %v", c.Action, c.Attrs)
	}
	if err := h.run("sql", "operation", "list", "db-3", "--limit", "1"); err != nil || !strings.Contains(h.stdout.String(), `"type": "UPDATE"`) {
		t.Errorf("operation list = %v\n%s", err, h.stdout.String())
	}
	h.gce.state().opError = "no capacity"
	if err := h.run("sql", "instance", "resize", "db-3", "8H32G", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), "no capacity") {
		t.Errorf("a failed change = %v", err)
	}
}

func TestSQLInstanceResizeRefusals(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-ms", DatabaseVersion: "SQLSERVER_2022_WEB", Settings: &sqladmin.Settings{Edition: sqlEnterprise, Tier: "db-custom-2-7680", DataDiskType: sqlSSD}})
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-plus", Settings: &sqladmin.Settings{Edition: sqlEnterprisePlus, Tier: "db-perf-optimized-N-4", DataDiskType: sqlSSD}})
	for _, c := range []struct {
		args        []string
		class, want string
	}{
		{[]string{"db-1"}, "usage", "<size> is required: the new size, such as 4H16G, or the name of a tier; with --dry-run a size is held against the instance and its database flags, and nothing is changed"},
		{[]string{"db-1", "big"}, "usage", `<size> "big" is neither a size such as 4H16G nor the name of a tier`},
		{[]string{"nope", "big"}, "usage", "neither a size"},
		{[]string{"nope", "4H16G"}, "notfound", "nope"},
		{[]string{"db-1", "3H12G"}, "usage", "<size> 3H12G: the Enterprise edition has 1 vCPU, or an even number"},
		// A size beside the one the instance has is not read as that one.
		{[]string{"db-1", "2H7.5001G"}, "usage", "<size> 2H7.5001G: the memory is a multiple of 0.25GB; the nearest size with 2 vCPUs is 2H7.5G, which it has already"},
		{[]string{"db-1", "2H7.49999G"}, "usage", "<size> 2H7.49999G: the memory is a multiple of 0.25GB; the nearest size with 2 vCPUs is 2H7.5G, which it has already"},
		{[]string{"db-1", "db-perf-optimized-N-4"}, "usage", "is of the Enterprise Plus edition, and Cloud SQL instance db-1 has the Enterprise edition: a new size keeps the edition"},
		{[]string{"db-plus", "4H16G"}, "usage", "is not a size of the Enterprise Plus edition: those are 2H16G, 4H32G"},
		{[]string{"db-plus", "db-perf-optimized-C4-4"}, "usage", "has no disks of the type ssd, which Cloud SQL instance db-plus has"},
		{[]string{"db-1", "db-custom-N4-4-16384"}, "usage", "moves the data to another type of disk, which this command does not do"},
		{[]string{"db-ms", "db-g1-small"}, "usage", "tier db-g1-small: it does not run SQL Server"},
		{[]string{"db-ms", "48H96G"}, "usage", "tier db-custom-48-98304: SQL Server Web has up to 32 vCPUs"},
		{[]string{"db-1", "db-custom-3-12288"}, "usage", "tier db-custom-3-12288: the Enterprise edition has 1 vCPU, or an even number of them up to 96; the nearest tiers are db-custom-2-12288 and db-custom-4-12288"},
		{[]string{"db-1", "db-custom-98-12288"}, "usage", "tier db-custom-98-12288: the Enterprise edition has 1 vCPU, or an even number of them up to 96; the nearest tier is db-custom-96-88576"},
		{[]string{"db-1", "db-custom-4-16000"}, "usage", "tier db-custom-4-16000: the memory is a multiple of 0.25GB; the nearest tier with 4 vCPUs is db-custom-4-16128"},
		// A name that is not one of a tier: a custom one written wrongly,
		// and one of a fixed size Cloud SQL does not list.
		{[]string{"db-1", "db-custom-4-16384x"}, "usage", `<size> "db-custom-4-16384x": a custom tier is named db-custom-<vCPUs>-<MB of memory>`},
		// A number with a zero before it is another name, not the same tier.
		{[]string{"db-1", "db-custom-02-7680"}, "usage", `<size> "db-custom-02-7680": a custom tier is named db-custom-<vCPUs>-<MB of memory>`},
		{[]string{"db-1", "db-custom-four"}, "usage", "a custom tier is named"},
		{[]string{"db-plus", "db-perf-optimized-N-6"}, "usage", "Cloud SQL has no tier called db-perf-optimized-N-6, did you mean db-perf-optimized-N-"},
		{[]string{"db-1", "db-nothing-like-it-12"}, "usage", "Cloud SQL has no tier called db-nothing-like-it-12; a size such as 4H16G names one"},
	} {
		if err := h.run(append(append([]string{"sql", "instance", "resize"}, c.args...), "--yes")...); exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q = %s %v", c.args, exitClass(err), err)
		}
	}
	if sent := h.sqlSent(); len(sent) != 0 {
		t.Errorf("sent %q", sent)
	}
	// The tiers a message names for one there is not are ones there are.
	for _, tier := range []string{"db-custom-2-12288", "db-custom-4-12288", "db-custom-96-88576", "db-custom-4-16128"} {
		if err := h.runDry("sql", "instance", "resize", "db-1", tier); err != nil {
			t.Errorf("the tier %s that a message names = %v", tier, err)
		}
	}
	// A dry run refuses such a name too: it reads the list.
	if err := h.runDry("sql", "instance", "resize", "db-1", "db-nothing-like-it-12"); exitClass(err) != "usage" {
		t.Errorf("dry run of a tier there is none of = %v", err)
	}
	// A tier polyctl does not know, and Cloud SQL lists, is taken.
	const taken = "sql-instance/db-1/tier updated db-custom-2-7680 (2 vCPUs, 7.5GB) -> db-new-4; restarts the instance"
	if err := h.run("sql", "instance", "resize", "db-1", "db-new-4", "--yes"); err != nil {
		t.Fatal(err)
	}
	if got := rows(h.report()); !slices.Equal(got, []string{taken}) {
		t.Errorf("report = %q", got)
	}
	// When the list cannot be read, Cloud SQL is left to say whether
	// there is such a tier.
	h.sqlOf("db-1").Settings.Tier = "db-custom-2-7680"
	h.gce.state().noTiers = true
	if err := h.run("sql", "instance", "resize", "db-1", "db-nothing-like-it-12", "--yes"); err != nil {
		t.Errorf("without the list = %v", err)
	}
}

// For how long the database is away depends on the server, on the edition
// and on what the instance is.
func TestSQLResizeDowntime(t *testing.T) {
	of := func(version, edition, kind string, binlog bool, flags ...string) string {
		l := &locatedSQL{c: &client{}, inst: &sqladmin.DatabaseInstance{Name: "db-1", DatabaseVersion: version, InstanceType: kind, ReplicaNames: []string{"db-1-replica"},
			Settings: &sqladmin.Settings{Edition: edition, BackupConfiguration: &sqladmin.BackupConfiguration{BinaryLogEnabled: binlog}}}}
		for _, f := range flags {
			name, value, _ := strings.Cut(f, "=")
			l.inst.Settings.DatabaseFlags = append(l.inst.Settings.DatabaseFlags, &sqladmin.DatabaseFlags{Name: name, Value: value})
		}
		return l.resizeDowntime()
	}
	const primary = "CLOUD_SQL_INSTANCE"
	for _, c := range []struct{ got, want string }{
		{of("MYSQL_8_4", sqlEnterprise, primary, true), "several minutes"},
		{of("MYSQL_8_4", sqlEnterprisePlus, primary, true), "less than a second"},
		{of("MYSQL_8_4", sqlEnterprisePlus, primary, false), "several minutes"},
		{of("MYSQL_8_4", sqlEnterprisePlus, sqlReplica, true), "several minutes"},
		{of("POSTGRES_17", sqlEnterprise, primary, false), "less than a minute"},
		{of("POSTGRES_17", sqlEnterprisePlus, primary, false), "less than a second"},
		{of("POSTGRES_17", sqlEnterprisePlus, sqlReplica, false), "less than a minute"},
		{of("SQLSERVER_2022_WEB", sqlEnterprisePlus, primary, false), "less than a minute"},
		{of("MYSQL_8_4", sqlEnterprisePlus, primary, true, "sync_binlog=0"), "several minutes"},
		{of("MYSQL_8_4", sqlEnterprisePlus, primary, true, "sync_binlog=1", "max_connections=500"), "less than a second"},
		{of("POSTGRES_17", sqlEnterprisePlus, primary, false, "max_wal_senders=1"), "less than a minute"},
		{of("POSTGRES_17", sqlEnterprisePlus, primary, false, "max_wal_senders=10"), "less than a second"},
		{of("POSTGRES_17", sqlEnterprisePlus, sqlReadPool, false), "less than a second"},
	} {
		if !strings.HasPrefix(c.got, c.want) {
			t.Errorf("%q, want %q", c.got, c.want)
		}
	}
}

// The size the instance has already is held against its flags too: a
// script that asks for it reads what is outside from the report.
func TestSQLInstanceResizeSameSizeOverMemory(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "5368709120"}, {Name: "tmp_table_size", Value: "8053063680"}}
	if err := h.runDry("sql", "instance", "resize", "db-1", "2H7.5G"); err != nil {
		t.Fatal(err)
	}
	c := h.report().Changes[0]
	// The row has the values and what each is held against, as flag list
	// has it for the flag: memory_warned_above there.
	if a := c.Attrs; a["flags_values"] != "innodb_buffer_pool_size:5368709120,tmp_table_size:8053063680" ||
		a["flags_memory_warned_above"] != "innodb_buffer_pool_size:4429185034,tmp_table_size:8053063679" || a["flags_memory_warned_below"] != "" {
		t.Errorf("attrs = %v", a)
	}
	for _, want := range []string{
		"warning: innodb_buffer_pool_size=5368709120B (5GB) is above the 3.9GB that Google documents as the most for it with the 7.5GB of memory of the instance (about 52%); db-1 has that size already\n",
		"warning: tmp_table_size=8053063680B (7.5GB) is as much as the 7.5GB of memory of the instance; db-1 has that size already\n"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, h.stderr.String())
		}
	}
	if c.Action != platform.Unchanged || c.Attrs["flags_over_memory"] != "innodb_buffer_pool_size,tmp_table_size" || c.Attrs["flags_under_memory"] != "" {
		t.Errorf("change = %+v", c)
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = nil
	if err := h.runDry("sql", "instance", "resize", "db-1", "2H7.5G"); err != nil || len(h.report().Changes[0].Attrs) != 2 || strings.Contains(h.stderr.String(), "warning") {
		t.Errorf("no flags = %v, %+v\n%s", err, h.report().Changes, h.stderr.String())
	}
}

// A flag set by hand that asks for more memory than the new size has, or
// for something outside what Google documents for that much, is warned of,
// and a script reads it from the report.
func TestSQLInstanceResizeOverMemory(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	const hint = "; `polyctl gcp sql flag set db-1 <name>=<value>` changes a flag, `polyctl gcp sql flag remove db-1 <name>` gives it the default of Cloud SQL again"
	attrs := func(args ...string) map[string]string {
		t.Helper()
		if err := h.runDry(append([]string{"sql", "instance", "resize"}, args...)...); err != nil {
			t.Fatal(err)
		}
		return h.report().Changes[0].Attrs
	}
	// A flag that neither holds memory nor goes by it stays as well, and
	// is none the size is held against: the note says that it names the
	// others alone, and flags_kept has those.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "tmp_table_size", Value: "5368709120"}, {Name: "max_connections", Value: "500"}, {Name: "sql_mode", Value: "ANSI"}}
	a := attrs("db-1", "2H4G")
	const warned = "warning: this database flag asks for more than the 4GB of memory the instance gets: tmp_table_size=5368709120B (5GB)" + hint
	const kept = "note: these database flags hold memory or go by it, were set by hand and keep their values with the new memory: tmp_table_size=5368709120B (5GB), max_connections=500 (`polyctl gcp sql flag set db-1 <name>=<value>` changes them); another flag set by hand stays as it is too, and is not named here\n"
	if !strings.Contains(h.stderr.String(), warned) || a["flags_over_memory"] != "tmp_table_size" || a["flags_kept"] != "tmp_table_size,max_connections" || a["flags_under_memory"] != "" ||
		!strings.Contains(h.stderr.String(), kept) {
		t.Errorf("attrs = %v\n%s", a, h.stderr.String())
	}
	// With none of them set, nothing is said of flags that are kept.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "sql_mode", Value: "ANSI"}}
	if a = attrs("db-1", "2H4G"); a["flags_kept"] != "" || a["flags_values"] != "" || strings.Contains(h.stderr.String(), "set by hand") {
		t.Errorf("a flag that holds no memory alone: attrs %v\n%s", a, h.stderr.String())
	}
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "tmp_table_size", Value: "5368709120"}, {Name: "max_connections", Value: "500"}}
	// The same flag fits a larger size, and PostgreSQL counts in pages.
	if a = attrs("db-1", "4H16G"); strings.Contains(h.stderr.String(), "warning: this database flag") || a["flags_over_memory"] != "" {
		t.Errorf("a larger size = %v\n%s", a, h.stderr.String())
	}
	// A block of memory a statement gets is held against the memory too, and
	// the most a packet may be long is not.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "query_prealloc_size", Value: "10737418240"}, {Name: "max_allowed_packet", Value: "1073741824"}}
	if a = attrs("db-1", "2H8G"); !strings.Contains(h.stderr.String(), "more than the 8GB of memory the instance gets: query_prealloc_size=10737418240B (10GB)") ||
		a["flags_over_memory"] != "query_prealloc_size" || a["flags_kept"] != "query_prealloc_size" {
		t.Errorf("a block of memory = %v\n%s", a, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "effective_cache_size", Value: "786432"}, {Name: "work_mem", Value: "9437184"}}
	a = attrs("db-2", "2H8G")
	for _, want := range []string{"warning: this database flag asks for more than the 8GB of memory the instance gets: work_mem=9437184KB (9GB)\n",
		"warning: effective_cache_size=786432 x 8KB (6144MB) is above the 5734MB that Google documents as the most for it with the 8GB of memory the instance gets (70%): Cloud SQL may refuse the new size; `polyctl gcp sql flag set db-2 <name>=<value>`"} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
		}
	}
	if a["flags_over_memory"] != "effective_cache_size,work_mem" {
		t.Errorf("attrs = %v", a)
	}
	// All of the memory the instance gets leaves none of it either: the
	// warning says which of the two it is, or that it is the one for some
	// flags and the other for the rest.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "work_mem", Value: "8388608"}}
	if a = attrs("db-2", "2H8G"); !strings.Contains(h.stderr.String(), "warning: this database flag asks for as much as the 8GB of memory the instance gets: work_mem=8388608KB (8GB); `polyctl") || a["flags_over_memory"] != "work_mem" {
		t.Errorf("all of the memory = %v\n%s", a, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = append(h.sqlOf("db-2").Settings.DatabaseFlags, &sqladmin.DatabaseFlags{Name: "maintenance_work_mem", Value: "9437184"})
	if a = attrs("db-2", "2H8G"); !strings.Contains(h.stderr.String(), "warning: these database flags ask for as much as the 8GB of memory the instance gets, or more: work_mem=8388608KB (8GB), maintenance_work_mem=9437184KB (9GB); `polyctl") ||
		a["flags_over_memory"] != "work_mem,maintenance_work_mem" {
		t.Errorf("all of the memory and more = %v\n%s", a, h.stderr.String())
	}
	if a = attrs("db-2", "4H16G"); strings.Contains(h.stderr.String(), "of memory the instance gets") || a["flags_over_memory"] != "" {
		t.Errorf("a larger size = %v\n%s", a, h.stderr.String())
	}
	// Every flag that holds memory is held against it, the buffers of a
	// session and of the autovacuum among them.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "temp_buffers", Value: "1179648"}, {Name: "autovacuum_work_mem", Value: "9437184"},
		{Name: "logical_decoding_work_mem", Value: "9437184"}, {Name: "maintenance_work_mem", Value: "9437184"}}
	if a = attrs("db-2", "2H8G"); a["flags_over_memory"] != "temp_buffers,autovacuum_work_mem,logical_decoding_work_mem,maintenance_work_mem" || a["flags_kept"] != a["flags_over_memory"] {
		t.Errorf("attrs = %v", a)
	}
	// The write-ahead log buffers have 5% of the memory at most.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "wal_buffers", Value: "65536"}}
	if a = attrs("db-2", "2H8G"); a["flags_over_memory"] != "wal_buffers" ||
		!strings.Contains(h.stderr.String(), "warning: wal_buffers=65536 x 8KB (512MB) is above the 409MB that Google documents as the most for it with the 8GB of memory the instance gets (5%): Cloud SQL may refuse the new size; `polyctl") {
		t.Errorf("wal_buffers = %v\n%s", a, h.stderr.String())
	}
	// The buffer pool of MySQL has a share that Google gives about, and one
	// that grows with the memory: 2GB are too much of 5GB and too little of
	// 16GB.
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "2147483648"}}
	a = attrs("db-1", "2H5G")
	if want := "warning: innodb_buffer_pool_size=2147483648B (2GB) is above the 1.7GB that Google documents as the most for it with the 5GB of memory the instance gets (about 34%): Cloud SQL may refuse the new size" + hint; !strings.Contains(h.stderr.String(), want) || a["flags_over_memory"] != "innodb_buffer_pool_size" {
		t.Errorf("above its share = %v\n%s", a, h.stderr.String())
	}
	a = attrs("db-1", "4H16G")
	if want := "warning: innodb_buffer_pool_size=2147483648B (2GB) is below the 3.2GB that Google documents as the least for it with the 16GB of memory the instance gets (about 20%): Cloud SQL may refuse the new size" + hint; !strings.Contains(h.stderr.String(), want) || a["flags_under_memory"] != "innodb_buffer_pool_size" || a["flags_over_memory"] != "" {
		t.Errorf("below its share = %v\n%s", a, h.stderr.String())
	}
	if a = attrs("db-1", "2H8G"); strings.Contains(h.stderr.String(), "Google documents as") || a["flags_over_memory"] != "" || a["flags_under_memory"] != "" {
		t.Errorf("within its share = %v\n%s", a, h.stderr.String())
	}
}

// The buffer pool of MySQL, the shared buffers and the effective cache size
// of PostgreSQL get a share of the memory from Cloud SQL, and no more: a
// size that is no larger than the flag is refused until the flag is
// changed, in a dry run and with --yes alike.
func TestSQLInstanceResizeRefusedForMemory(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "innodb_buffer_pool_size", Value: "5368709120"}}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "1310720"}}
	sent := len(h.sqlSent())
	refused := func(dry bool, args []string, want ...string) {
		t.Helper()
		run := h.run
		if dry {
			run = h.runDry
		}
		err := run(append([]string{"sql", "instance", "resize"}, args...)...)
		if exitClass(err) != "usage" || len(h.sqlSent()) != sent {
			t.Fatalf("%q = %v, sent %q", args, err, h.sqlSent()[sent:])
		}
		for _, want := range want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q lacks %q: %v", args, want, err)
			}
		}
	}
	// What to do first has what Google documents for the memory it would
	// get, as amounts to type.
	refused(false, []string{"db-1", "2H4G", "--yes"}, "<size>: innodb_buffer_pool_size is set to 5368709120B (5GB) on Cloud SQL instance db-1, more than the 4GB of memory it would get",
		"`polyctl gcp sql flag set db-1 innodb_buffer_pool_size=<value>` (Google documents about 0.8GB to 1.3GB for it with that memory; with the 7.5GB it has now, about 1.5GB or more), or give it its default again, with `polyctl gcp sql flag remove db-1 innodb_buffer_pool_size`")
	// Where Google gives the share as about, the change of the flag warns
	// from further down than the least that is named: the message has an
	// amount below which it does, and what it says of it holds.
	refused(true, []string{"db-1", "2H3.75G"},
		"(Google documents about 0.8GB to 1.2GB for it with that memory; with the 7.5GB it has now, about 1.5GB or more: the change of the flag warns about a value below 1.27GB)")
	for value, warned := range map[string]bool{"1200MB": true, "1300MB": true, "1306MB": false, "1.5GB": false} {
		if err := h.runDry("sql", "flag", "set", "db-1", "innodb_buffer_pool_size="+value); err != nil || strings.Contains(h.stderr.String(), "is below the") != warned {
			t.Errorf("innodb_buffer_pool_size=%s with 7.5GB: warned %v, want %v: %v\n%s", value, !warned, warned, err, h.stderr.String())
		}
	}
	// A flag that takes no restart is changed without one.
	if err := h.run("sql", "instance", "resize", "db-1", "2H4G", "--yes"); strings.Contains(err.Error(), "restarts the instance too") {
		t.Errorf("a flag that takes no restart: %v", err)
	}
	// A buffer pool of the size of the whole memory is no share of it.
	refused(true, []string{"db-1", "2H5G"}, "innodb_buffer_pool_size is set to 5368709120B (5GB) on Cloud SQL instance db-1, as much as the 5GB of memory it would get, and Cloud SQL allows this flag a share of the memory only")
	// A flag that takes a restart is changed with one of its own, before
	// that of the new size: the message says so, unless it is stopped.
	const twice = "; that restarts the instance too, before the new size does"
	refused(true, []string{"db-2", "2H8G"}, "shared_buffers is set to 1310720 x 8KB (10GB) on Cloud SQL instance db-2, more than the 8GB of memory it would get",
		"`polyctl gcp sql flag set db-2 shared_buffers=<value>` (Google documents 820MB to 4915MB for it with that memory; with the 15GB it has now, 1.5GB or more), or give it its default again, with `polyctl gcp sql flag remove db-2 shared_buffers`"+twice)
	// A flag the size is warned about, once the one in its way is changed,
	// is named with it: 9GB of work memory are more than the 8GB.
	h.sqlOf("db-2").Settings.DatabaseFlags = append(h.sqlOf("db-2").Settings.DatabaseFlags, &sqladmin.DatabaseFlags{Name: "work_mem", Value: "9437184"})
	refused(true, []string{"db-2", "2H8G"}, "with `polyctl gcp sql flag remove db-2 shared_buffers`"+twice+"; after that, the new size still comes with a warning about work_mem=9437184KB (9GB)")
	h.sqlOf("db-2").Settings.DatabaseFlags = h.sqlOf("db-2").Settings.DatabaseFlags[1:]
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || !strings.Contains(h.stderr.String(), "warning: this database flag asks for more than the 8GB of memory the instance gets: work_mem=9437184KB (9GB)") {
		t.Errorf("without the flag in the way = %v\n%s", err, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "1310720"}}
	// The flag is changed while the instance has the memory of now: when
	// all that Google documents for the new memory is below its least for
	// that, the change of the flag warns, which the message says.
	refused(true, []string{"db-2", "db-g1-small"}, "(Google documents 175MB to 1044MB for it with that memory; with the 15GB it has now, 1.5GB or more: the change of the flag warns about a value below that)")
	if err := h.runDry("sql", "flag", "set", "db-2", "shared_buffers=1044MB"); err != nil || !strings.Contains(h.stderr.String(), "is below the 1536MB that Google documents as the least for it with the 15GB of memory of the instance") {
		t.Errorf("the most for the new memory, set with the memory of now = %v\n%s", err, h.stderr.String())
	}
	if err := h.runDry("sql", "flag", "set", "db-2", "shared_buffers=1.5GB"); err != nil || strings.Contains(h.stderr.String(), "Google documents") {
		t.Errorf("the least for the memory of now = %v\n%s", err, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = sqlStopped
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); exitClass(err) != "usage" || strings.Contains(err.Error(), "restarts") {
		t.Errorf("stopped = %v", err)
	}
	h.sqlOf("db-2").Settings.ActivationPolicy = ""
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "effective_cache_size", Value: "1310720"}}
	refused(true, []string{"db-2", "2H8G"}, "effective_cache_size is set to 1310720 x 8KB (10GB) on Cloud SQL instance db-2, more than the 8GB of memory it would get",
		"(Google documents 820MB to 5734MB for it with that memory; with the 15GB it has now, 1.5GB or more)")
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); strings.Contains(err.Error(), "restarts") {
		t.Errorf("a flag that takes no restart: %v", err)
	}
	// Several flags that rule a size out are named at once, with one
	// command that takes them all off.
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "1048576"}, {Name: "effective_cache_size", Value: "1179648"}, {Name: "work_mem", Value: "4096"}}
	refused(true, []string{"db-2", "2H8G"}, "<size>: shared_buffers=1048576 x 8KB (8GB) and effective_cache_size=1179648 x 8KB (9GB) are set on Cloud SQL instance db-2, each to as much as the 8GB of memory it would get or more",
		"`polyctl gcp sql flag set db-2 <name>=<value>` (Google documents 820MB to 4915MB for shared_buffers and 820MB to 5734MB for effective_cache_size with that memory; with the 15GB it has now, 1.5GB or more for each)",
		"`polyctl gcp sql flag remove db-2 shared_buffers effective_cache_size`"+twice)
	// Cloud SQL takes the buffer pool on instances with 3,840MiB or more.
	refused(true, []string{"db-1", "db-g1-small"}, "<size>: innodb_buffer_pool_size is set on Cloud SQL instance db-1, and Cloud SQL takes this flag on instances with 3.75GB of memory or more only, not with the 1.7GB it would get: give the flag its default again first, with `polyctl gcp sql flag remove db-1 innodb_buffer_pool_size`")
	// With a larger size the flag is no obstacle.
	if err := h.runDry("sql", "instance", "resize", "db-1", "4H16G"); err != nil {
		t.Errorf("a larger size = %v", err)
	}
	// On a terminal the list says which sizes the flag rules out; one of
	// them chosen all the same says what to do first, and the list comes
	// again. A size that is typed is asked for again.
	p := h.interactive("db-custom-1-3840", "db-custom-4-16384")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "resize", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	labels := prompttest.Labels(p.Asked[0].Options)
	if !strings.Contains(labels, "db-custom-1-3840  needs a flag changed") || !strings.Contains(labels, "db-g1-small  needs a flag changed") ||
		strings.Contains(labels, "db-custom-4-16384  needs") || len(p.Asked) != 2 {
		t.Errorf("sizes offered: %s", labels)
	}
	// A size the change only warns about is marked too: 5GB are more than
	// Google documents for 8GB of memory, and go with 16GB.
	if !strings.Contains(labels, "db-custom-2-8192  warns about a flag") || strings.Contains(labels, "db-custom-4-16384  warns") {
		t.Errorf("sizes offered: %s", labels)
	}
	if want := `note: innodb_buffer_pool_size=5368709120B (5GB), set by hand on db-1, does not suit the memory of the sizes marked "warns about a flag": the change says how before it asks`; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	// The marks are short, for a narrow terminal: a note above the list
	// names the flag.
	if want := `note: innodb_buffer_pool_size=5368709120B (5GB), set by hand on db-1, rules out the sizes marked "needs a flag changed"; choose one of them to see what to do first`; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	if want := "innodb_buffer_pool_size is set to 5368709120B (5GB) on Cloud SQL instance db-1, more than the 3.75GB of memory it would get"; !strings.Contains(h.stderr.String(), want) || strings.Contains(h.stderr.String(), "<size>: innodb") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if got := h.sqlSent(); len(got) != sent+1 || !strings.Contains(got[sent], `"tier":"db-custom-4-16384"`) {
		t.Errorf("sent %q", got[sent:])
	}
	h.sqlOf("db-1").Settings.Tier = "db-custom-2-7680"
	p = h.interactive(prompttest.Label("Another size..."), "2H5G", "2H8G")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "resize", "db-1"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if got := h.sqlSent(); !strings.Contains(got[len(got)-1], `"tier":"db-custom-2-8192"`) {
		t.Errorf("sent %q", got[sent:])
	}
}

// A stopped instance is not restarted; when Cloud SQL refuses the change,
// the error says how to start it. The replicas of PostgreSQL take the
// connections of the primary over, and C4D has no data cache.
func TestSQLInstanceResizeNotes(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-1").Settings.ActivationPolicy = sqlStopped
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "PATCH" && strings.HasSuffix(r.path, "/db-1") {
			return &fakeErr{400, "invalidState", "The instance is not running."}
		}
		return nil
	}
	if err := h.run("sql", "instance", "resize", "db-1", "4H16G", "--yes"); err == nil || !strings.Contains(err.Error(), "`polyctl gcp sql instance start db-1` starts it") || strings.Contains(h.stderr.String(), "restarts") {
		t.Errorf("stopped = %v\n%s", err, h.stderr.String())
	}
	// It stays stopped, which a note and the report say.
	if err := h.runDry("sql", "instance", "resize", "db-1", "4H16G"); err != nil {
		t.Fatal(err)
	}
	if a := h.report().Changes[0].Attrs; a["stopped"] != "true" || a["restart"] != "false" || a["downtime"] != "" ||
		!strings.Contains(h.stderr.String(), "note: Cloud SQL instance db-1 is stopped and stays so; `polyctl gcp sql instance start db-1` starts it") {
		t.Errorf("stopped: attrs %v\n%s", a, h.stderr.String())
	}
	// The size it has already says that it is stopped too.
	if err := h.runDry("sql", "instance", "resize", "db-1", "2H7.5G"); err != nil || h.report().Changes[0].Action != platform.Unchanged || h.report().Changes[0].Attrs["stopped"] != "true" {
		t.Errorf("stopped, the size it has: %v, %v", err, h.report().Changes[0])
	}
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil {
		t.Fatal(err)
	}
	const mayRestart = "note: its read replica db-2-replica may restart too: the default of max_connections, which is not set here, goes by the most memory among a read replica and its primaries, and the replica takes a new one over when that changes\n"
	if out := h.stderr.String(); !strings.Contains(out, mayRestart) || !strings.Contains(out, "away for less than a minute") {
		t.Errorf("stderr: %s", out)
	}
	// A replica that cannot be read gets the command that gives it the
	// same size; one that can, what stands in its way.
	const replica = "note: its read replica db-2-replica "
	const same = "polyctl gcp sql instance resize db-2-replica db-custom-2-8192\n"
	if want := replica + "keeps the size it has; to change that one too, in a restart of its own: " + same; !strings.Contains(h.stderr.String(), want) {
		t.Errorf("stderr lacks %q: %s", want, h.stderr.String())
	}
	// The report has what each note says of its replica.
	if a := h.report().Changes[0].Attrs; a["replicas_unread"] != "db-2-replica" || a["replicas_same_size"] != "" || a["replicas_blocked"] != "" {
		t.Errorf("a replica that cannot be read: attrs %v", a)
	}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{Tier: "db-custom-4-15360"}})
	for _, c := range []struct {
		tier  string
		flags []*sqladmin.DatabaseFlags
		want  string
		// same, by and warned are what the report has of the replica.
		same, by, warned string
	}{
		{"db-custom-4-15360", nil, replica + "keeps the size it has; to change that one too, in a restart of its own: " + same, "", "", ""},
		{"db-custom-2-8192", nil, replica + "has that size already\n", "db-2-replica", "", ""},
		{"db-custom-4-15360", []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "1310720"}},
			replica + "keeps the size it has; to change that one too, in a restart of its own, once its database flag shared_buffers=1310720 x 8KB (10GB) is changed or removed: " + same, "", "db-2-replica:shared_buffers", ""},
		{"db-custom-4-15360", []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "1310720"}, {Name: "effective_cache_size", Value: "1310720"}, {Name: "work_mem", Value: "4096"}},
			replica + "keeps the size it has; to change that one too, in a restart of its own, once its database flags shared_buffers=1310720 x 8KB (10GB) and effective_cache_size=1310720 x 8KB (10GB) are changed or removed: " + same,
			"", "db-2-replica:shared_buffers+effective_cache_size", ""},
		// The command it names warns about a flag of the replica: 6GB are
		// more than Google documents for 8GB, and 16GB of work memory more
		// than it has. The flags in the way come first, and those it
		// warns about once they are out of the way are named with them.
		{"db-custom-4-15360", []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "786432"}, {Name: "work_mem", Value: "16777216"}, {Name: "max_connections", Value: "300"}},
			replica + "keeps the size it has; to change that one too, in a restart of its own, with a warning about its database flags shared_buffers=786432 x 8KB (6GB) and work_mem=16777216KB (16GB): " + same,
			"", "", "db-2-replica:shared_buffers+work_mem"},
		{"db-custom-4-15360", []*sqladmin.DatabaseFlags{{Name: "shared_buffers", Value: "786432"}, {Name: "effective_cache_size", Value: "1310720"}},
			replica + "keeps the size it has; to change that one too, in a restart of its own, once its database flag effective_cache_size=1310720 x 8KB (10GB) is changed or removed, " +
				"and then with a warning about its database flag shared_buffers=786432 x 8KB (6GB): " + same,
			"", "db-2-replica:effective_cache_size", "db-2-replica:shared_buffers"},
	} {
		h.sqlOf("db-2-replica").Settings.Tier, h.sqlOf("db-2-replica").Settings.DatabaseFlags = c.tier, c.flags
		if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || !strings.Contains(h.stderr.String(), c.want) {
			t.Errorf("replica with %s and %d flags = %v, stderr lacks %q: %s", c.tier, len(c.flags), err, c.want, h.stderr.String())
		}
		blocked := ""
		if c.by != "" {
			blocked = "db-2-replica"
		}
		if a := h.report().Changes[0].Attrs; a["replicas_same_size"] != c.same || a["replicas_blocked"] != blocked || a["replicas_blocked_by"] != c.by || a["replicas_warned"] != c.warned || a["replicas_unread"] != "" {
			t.Errorf("replica with %s and %d flags: attrs %v", c.tier, len(c.flags), a)
		}
		// The command of the note does what the note says of it: with a
		// flag in the way it is refused, and warns once that one is gone.
		if c.warned != "" && c.by != "" {
			if err := h.runDry("sql", "instance", "resize", "db-2-replica", "db-custom-2-8192"); exitClass(err) != "usage" {
				t.Errorf("the command of the note, with a flag in the way = %v", err)
			}
			h.sqlOf("db-2-replica").Settings.DatabaseFlags = c.flags[:1]
			if err := h.runDry("sql", "instance", "resize", "db-2-replica", "db-custom-2-8192"); err != nil || !strings.Contains(h.stderr.String(), "warning: shared_buffers=786432 x 8KB") {
				t.Errorf("the command of the note, without the flag in the way = %v\n%s", err, h.stderr.String())
			}
			continue
		}
		if c.warned != "" {
			if err := h.runDry("sql", "instance", "resize", "db-2-replica", "db-custom-2-8192"); err != nil || strings.Count(h.stderr.String(), "warning: ") != 3 {
				t.Errorf("the command of the note = %v\n%s", err, h.stderr.String())
			}
		}
	}
	// A size the replica cannot have is not offered as a command.
	h.sqlOf("db-2-replica").Settings = &sqladmin.Settings{Tier: "db-perf-optimized-N-4", Edition: sqlEnterprisePlus}
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || strings.Contains(h.stderr.String(), same) ||
		!strings.Contains(h.stderr.String(), replica+"keeps the size it has, and cannot get this one: tier db-custom-2-8192 is of the Enterprise edition, and Cloud SQL instance db-2-replica has the Enterprise Plus edition") {
		t.Errorf("a replica of another edition = %v\n%s", err, h.stderr.String())
	}
	if a := h.report().Changes[0].Attrs; a["replicas_blocked"] != "db-2-replica" || a["replicas_blocked_by"] != "db-2-replica:tier" {
		t.Errorf("a replica of another edition: attrs %v", a)
	}
	// That replica has 32GB, more than its primary has before the change
	// or after it: the default of its max_connections goes by its own
	// memory, and it does not restart for a new one.
	const keeps = "note: its read replica db-2-replica does not restart for a new default of max_connections: that one goes by the most memory among a read replica and its primaries, which db-2-replica has itself, before the change and after it\n"
	if a := h.report().Changes[0].Attrs; a["replicas"] != "db-2-replica" || a["replicas_restart"] != "false" || a["replicas_own_memory"] != "db-2-replica" || a["replicas_may_restart"] != "" ||
		!strings.Contains(h.stderr.String(), keeps) || strings.Contains(h.stderr.String(), "may restart too") {
		t.Errorf("a larger replica: attrs %v\n%s", a, h.stderr.String())
	}
	// So it is for one with as much as the primary has before it gets less.
	h.sqlOf("db-2-replica").Settings = &sqladmin.Settings{Tier: "db-custom-4-15360"}
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || h.report().Changes[0].Attrs["replicas_own_memory"] != "db-2-replica" || !strings.Contains(h.stderr.String(), keeps) {
		t.Errorf("as much as the primary = %v %v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
	// A primary that gets more than the replica has, or has more before,
	// may give it a new default: a script reads which replicas.
	for _, c := range []struct{ replica, size string }{{"db-custom-4-15360", "8H32G"}, {"db-custom-2-8192", "2H8G"}, {"db-custom-2-7680", "2H8G"}} {
		h.sqlOf("db-2-replica").Settings = &sqladmin.Settings{Tier: c.replica}
		if err := h.runDry("sql", "instance", "resize", "db-2", c.size); err != nil {
			t.Fatal(err)
		}
		if a := h.report().Changes[0].Attrs; a["replicas"] != "db-2-replica" || a["replicas_restart"] != "possible" || a["replicas_may_restart"] != "db-2-replica" || a["replicas_own_memory"] != "" ||
			!strings.Contains(h.stderr.String(), mayRestart) || strings.Contains(h.stderr.String(), "does not restart") {
			t.Errorf("replica %s, primary to %s: attrs %v\n%s", c.replica, c.size, a, h.stderr.String())
		}
	}
	// A replica with a max_connections of its own may have to take a
	// higher one, however much memory it has.
	h.sqlOf("db-2-replica").Settings = &sqladmin.Settings{Tier: "db-custom-8-32768", DatabaseFlags: []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "300"}}}
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || h.report().Changes[0].Attrs["replicas_may_restart"] != "db-2-replica" {
		t.Errorf("a replica with a value of its own = %v %v", err, h.report().Changes[0].Attrs)
	}
	h.sqlOf("db-2-replica").Settings = &sqladmin.Settings{Tier: "db-custom-4-15360"}
	// With the same memory max_connections stays, and so do the replicas.
	if err := h.runDry("sql", "instance", "resize", "db-2", "8H15G"); err != nil || strings.Contains(h.stderr.String(), "may restart too") || h.report().Changes[0].Attrs["replicas_restart"] != "false" || h.report().Changes[0].Attrs["replicas_own_memory"] != "" {
		t.Errorf("more vCPUs alone = %v %v\n%s", err, h.report().Changes[0].Attrs, h.stderr.String())
	}
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "200"}}
	if err := h.runDry("sql", "instance", "resize", "db-2", "2H8G"); err != nil || strings.Contains(h.stderr.String(), "may restart too") {
		t.Errorf("with max_connections set = %v\n%s", err, h.stderr.String())
	}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-c4", Settings: &sqladmin.Settings{Edition: sqlEnterprisePlus, Tier: "db-perf-optimized-C4-4", DataDiskType: sqlHyperdisk,
		DataCacheConfig: &sqladmin.DataCacheConfig{DataCacheEnabled: true}}})
	if err := h.run("sql", "instance", "resize", "db-c4", "16H126G", "--yes"); err != nil {
		t.Fatal(err)
	}
	sent := h.sqlSent()
	if got := sent[len(sent)-1]; got != `PATCH instances/db-c4 {"settings":{"dataCacheConfig":{"dataCacheEnabled":false},"tier":"db-perf-optimized-C4D-16"}}` {
		t.Errorf("sent %s", got)
	}
	// The report has what the note says.
	// Going back to the size does not turn the cache on again: that is
	// said before the change, and with the command that goes back.
	if a := h.report().Changes[0].Attrs; a["data_cache_off"] != "true" ||
		!strings.Contains(h.stderr.String(), "note: the data cache of Cloud SQL instance db-c4 goes off: the C4D machines have none. A change back to db-perf-optimized-C4-4 does not turn it on again: gcloud or the console does\n") ||
		!strings.Contains(h.stderr.String(), "polyctl gcp sql instance resize db-c4 db-perf-optimized-C4-4\nnote: that leaves the data cache off, which gcloud or the console turns on again\n") {
		t.Errorf("attrs %v\n%s", a, h.stderr.String())
	}
}

// A terminal lists the sizes the instance can get, without the one it has.
func TestSQLInstanceResizeAsks(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	p := h.interactive(prompttest.Label("db-1"), prompttest.Label("Another size..."), "3H8G", "4H16G")
	h.rt.Stdin = strings.NewReader("y\n")
	if err := h.run("sql", "instance", "resize"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	q := p.Asked[1]
	if l := prompttest.Labels(q.Options); q.Title != "New size of db-1 (now 2 vCPUs, 7.5GB)" || !strings.Contains(l, "2 vCPUs, 8GB  Enterprise") || strings.Contains(l, "Enterprise Plus") {
		t.Errorf("asked %q: %s", q.Title, l)
	}
	// The list starts at the next size up, not at the smallest of all.
	if q.Default != "db-custom-2-8192" {
		t.Errorf("the list starts at %q", q.Default)
	}
	shared, _ := sqlTierOf("db-f1-micro")
	largest, _ := sqlTierOf("db-custom-96-368640")
	if a, b := sqlTierNextTo(shared, sqlTiersOffered), sqlTierNextTo(largest, []string{"db-f1-micro", "db-custom-2-8192"}); a != "db-g1-small" || b != "db-custom-2-8192" || sqlTierNextTo(largest, nil) != "" {
		t.Errorf("next to the smallest = %q, to the largest = %q", a, b)
	}
	if !strings.Contains(h.stderr.String(), "Restart Cloud SQL instance db-1 (gcp/lab, project proj, region us-central1) to change it from 2 vCPUs, 7.5GB to 4 vCPUs, 16GB?") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if got := h.sqlSent(); !slices.Equal(got, []string{`PATCH instances/db-1 {"settings":{"tier":"db-custom-4-16384"}}`}) {
		t.Errorf("sent %q", got)
	}
	// A no changes nothing and is no failure.
	h.interactive("db-custom-8-32768")
	h.rt.Stdin = strings.NewReader("n\n")
	if err := h.run("sql", "instance", "resize", "db-1"); exitClass(err) != "" && !strings.Contains(err.Error(), "Cloud SQL instance db-1 keeps its size") || len(h.sqlSent()) != 1 {
		t.Errorf("no = %v, sent %q", err, h.sqlSent())
	}
	// The sizes of another kind of machine.
	for tier, want := range map[string]string{"db-custom-N4-4-16384": "db-custom-N4-2-8192", "db-c4a-highmem-4": "db-c4a-highmem-2", "db-something-new": "db-f1-micro"} {
		l := &locatedSQL{c: &client{}, inst: &sqladmin.DatabaseInstance{Name: "db-1", DatabaseVersion: "MYSQL_8_4", Settings: &sqladmin.Settings{Tier: tier}}}
		if ids := l.resizeTiersOffered(); ids[0] != want || slices.Contains(ids, tier) {
			t.Errorf("sizes for %s: %q", tier, ids)
		}
	}
}

// A tier is shown with its size in brackets after it, in the reports and
// the messages: typed back so, it is that tier, where a new size is given
// and where an instance is made. Brackets that say another size are none.
func TestSQLTierShownCanBeTyped(t *testing.T) {
	// Every tier Cloud SQL lists, and custom ones: what is shown of each is
	// taken back as its name.
	ids := []string{"db-custom-4-15360", "db-custom-1-3840", "db-custom-N4-8-32768"}
	for _, listed := range sqlTierList() {
		ids = append(ids, listed.Tier)
	}
	withSize := 0
	for _, id := range ids {
		tier, _ := sqlTierOf(id)
		if got, err := sqlTierTyped("<size>", tier.String()); err != nil || got != id {
			t.Errorf("%q typed back = %q, %v", tier.String(), got, err)
		}
		if tier.String() != id {
			withSize++
		}
	}
	if withSize < 10 {
		t.Fatalf("%d tiers are shown with a size", withSize)
	}
	h := sqlHarness(t, app.Flags{})
	// db-1 has 2 vCPUs and 7.5GB: both ends of its report are typed back.
	if err := h.runDry("sql", "instance", "resize", "db-1", "8H32G"); err != nil {
		t.Fatal(err)
	}
	from, to, _ := strings.Cut(strings.TrimSuffix(h.report().Changes[0].Detail, "; restarts the instance"), " -> ")
	if from != "db-custom-2-7680 (2 vCPUs, 7.5GB)" || to != "db-custom-8-32768 (8 vCPUs, 32GB)" {
		t.Fatalf("detail = %q", h.report().Changes[0].Detail)
	}
	if err := h.runDry("sql", "instance", "resize", "db-1", to); err != nil || h.report().Changes[0].Attrs["to"] != "db-custom-8-32768" {
		t.Errorf("%q typed back = %v, %+v", to, err, h.report().Changes)
	}
	if err := h.runDry("sql", "instance", "resize", "db-1", from); err != nil || h.report().Changes[0].Action != "unchanged" {
		t.Errorf("%q typed back = %v, %+v", from, err, h.report().Changes)
	}
	// Brackets that say something else, and brackets after a size.
	for size, want := range map[string]string{
		"db-custom-8-32768 (4 vCPUs, 16GB)": `<size> "db-custom-8-32768 (4 vCPUs, 16GB)": tier db-custom-8-32768 has 8 vCPUs, 32GB, which is not what the brackets say; the name alone is the size`,
		"db-custom-8-32768 (8 vCPUs)":       "which is not what the brackets say",
		"8H32G (8 vCPUs, 32GB)":             `<size> "8H32G (8 vCPUs, 32GB)": a size or a tier is written alone, without brackets after it`,
		"db-new-4 (4 vCPUs, 16GB)":          "a size or a tier is written alone, without brackets after it",
	} {
		if err := h.runDry("sql", "instance", "resize", "db-1", size); exitClass(err) != "usage" || !strings.Contains(err.Error(), want) {
			t.Errorf("resize to %q = %v", size, err)
		}
	}
	// --tier of a new instance takes one the same way.
	c, _ := createHarness(t, app.Flags{})
	args := []string{"sql", "instance", "create", "db-9", "--database-version", "mysql-8.4", "--region", "us-central1", "--tier"}
	if err := c.runDry(append(args, "db-custom-4-16384 (4 vCPUs, 16GB)")...); err != nil || !strings.Contains(c.report().Changes[0].Detail, "db-custom-4-16384,") {
		t.Errorf("--tier with its size = %v, %+v", err, c.report().Changes)
	}
	if err := c.runDry(append(args, "db-custom-4-16384 (8 vCPUs, 16GB)")...); exitClass(err) != "usage" || !strings.Contains(err.Error(), `--tier "db-custom-4-16384 (8 vCPUs, 16GB)": tier db-custom-4-16384 has 4 vCPUs, 16GB`) {
		t.Errorf("--tier with another size = %v", err)
	}
}

// An instance that was started, or resized, since it was shown is left alone.
func TestSQLInstanceResizeMeanwhile(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	second := func(change func(*sqladmin.Settings)) {
		reads := 0
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-1" {
				if reads++; reads == 2 {
					change(h.gce.state().sqlInstances["proj/db-1"].Settings)
				}
			}
			return nil
		}
	}
	flag := func(name, value string) func(*sqladmin.Settings) {
		return func(s *sqladmin.Settings) { s.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: name, Value: value}} }
	}
	for want, change := range map[string]func(*sqladmin.Settings){
		"was started meanwhile: nothing was changed": func(s *sqladmin.Settings) { s.ActivationPolicy = "ALWAYS" },
		// The error has what there is by now.
		"got another size meanwhile, which is db-custom-8-32768 (8 vCPUs, 32GB) now": func(s *sqladmin.Settings) { s.Tier = "db-custom-8-32768" },
		// What was said about the flags that go with the memory was said
		// of the ones that were shown: one set since may not go with it.
		"got another value of the database flag innodb_buffer_pool_size meanwhile, which is 17179869184B (16GB) now": flag("innodb_buffer_pool_size", "17179869184"),
	} {
		h.sqlOf("db-1").Settings.ActivationPolicy, h.sqlOf("db-1").Settings.Tier, h.sqlOf("db-1").Settings.DatabaseFlags = sqlStopped, "db-custom-2-7680", nil
		second(change)
		if err := h.run("sql", "instance", "resize", "db-1", "4H16G", "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), want) || len(h.sqlSent()) != 0 {
			t.Errorf("%s: %v, sent %q", want, err, h.sqlSent())
		} else if strings.Contains(err.Error(), "is stopped") {
			// It was stopped when it was shown: that is not said of it now.
			t.Errorf("%s: the error says what the instance was: %v", want, err)
		}
	}
	// A flag that does not go with the memory leaves all of it as it was.
	h.sqlOf("db-1").Settings.DatabaseFlags = nil
	second(flag("slow_query_log", "on"))
	if err := h.run("sql", "instance", "resize", "db-1", "4H16G", "--yes"); err != nil || len(h.sqlSent()) != 1 {
		t.Errorf("another flag: %v, sent %q", err, h.sqlSent())
	}
	// Everything else that was said is held against the instance read
	// again too. Which flags are not set and have a default that goes by
	// the memory: one of them that was set since.
	sent := len(h.sqlSent())
	again := func(name, size, want string, start func(*sqladmin.DatabaseInstance), change func(*sqladmin.DatabaseInstance)) {
		t.Helper()
		in := h.gce.state().sqlInstances["proj/"+name]
		start(in)
		reads := 0
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/"+name {
				if reads++; reads == 2 {
					change(h.gce.state().sqlInstances["proj/"+name])
				}
			}
			return nil
		}
		if err := h.run("sql", "instance", "resize", name, size, "--yes"); exitClass(err) != "general" || !strings.Contains(err.Error(), want) || len(h.sqlSent()) != sent {
			t.Errorf("%s: %v, sent %q", want, err, h.sqlSent()[sent:])
		}
	}
	plain := func(in *sqladmin.DatabaseInstance) {
		in.Settings.ActivationPolicy, in.Settings.Tier, in.Settings.DatabaseFlags, in.ReplicaNames = "ALWAYS", "db-custom-2-7680", nil, nil
	}
	again("db-1", "4H16G", "got another value of the database flag performance_schema meanwhile, which is off now", plain, func(in *sqladmin.DatabaseInstance) {
		in.Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "performance_schema", Value: "off"}}
	})
	// The read replicas, each of which something was said of.
	again("db-1", "4H16G", "Cloud SQL instance db-1 has other read replicas meanwhile, which are db-1-replica now: nothing was changed", plain, func(in *sqladmin.DatabaseInstance) {
		in.ReplicaNames = []string{"db-1-replica"}
	})
	// The time of the restart: less than a second on this primary of
	// Enterprise Plus with recovery to a point in time, which a flag or the
	// end of that recovery makes several minutes.
	plus := func(in *sqladmin.DatabaseInstance) {
		plain(in)
		in.Settings.Edition, in.Settings.Tier = sqlEnterprisePlus, "db-perf-optimized-N-2"
		in.Settings.BackupConfiguration = &sqladmin.BackupConfiguration{Enabled: true, BinaryLogEnabled: true}
	}
	const longer = "Cloud SQL instance db-1 got settings by which its restart takes another time meanwhile, which Google gives as several minutes now: nothing was changed; run the command again"
	again("db-1", "4H32G", longer, plus, func(in *sqladmin.DatabaseInstance) {
		in.Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "sync_binlog", Value: "0"}}
	})
	again("db-1", "4H32G", longer, plus, func(in *sqladmin.DatabaseInstance) { in.Settings.BackupConfiguration.BinaryLogEnabled = false })
	// As it was shown, that size is sent.
	plus(h.gce.state().sqlInstances["proj/db-1"])
	h.gce.state().refuse = nil
	if err := h.run("sql", "instance", "resize", "db-1", "4H32G", "--yes"); err != nil || len(h.sqlSent()) != sent+1 || !strings.HasPrefix(h.report().Changes[0].Attrs["downtime"], "less than a second") {
		t.Errorf("as it was shown = %v, sent %q, %+v", err, h.sqlSent()[sent:], h.report().Changes)
	}
	sent = len(h.sqlSent())
	// The data cache, which a C4D machine has none of: one turned on since
	// would go off without a word.
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-c4", Settings: &sqladmin.Settings{Edition: sqlEnterprisePlus, Tier: "db-perf-optimized-C4-4", DataDiskType: sqlHyperdisk}})
	again("db-c4", "16H126G", "Cloud SQL instance db-c4 got its data cache turned on meanwhile: nothing was changed", func(*sqladmin.DatabaseInstance) {}, func(in *sqladmin.DatabaseInstance) {
		in.Settings.DataCacheConfig = &sqladmin.DataCacheConfig{DataCacheEnabled: true}
	})
}

// What a new size of a read replica says about max_connections was said of
// the value its primary had: the primary is read again before the size is
// sent, and one that has another value by then leaves the replica as it is.
func TestSQLInstanceResizeReplicaMeanwhile(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{Tier: "db-custom-4-15360"}})
	// The second read of the primary is the one right before the patch.
	primary := func(now, then []*sqladmin.DatabaseFlags) {
		reads := 0
		h.sqlOf("db-2").Settings.DatabaseFlags = now
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-2" {
				if reads++; reads == 2 {
					h.gce.state().sqlInstances["proj/db-2"].Settings.DatabaseFlags = then
				}
			}
			return nil
		}
	}
	resize := func() error { return h.run("sql", "instance", "resize", "db-2-replica", "2H8G", "--yes") }
	connections := func(n string) []*sqladmin.DatabaseFlags {
		return []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: n}}
	}
	sent := len(h.sqlSent())
	for want, c := range map[string][2][]*sqladmin.DatabaseFlags{
		"db-2, the primary of the read replica db-2-replica, got another value of the database flag max_connections meanwhile, which is 650 now: nothing was changed; run the command again": {connections("600"), connections("650")},
		"got another value of the database flag max_connections meanwhile, which is 400 now":                                                                                                 {nil, connections("400")},
		"got another value of the database flag max_connections meanwhile, which is not set now":                                                                                             {connections("600"), nil},
	} {
		primary(c[0], c[1])
		if err := resize(); exitClass(err) != "general" || !strings.Contains(err.Error(), want) || len(h.sqlSent()) != sent {
			t.Errorf("%s: %v, sent %q", want, err, h.sqlSent()[sent:])
		}
	}
	// A primary that cannot be read again leaves the replica as it is.
	reads := 0
	h.sqlOf("db-2").Settings.DatabaseFlags = connections("600")
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2" {
			if reads++; reads == 2 {
				return &fakeErr{code: 503, message: "try again"}
			}
		}
		return nil
	}
	if err := resize(); err == nil || !strings.Contains(err.Error(), "db-2, the primary of the read replica db-2-replica, could not be read again, and nothing was changed") || len(h.sqlSent()) != sent {
		t.Errorf("a primary that cannot be read again = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// Another flag of the primary is none anything was said of, and with
	// the same memory nothing was said of the primary at all.
	primary(connections("600"), append(connections("600"), &sqladmin.DatabaseFlags{Name: "log_statement", Value: "ddl"}))
	if err := resize(); err != nil || len(h.sqlSent()) != sent+1 {
		t.Errorf("another flag of the primary = %v, sent %q", err, h.sqlSent()[sent:])
	}
	h.gce.state().sqlInstances["proj/db-2-replica"].Settings.Tier = "db-custom-4-15360"
	primary(connections("600"), connections("650"))
	if err := h.run("sql", "instance", "resize", "db-2-replica", "8H15G", "--yes"); err != nil || len(h.sqlSent()) != sent+2 {
		t.Errorf("the same memory = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// With the same memory and a value of its own below that of the
	// primary, the value of the primary was named: it is read again.
	h.gce.state().sqlInstances["proj/db-2-replica"].Settings.Tier = "db-custom-4-15360"
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = connections("450")
	primary(connections("600"), connections("650"))
	before := len(h.sqlSent())
	if err := h.run("sql", "instance", "resize", "db-2-replica", "8H15G", "--yes"); exitClass(err) != "general" || len(h.sqlSent()) != before ||
		!strings.Contains(err.Error(), "db-2, the primary of the read replica db-2-replica, got another value of the database flag max_connections meanwhile, which is 650 now") {
		t.Errorf("the same memory, a lower value of its own = %v, sent %q", err, h.sqlSent()[before:])
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = nil
	// The memory of the primary, which the default of the replica goes by
	// with its own: one that got another size since is not the one that
	// was named, for a replica with a value of its own too.
	sized := func(own []*sqladmin.DatabaseFlags, theirs []*sqladmin.DatabaseFlags, then string) error {
		reads := 0
		h.sqlOf("db-2").Settings.DatabaseFlags, h.sqlOf("db-2").Settings.Tier = theirs, "db-custom-4-15360"
		h.sqlOf("db-2-replica").Settings.DatabaseFlags, h.sqlOf("db-2-replica").Settings.Tier = own, "db-custom-4-15360"
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-2" {
				if reads++; reads == 2 {
					h.gce.state().sqlInstances["proj/db-2"].Settings.Tier = then
				}
			}
			return nil
		}
		return resize()
	}
	sent = len(h.sqlSent())
	const another = "db-2, the primary of the read replica db-2-replica, got another size meanwhile, which is db-custom-8-32768 (8 vCPUs, 32GB) now: nothing was changed; run the command again"
	for what, own := range map[string][]*sqladmin.DatabaseFlags{"neither has it set": nil, "a value of its own": connections("700")} {
		if err := sized(own, nil, "db-custom-8-32768"); exitClass(err) != "general" || !strings.Contains(err.Error(), another) || len(h.sqlSent()) != sent {
			t.Errorf("%s, the primary got another size = %v, sent %q", what, err, h.sqlSent()[sent:])
		}
	}
	// A primary with a value of the flag gives the replica that one,
	// whatever memory it has: its size was not named, and is not held
	// against the one it has by now.
	if err := sized(nil, connections("600"), "db-custom-8-32768"); err != nil || len(h.sqlSent()) != sent+1 {
		t.Errorf("the primary has the flag set and got another size = %v, sent %q", err, h.sqlSent()[sent:])
	}
}

// What a new size of a primary says of its read replicas, which of them
// have that size already and which keep their default of max_connections,
// was said of the sizes and the flags they had: they are read again before
// the size is sent, and one that is not as it was leaves all as it is.
func TestSQLInstanceResizeReplicasMeanwhile(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{Tier: "db-custom-8-32768"}})
	// The second read of the replica is the one right before the patch.
	replica := func(then func(*sqladmin.Settings)) error {
		reads := 0
		h.sqlOf("db-2").Settings.Tier = "db-custom-4-15360"
		h.sqlOf("db-2-replica").Settings.Tier, h.sqlOf("db-2-replica").Settings.DatabaseFlags = "db-custom-8-32768", nil
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-2-replica" {
				if reads++; reads == 2 && then != nil {
					then(h.gce.state().sqlInstances["proj/db-2-replica"].Settings)
				}
			}
			return nil
		}
		return h.run("sql", "instance", "resize", "db-2", "2H8G", "--yes")
	}
	// As it was shown: the replica has the most memory and keeps its
	// default, which the report says.
	if err := replica(nil); err != nil || len(h.sqlSent()) != 1 || h.report().Changes[0].Attrs["replicas_own_memory"] != "db-2-replica" {
		t.Fatalf("a replica as it was shown = %v, sent %q, %+v", err, h.sqlSent(), h.report().Changes)
	}
	sent := len(h.sqlSent())
	for want, then := range map[string]func(*sqladmin.Settings){
		"db-2-replica, a read replica of db-2, got another size meanwhile, which is db-custom-2-8192 (2 vCPUs, 8GB) now: nothing was changed; run the command again": func(s *sqladmin.Settings) { s.Tier = "db-custom-2-8192" },
		"db-2-replica, a read replica of db-2, got another value of the database flag max_connections meanwhile, which is 300 now: nothing was changed; run the command again": func(s *sqladmin.Settings) {
			s.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "300"}}
		},
		"db-2-replica, a read replica of db-2, got another value of the database flag work_mem meanwhile": func(s *sqladmin.Settings) {
			s.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "work_mem", Value: "4096"}}
		},
	} {
		if err := replica(then); exitClass(err) != "general" || !strings.Contains(err.Error(), want) || len(h.sqlSent()) != sent {
			t.Errorf("%s: %v, sent %q", want, err, h.sqlSent()[sent:])
		}
	}
	// A flag that does not go with the memory is none anything was said of.
	if err := replica(func(s *sqladmin.Settings) {
		s.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "log_statement", Value: "ddl"}}
	}); err != nil || len(h.sqlSent()) != sent+1 {
		t.Errorf("another flag of the replica = %v, sent %q", err, h.sqlSent()[sent:])
	}
	// A replica that cannot be read again leaves the primary as it is; one
	// that could not be read at first was said nothing of but the rule.
	for what, fail := range map[string]int{"again": 2, "at all": 1} {
		reads := 0
		h.sqlOf("db-2").Settings.Tier = "db-custom-4-15360"
		h.gce.state().refuse = func(r sqlRequest) *fakeErr {
			if r.method == "GET" && r.path == "instances/db-2-replica" {
				if reads++; reads >= fail {
					return &fakeErr{code: 503, message: "try again"}
				}
			}
			return nil
		}
		before := len(h.sqlSent())
		err := h.run("sql", "instance", "resize", "db-2", "2H8G", "--yes")
		switch what {
		case "again":
			if err == nil || !strings.Contains(err.Error(), "db-2-replica, a read replica of db-2, could not be read again, and nothing was changed") || len(h.sqlSent()) != before {
				t.Errorf("a replica that cannot be read again = %v, sent %q", err, h.sqlSent()[before:])
			}
		default:
			if err != nil || len(h.sqlSent()) != before+1 || h.report().Changes[0].Attrs["replicas_unread"] != "db-2-replica" {
				t.Errorf("a replica that cannot be read at all = %v, sent %q", err, h.sqlSent()[before:])
			}
		}
	}
}

// A flag that is not set and whose default goes by the memory may have
// another value after a new size, which neither size tells: the change
// names those flags before it asks, and the report has them. One that is
// set keeps its value, and is not among them.
func TestSQLInstanceResizeDefaultsByMemory(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{Tier: "db-custom-4-15360"}})
	resize := func(name, size string, flags ...string) (string, string) {
		t.Helper()
		var set []*sqladmin.DatabaseFlags
		for i := 0; i < len(flags); i += 2 {
			set = append(set, &sqladmin.DatabaseFlags{Name: flags[i], Value: flags[i+1]})
		}
		h.sqlOf(name).Settings.DatabaseFlags = set
		if err := h.runDry("sql", "instance", "resize", name, size); err != nil {
			t.Fatalf("%s to %s: %v", name, size, err)
		}
		return h.report().Changes[0].Attrs["flags_default_by_memory"], h.stderr.String()
	}
	const one, several = "Google documents that its default goes by the memory", "Google documents that their defaults go by the memory"
	for _, c := range []struct {
		name, size string
		flags      []string
		want, note string
	}{
		{"db-1", "2H4G", nil, "max_connections,innodb_buffer_pool_size,performance_schema",
			"note: max_connections, innodb_buffer_pool_size, performance_schema are not set on db-1, and " + several + ": the database may have other values of them with the new size; in a SQL client, SHOW GLOBAL VARIABLES shows them\n"},
		{"db-1", "2H8G", []string{"max_connections", "500", "innodb_buffer_pool_size", "2147483648"}, "performance_schema",
			"note: performance_schema is not set on db-1, and " + one + ": the database may have another value of it with the new size; in a SQL client, SHOW GLOBAL VARIABLES LIKE 'performance_schema' shows it\n"},
		{"db-1", "2H8G", []string{"max_connections", "500", "innodb_buffer_pool_size", "2147483648", "performance_schema", "on"}, "", ""},
		{"db-2", "2H8G", nil, "max_connections,shared_buffers,effective_cache_size,max_wal_size",
			"note: max_connections, shared_buffers, effective_cache_size, max_wal_size are not set on db-2, and " + several + ": the database may have other values of them with the new size; in a SQL client, SHOW ALL shows them\n"},
		{"db-2", "2H8G", []string{"max_connections", "300", "shared_buffers", "262144", "effective_cache_size", "524288"}, "max_wal_size",
			"note: max_wal_size is not set on db-2, and " + one + ": the database may have another value of it with the new size; in a SQL client, SHOW max_wal_size shows it\n"},
		// The same memory with other vCPUs changes none of them, and the
		// size the instance has changes nothing.
		{"db-2", "8H15G", nil, "", ""},
		{"db-2", "4H15G", nil, "", ""},
		// A read replica of PostgreSQL has no max_connections by its own
		// memory: what it has of that is said apart.
		{"db-2-replica", "2H8G", nil, "shared_buffers,effective_cache_size,max_wal_size", "note: shared_buffers, effective_cache_size, max_wal_size are not set on db-2-replica, and " + several},
	} {
		got, out := resize(c.name, c.size, c.flags...)
		if got != c.want || !strings.Contains(out, c.note) || c.note == "" && strings.Contains(out, "goes by the memory") || c.note == "" && strings.Contains(out, "go by the memory") {
			t.Errorf("%s to %s with %q: flags_default_by_memory %q\n%s", c.name, c.size, c.flags, got, out)
		}
	}
	// MySQL 5.7 has no performance_schema that Google documents so.
	h.sqlOf("db-1").DatabaseVersion = "MYSQL_5_7"
	if got, _ := resize("db-1", "2H4G"); got != "max_connections,innodb_buffer_pool_size" {
		t.Errorf("MySQL 5.7: flags_default_by_memory %q", got)
	}
}

// A read replica of PostgreSQL gets max_connections from its primary, and
// the default of it goes by the most memory among it and its primaries: a
// new size of the replica says that the flag does not go by its memory.
func TestSQLInstanceResizeReplicaConnections(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	h.sqlOf("db-2").ReplicaNames = []string{"db-2-replica"}
	h.gce.addSQL("proj", &sqladmin.DatabaseInstance{Name: "db-2-replica", DatabaseVersion: "POSTGRES_17", InstanceType: sqlReplica, MasterInstanceName: "proj:db-2",
		Settings: &sqladmin.Settings{Tier: "db-custom-4-15360"}})
	resize := func(name, size string) (map[string]string, string) {
		t.Helper()
		if err := h.runDry("sql", "instance", "resize", name, size); err != nil {
			t.Fatal(err)
		}
		return h.report().Changes[0].Attrs, h.stderr.String()
	}
	const byDefault = "note: max_connections is set neither on db-2-replica nor on its primary db-2, which has 15GB of memory, and Google documents that its default goes by the most memory among a read replica and its primaries: it does not go by the new memory alone\n"
	if a, out := resize("db-2-replica", "2H8G"); a["flags_by_most_memory"] != "max_connections" || a["flags_from_primary"] != "" || a["primary"] != "db-2" || a["primary_tier"] != "db-custom-4-15360" || !strings.Contains(out, byDefault) {
		t.Errorf("neither has it set: attrs %v\n%s", a, out)
	}
	// The primary has it set: the replica gets that, with a lower value of
	// its own too.
	const gets = "note: db-2-replica gets max_connections=600 from its primary db-2, and keeps that with the new memory\n"
	h.sqlOf("db-2").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "600"}, {Name: "work_mem", Value: "4096"}}
	if a, out := resize("db-2-replica", "2H8G"); a["flags_from_primary"] != "max_connections=600" || a["primary"] != "db-2" || !strings.Contains(out, gets) || a["flags_kept"] != "" || a["primary_tier"] != "" {
		t.Errorf("the primary has it set: attrs %v\n%s", a, out)
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "450"}}
	// Its own value is kept as it is set, and is not the one it has: the
	// note of the flags that keep their values has it as the lists do, and
	// the other one says which of the two the replica has.
	const kept = "keeps its value with the new memory: max_connections=450 (its primary has 600) (`polyctl gcp sql flag set db-2-replica <name>=<value>` changes it)"
	const lower = "note: db-2-replica gets max_connections=600 from its primary db-2, as its own value of 450 is lower: that is the one it has, before the change and after it\n"
	if a, out := resize("db-2-replica", "2H8G"); a["flags_from_primary"] != "max_connections=600" || !strings.Contains(out, lower) || !strings.Contains(out, kept) || strings.Contains(out, gets) ||
		a["flags_kept"] != "max_connections" || a["flags_values"] != "max_connections:450" {
		t.Errorf("a lower value of its own: attrs %v\n%s", a, out)
	}
	// So it is with the same memory, where nothing else is said of the
	// primary: 450 is not what the replica has.
	if a, out := resize("db-2-replica", "8H15G"); a["flags_from_primary"] != "max_connections=600" || a["primary"] != "db-2" || !strings.Contains(out, lower) || !strings.Contains(out, kept) {
		t.Errorf("a lower value of its own, the same memory: attrs %v\n%s", a, out)
	}
	// And with the size it has already, where nothing changes: a script
	// that reads flags_values there reads which value the replica has too.
	if a, out := resize("db-2-replica", "4H15G"); h.report().Changes[0].Action != platform.Unchanged || a["flags_from_primary"] != "max_connections=600" || a["primary"] != "db-2" ||
		a["flags_values"] != "max_connections:450" || !strings.Contains(out, "note: db-2-replica gets max_connections=600 from its primary db-2, as its own value of 450 is lower: that is the one it has\n") {
		t.Errorf("a lower value of its own, the size it has: attrs %v\n%s", a, out)
	}
	// A value of its own that is not lower is the one it has.
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: "max_connections", Value: "700"}}
	if a, out := resize("db-2-replica", "4H15G"); a["flags_from_primary"] != "" || a["primary"] != "" || strings.Contains(out, "from its primary") {
		t.Errorf("a value of its own, the size it has: attrs %v\n%s", a, out)
	}
	if a, out := resize("db-2-replica", "2H8G"); a["flags_from_primary"] != "" || a["flags_by_most_memory"] != "" || a["primary"] != "" || a["flags_primary_default"] != "" || strings.Contains(out, "from its primary") || a["flags_kept"] != "max_connections" {
		t.Errorf("a value of its own: attrs %v\n%s", a, out)
	}
	// So it is while the primary has its default, which may be the higher
	// one: the replica is told so, and a script too.
	h.sqlOf("db-2").Settings.DatabaseFlags = nil
	const own = "note: max_connections=700 of db-2-replica stays as it is set, and its primary db-2, which has 15GB of memory, has its default of the flag, which Cloud SQL does not tell and which goes by the most memory among a read replica and its primaries: db-2-replica has that default when it is higher than its own value, and a SQL client shows what it has with SHOW max_connections\n"
	if a, out := resize("db-2-replica", "2H8G"); a["flags_primary_default"] != "max_connections" || a["primary"] != "db-2" || a["primary_tier"] != "db-custom-4-15360" || a["flags_from_primary"] != "" || !strings.Contains(out, own) || a["flags_kept"] != "max_connections" {
		t.Errorf("a value of its own and a default of the primary: attrs %v\n%s", a, out)
	}
	// With the same memory nothing is said, nor is it of a primary.
	if a, out := resize("db-2-replica", "8H15G"); a["flags_primary_default"] != "" || strings.Contains(out, "its default of the flag") {
		t.Errorf("the same memory, a value of its own: attrs %v\n%s", a, out)
	}
	h.sqlOf("db-2-replica").Settings.DatabaseFlags = nil
	if a, out := resize("db-2-replica", "8H15G"); a["flags_from_primary"] != "" || a["flags_by_most_memory"] != "" || strings.Contains(out, "max_connections") {
		t.Errorf("the same memory: attrs %v\n%s", a, out)
	}
	if a, out := resize("db-2", "2H8G"); a["flags_from_primary"] != "" || a["flags_by_most_memory"] != "" || strings.Contains(out, "from its primary") {
		t.Errorf("a primary: attrs %v\n%s", a, out)
	}
	// A primary that cannot be read: nothing is known of what it has.
	h.gce.state().refuse = func(r sqlRequest) *fakeErr {
		if r.method == "GET" && r.path == "instances/db-2" {
			return &fakeErr{code: 503, message: "try again"}
		}
		return nil
	}
	if a, out := resize("db-2-replica", "2H8G"); a["flags_from_primary"] != "" || a["flags_by_most_memory"] != "" || strings.Contains(out, "max_connections") {
		t.Errorf("a primary that cannot be read: attrs %v\n%s", a, out)
	}
}

// The report of a new size has, for each flag that is outside the memory
// the instance gets, its value and the last or the first value that is not
// warned of there: a flag is named on the far side of that number and on
// no other.
func TestSQLInstanceResizeMemoryEnds(t *testing.T) {
	h := sqlHarness(t, app.Flags{})
	attrs := func(inst, size, name string, value int64) map[string]string {
		t.Helper()
		h.sqlOf(inst).Settings.DatabaseFlags = []*sqladmin.DatabaseFlags{{Name: name, Value: strconv.FormatInt(value, 10)}}
		if err := h.runDry("sql", "instance", "resize", inst, size); err != nil {
			t.Fatalf("%s=%d: %v", name, value, err)
		}
		return h.report().Changes[0].Attrs
	}
	// end reads the number of a flag from a field of name:number pairs.
	end := func(a map[string]string, key, name string) int64 {
		t.Helper()
		for _, pair := range strings.Split(a[key], ",") {
			if n, ok := strings.CutPrefix(pair, name+":"); ok {
				v, err := strconv.ParseInt(n, 10, 64)
				if err != nil {
					t.Fatalf("%s: %q", key, a[key])
				}
				return v
			}
		}
		t.Fatalf("%s has no %s: %v", key, name, a)
		return 0
	}
	for _, c := range []struct {
		inst, size, name string
		high, low        int64
	}{
		{"db-1", "2H4G", "innodb_buffer_pool_size", 3758096384, 67108864},
		{"db-1", "2H4G", "tmp_table_size", 4294967296, 0},
		{"db-2", "2H8G", "shared_buffers", 786432, 16},
		{"db-2", "2H8G", "effective_cache_size", 786432, 1000},
		{"db-2", "2H8G", "work_mem", 8388608, 0},
	} {
		a := attrs(c.inst, c.size, c.name, c.high)
		if a["flags_over_memory"] != c.name || a["flags_values"] != c.name+":"+strconv.FormatInt(c.high, 10) {
			t.Errorf("%s=%d: attrs %v", c.name, c.high, a)
			continue
		}
		last := end(a, "flags_memory_warned_above", c.name)
		// A flag that fits is in no list of the warned ones, and its value
		// is in the report all the same: the note on the screen has it.
		if a := attrs(c.inst, c.size, c.name, last); a["flags_over_memory"] != "" || a["flags_values"] != c.name+":"+strconv.FormatInt(last, 10) || a["flags_memory_warned_above"] != "" {
			t.Errorf("%s=%d, the last one: attrs %v", c.name, last, a)
		}
		if a := attrs(c.inst, c.size, c.name, last+1); a["flags_over_memory"] != c.name || end(a, "flags_memory_warned_above", c.name) != last {
			t.Errorf("%s=%d, one more: attrs %v", c.name, last+1, a)
		}
		if c.low == 0 {
			continue
		}
		a = attrs(c.inst, c.size, c.name, c.low)
		if a["flags_under_memory"] != c.name || a["flags_values"] != c.name+":"+strconv.FormatInt(c.low, 10) || a["flags_memory_warned_above"] != "" {
			t.Errorf("%s=%d: attrs %v", c.name, c.low, a)
			continue
		}
		first := end(a, "flags_memory_warned_below", c.name)
		if a := attrs(c.inst, c.size, c.name, first); a["flags_under_memory"] != "" || a["flags_memory_warned_below"] != "" {
			t.Errorf("%s=%d, the first one: attrs %v", c.name, first, a)
		}
		if a := attrs(c.inst, c.size, c.name, first-1); a["flags_under_memory"] != c.name {
			t.Errorf("%s=%d, one less: attrs %v", c.name, first-1, a)
		}
	}
}
