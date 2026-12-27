package gcp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// createHarness is sqlHarness with private services access in the network
// default and in shared, one of another project; prod has none. The file it
// returns holds a password.
func createHarness(t *testing.T, flags app.Flags) (*gcpHarness, string) {
	t.Helper()
	h := sqlHarness(t, flags)
	peered := []*compute.NetworkPeering{{Name: "to-shared"}, {Name: servicesPeering, State: "ACTIVE"}}
	h.gce.networks["proj/default"] = &compute.Network{Name: "default", Peerings: peered}
	h.gce.networks["proj/prod"] = &compute.Network{Name: "prod"}
	h.gce.networks["acme-net/shared"] = &compute.Network{Name: "shared", Peerings: peered}
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte(newPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return h, pw
}

// created is the body of the only creation sent, as the API got it.
func (h *gcpHarness) created() string {
	h.t.Helper()
	sent := h.sqlSent()
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "POST instances {") {
		h.t.Fatalf("sent %q", sent)
	}
	return strings.TrimPrefix(sent[0], "POST instances ")
}

// Without an option flag every protection is on, there is no public
// address, and each of that is sent.
func TestSQLInstanceCreate(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	args := []string{"sql", "instance", "create", "db-3", "--database-version", "mysql-8.4", "--tier", "4H16G", "--region", "us-central1"}
	if err := h.run(append(args, "--root-password-file", pw)...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "--yes") || len(h.sqlSent()) != 0 {
		t.Fatalf("without --yes = %v, sent %q", err, h.sqlSent())
	}
	if err := h.runDry(args...); err != nil || len(h.sqlSent()) != 0 {
		t.Fatalf("dry run = %v, sent %q", err, h.sqlSent())
	}
	if got := rows(h.report()); !slices.Equal(got, []string{"sql-instance/db-3 would_create MYSQL_8_4, db-custom-4-16384, us-central1"}) {
		t.Errorf("dry run = %q", got)
	}
	// root of MySQL would log in without a password: one is required.
	if err := h.run(append(args, "--yes")...); exitClass(err) != "usage" || !strings.Contains(err.Error(), "the password of the built-in user is required: pass --root-password-file <path>") {
		t.Fatalf("without a password = %v", err)
	}
	if err := h.run(append(args, "--root-password-file", pw, "--yes")...); err != nil {
		t.Fatal(err)
	}
	h.quiet("sql instance create")
	raw := h.created()
	for _, want := range []string{
		`"name":"db-3"`, `"rootPassword":"` + newPassword + `"`, `"region":"us-central1"`, `"databaseVersion":"MYSQL_8_4"`, `"edition":"ENTERPRISE"`, `"tier":"db-custom-4-16384"`,
		`"availabilityType":"ZONAL"`, `"dataDiskType":"PD_SSD"`, `"dataDiskSizeGb":"10"`, `"storageAutoResize":true`, `"storageAutoResizeLimit":"1000"`,
		`"ipConfiguration":{"ipv4Enabled":false,"privateNetwork":"projects/proj/global/networks/default"}`,
		`"backupConfiguration":{"binaryLogEnabled":true,"enabled":true}`, `"deletionProtectionEnabled":true`, `"retainBackupsOnDelete":false`, `"finalBackupConfig":{"enabled":false}`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("the request has no %s: %s", want, raw)
		}
	}
	for _, not := range []string{"databaseFlags", "locationPreference", "dataCacheConfig"} {
		if strings.Contains(raw, not) {
			t.Errorf("the request has %s: %s", not, raw)
		}
	}
	out := h.stderr.String()
	for _, want := range []string{
		"new Cloud SQL instance db-3 via gcp/lab, project proj", "db-custom-4-16384 (4 vCPUs, 16GB)", "us-central1, one zone",
		"10GB ssd, grows to 1000GB at most", "private address in projects/proj/global/networks/default, no public one",
		"daily; point-in-time recovery on", "deletion protection on; its backups are deleted with it",
		"Cloud SQL instance db-3 is RUNNABLE, private ip 10.0.0.7",
		"polyctl gcp sql database create db-3 <database>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stderr has no %q:\n%s", want, out)
		}
	}
}

// Every option, on an Enterprise Plus instance of PostgreSQL in a network
// of another project.
func TestSQLInstanceCreateOptions(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "create", "db-3", "--database-version", "POSTGRES_17", "--edition", "enterprise-plus", "--tier", "8H64G",
		"--zone", "us-central1-b", "--high-availability", "--disk-size", "50", "--disk-auto-resize-limit", "200", "--network", "projects/acme-net/global/networks/shared", "--public-ip",
		"--database-flag", "max_connections=500", "--database-flag", "log_statement=", "--database-flag", "bare", "--backup-start-time", "18:00", "--retained-backups", "30", "--log-retention-days", "14",
		"--keep-backups-on-delete", "--final-backup", "--final-backup-retention-days", "90", "--deletion-protection=false", "--root-password-file", pw, "--yes"); err != nil {
		t.Fatal(err)
	}
	raw := h.created()
	for _, want := range []string{
		`"region":"us-central1"`, `"rootPassword":"` + newPassword + `"`, `"edition":"ENTERPRISE_PLUS"`, `"tier":"db-perf-optimized-N-8"`, `"availabilityType":"REGIONAL"`,
		`"dataDiskSizeGb":"50"`, `"storageAutoResizeLimit":"200"`, `"locationPreference":{"zone":"us-central1-b"}`,
		`"databaseFlags":[{"name":"max_connections","value":"500"},{"name":"log_statement","value":""},{"name":"bare"}]`,
		`"ipConfiguration":{"ipv4Enabled":true,"privateNetwork":"projects/acme-net/global/networks/shared"}`,
		`"startTime":"18:00"`, `"retainedBackups":30`, `"transactionLogRetentionDays":14`, `"pointInTimeRecoveryEnabled":true`,
		`"retainBackupsOnDelete":true`, `"finalBackupConfig":{"enabled":true,"retentionDays":90}`, `"deletionProtectionEnabled":false`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("the request has no %s: %s", want, raw)
		}
	}
	out := h.stderr.String() + h.stdout.String()
	for _, want := range []string{"us-central1-b, with a standby in a second zone", "50GB ssd, grows to 200GB at most", "max_connections=500, log_statement, bare\n",
		"daily from 18:00 UTC, the newest 30 kept; point-in-time recovery on, 14 days of logs",
		"deletion protection off; its backups are kept after a deletion, a final one is taken and kept 90 days"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q:\n%s", want, out)
		}
	}
	// The password is nowhere, and nothing says that it is missing.
	if strings.Contains(out, "horse") || strings.Contains(out, "set-password") {
		t.Errorf("output: %s", out)
	}
}

func TestSQLInstanceCreateRefusals(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	base := func(name string, args ...string) []string {
		return append([]string{"sql", "instance", "create", name, "--region", "us-central1", "--yes", "--root-password-file", pw}, args...)
	}
	mysql := func(args ...string) []string {
		return base("db-3", append([]string{"--database-version", "MYSQL_8_4"}, args...)...)
	}
	for _, c := range []struct {
		args        []string
		class, want string
	}{
		{base("db-3", "--tier", "2H8G"), "usage", "--database-version is required"},
		{mysql(), "usage", "--tier is required"},
		{[]string{"sql", "instance", "create", "db-3", "--database-version", "MYSQL_8_4", "--tier", "2H8G", "--yes"}, "usage", "--region (or --zone) is required"},
		{base("db-3", "--database-version", "MYSQL_8", "--tier", "2H8G"), "usage", "write it as MYSQL_8_4, POSTGRES_17"},
		{base("DB", "--database-version", "MYSQL_8_4", "--tier", "2H8G"), "usage", `<name> "DB" is not the name`},
		{base("db-1", "--database-version", "MYSQL_8_4", "--tier", "2H8G"), "usage", "a Cloud SQL instance called db-1 exists via gcp/lab, project proj already, and is never overwritten; pass another <name>"},
		{base("d"+strings.Repeat("b", 95), "--database-version", "MYSQL_8_4", "--tier", "2H8G"), "usage", "it has 100 characters, 98 at most"},
		{mysql("--tier", "3H8G"), "usage", "an even number of them up to 96"},
		{mysql("--tier", "2H2G"), "usage", "3.75GB or more"},
		{mysql("--tier", "2H16G"), "usage", "0.9 to 6.5GB of memory for each vCPU"},
		{mysql("--tier", "4H16G", "--edition", "enterprise-plus"), "usage", "those are 2H16G, 4H32G, 8H64G"},
		{mysql("--tier", "big"), "usage", "neither a size such as 4H16G nor the name of a tier"},
		{mysql("--tier", "db-new-2"), "usage", "pass --edition enterprise or enterprise-plus"},
		{mysql("--tier", "db-custom-4-16384x"), "usage", `--tier "db-custom-4-16384x": a custom tier is named db-custom-<vCPUs>-<MB of memory>`},
		{mysql("--tier", "db-new-2", "--edition", "enterprise"), "usage", "Cloud SQL has no tier called db-new-2, did you mean db-new-4?"},
		{mysql("--tier", "db-perf-optimized-N-6"), "usage", "Cloud SQL has no tier called db-perf-optimized-N-6"},
		{mysql("--tier", "db-perf-optimized-N-2", "--edition", "enterprise"), "usage", "is of the edition enterprise-plus, not of --edition enterprise"},
		{mysql("--tier", "db-perf-optimized-N-2", "--disk-type", "hdd"), "usage", "has no disks of the type hdd"},
		{mysql("--tier", "db-custom-N4-4-16384", "--disk-type", "ssd"), "usage", "has disks of the type hyperdisk-balanced only"},
		{mysql("--tier", "4H16G", "--disk-type", "hyperdisk-balanced"), "usage", "has no disks of the type hyperdisk-balanced"},
		{mysql("--tier", "4H16G", "--disk-type", "nvme"), "usage", "is not one of hdd, hyperdisk-balanced, ssd"},
		{mysql("--tier", "4H16G", "--disk-size", "5"), "usage", "--disk-size must be 10 to 65536 GB"},
		{mysql("--tier", "4H16G", "--disk-size", "100", "--disk-auto-resize-limit", "50"), "usage", "is less than the 100GB"},
		{mysql("--tier", "4H16G", "--zone", "us-central1"), "usage", "is not a zone, such as us-central1-a"},
		{mysql("--tier", "4H16G", "--zone", "europe-west1-b"), "usage", "is not in --region us-central1"},
		{mysql("--tier", "4H16G", "--high-availability", "--backup=false"), "usage", "--high-availability needs the automated backups"},
		{mysql("--tier", "4H16G", "--database-flag", "=500"), "usage", "is not <name>=<value>"},
		{mysql("--tier", "4H16G", "--database-flag", "max connections"), "usage", "--database-flag: the flag max_connections needs a value, as <name>=<value>: 1 to 100000"},
		{mysql("--tier", "4H16G", "--database-flag", "max_conections=5"), "usage", `MYSQL_8_4 has no flag called "max_conections", did you mean max_connections?`},
		{mysql("--tier", "4H16G", "--database-flag", "max_connections=many"), "usage", "max_connections=many: the flag takes 1 to 100000"},
		{mysql("--tier", "1H4G", "--database-flag", "thread_stack=1KB"), "usage", "thread_stack=1KB: the flag takes 131072B or more, or a size such as 1GB or 2GB"},
		{mysql("--tier", "4H16G", "--database-flag", "general_log=on", "--database-flag", "general-log=off"), "usage", "--database-flag general-log is given twice"},
		{mysql("--tier", "4H16G", "--database-flag", "innodb_buffer_pool_size=16GB"), "usage",
			"--database-flag: innodb_buffer_pool_size=17179869184B (16GB) is as much as the 16GB of memory of the tier db-custom-4-16384, and Cloud SQL allows this flag a share of the memory only: Google documents about 20% to 67% of the memory, 3.2GB to 10.7GB"},
		{mysql("--tier", "db-g1-small", "--database-flag", "innodb_buffer_pool_size=512MB"), "usage", "Cloud SQL takes innodb_buffer_pool_size on instances with 3.75GB of memory or more only, and the tier db-g1-small has 1.7GB"},
		{mysql("--tier", "4H16G", "--log-retention-days", "14"), "usage", "must be 1 to 7"},
		{base("db-3", "--database-version", "MYSQL_5_7", "--tier", "db-perf-optimized-N-2"), "usage", "MYSQL_5_7 has the Enterprise edition only"},
		{[]string{"sql", "instance", "create", "db-3", "--region", "us-central1", "--database-version", "SQLSERVER_2022_WEB", "--tier", "2H8G", "--yes"}, "usage", "pass --root-password-file <path>"},
		{mysql("--tier", "4H16G", "--network", "gone"), "notfound", "network gone"},
		{mysql("--tier", "4H16G", "--network", "projects/x/networks/y"), "usage", "projects/<id>/global/networks/<name>"},
		{mysql("--tier", "4H16G", "--network", "prod/"), "usage", `--network "prod/" is not a VPC network`},
		{mysql("--tier", "4H16G", "--network", "/"), "usage", "is not a VPC network"},
		{mysql("--tier", "4H16G", "--network", "prod"), "general", "gcloud services vpc-peerings connect --network=prod --project=proj"},
	} {
		if err := h.run(c.args...); exitClass(err) != c.class || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q = %s %v", c.args[3:], exitClass(err), err)
		}
	}
	if sent := h.sqlSent(); len(sent) != 0 {
		t.Errorf("sent %q", sent)
	}
	// A flag outside what Google documents for the memory of the tier is
	// warned of.
	if err := h.runDry(mysql("--tier", "4H16G", "--database-flag", "innodb_buffer_pool_size=12GB")...); err != nil ||
		!strings.Contains(h.stderr.String(), "warning: innodb_buffer_pool_size=12884901888B (12GB) is above the 10.7GB that Google documents as the most for it with the 16GB of memory of the instance (about 67%): Cloud SQL may refuse the new instance") {
		t.Errorf("above its share = %v\n%s", err, h.stderr.String())
	}
	// A failure for want of private services access says how to set it up.
	h.gce.state().opError = "NETWORK_NOT_PEERED"
	if err := h.run(mysql("--tier", "4H16G")...); exitClass(err) != "general" || !strings.Contains(err.Error(), "gcloud services enable servicenetworking.googleapis.com --project=proj") {
		t.Errorf("a failed creation = %v", err)
	}
}

// PostgreSQL needs no password: its user cannot log in before it has one.
func TestSQLInstanceCreatePostgres(t *testing.T) {
	h, _ := createHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "create", "db-3", "--database-version", "postgresql-17", "--tier", "2H8G", "--region", "us-central1", "--yes"); err != nil {
		t.Fatal(err)
	}
	if raw := h.created(); strings.Contains(raw, "rootPassword") || !strings.Contains(raw, `"databaseVersion":"POSTGRES_17"`) {
		t.Errorf("request: %s", raw)
	}
	if out := h.stderr.String(); !strings.Contains(out, "its user postgres logs in once it has a password: polyctl gcp sql user set-password db-3 postgres") {
		t.Errorf("stderr: %s", out)
	}
}

// The C4D machines have no data cache, which Cloud SQL would switch on for
// an Enterprise Plus instance and then refuse.
func TestSQLInstanceCreateC4D(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "create", "db-3", "--database-version", "MYSQL_8_4", "--tier", "db-perf-optimized-C4D-8", "--region", "us-central1", "--root-password-file", pw, "--yes"); err != nil {
		t.Fatal(err)
	}
	if raw := h.created(); !strings.Contains(raw, `"dataCacheConfig":{"dataCacheEnabled":false}`) || !strings.Contains(raw, `"dataDiskType":"HYPERDISK_BALANCED"`) {
		t.Errorf("request: %s", raw)
	}
}

// A disk of more than 500GB may grow to twice its size.
func TestSQLInstanceCreateGrowth(t *testing.T) {
	for size, limit := range map[string]string{"500": "1000GB", "600": "1200GB", "40000": "65536GB"} {
		h, _ := createHarness(t, app.Flags{})
		if err := h.runDry("sql", "instance", "create", "db-3", "--database-version", "MYSQL_8_4", "--tier", "2H8G", "--region", "us-central1", "--disk-size", size); err != nil {
			t.Fatal(err)
		}
		if out := h.stderr.String(); !strings.Contains(out, size+"GB ssd, grows to "+limit+" at most") {
			t.Errorf("a disk of %sGB: %s", size, out)
		}
	}
}

// With a public address alone no network is looked at.
func TestSQLInstanceCreatePublic(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	if err := h.run("sql", "instance", "create", "db-3", "--database-version", "MYSQL_8_4", "--tier", "db-custom-N4-2-8192", "--region", "us-central1", "--public-ip", "--backup=false",
		"--disk-auto-resize-limit", "0", "--root-password-file", pw, "--yes"); err != nil {
		t.Fatal(err)
	}
	raw := h.created()
	if !strings.Contains(raw, `"ipConfiguration":{"ipv4Enabled":true}`) || !strings.Contains(raw, `"dataDiskType":"HYPERDISK_BALANCED"`) || !strings.Contains(raw, `"backupConfiguration":{"binaryLogEnabled":false,"enabled":false}`) {
		t.Errorf("request: %s", raw)
	}
	if out := h.stderr.String(); !strings.Contains(out, "grows WITHOUT A LIMIT") || !strings.Contains(out, "public address only") || !strings.Contains(out, "note: point-in-time recovery of Cloud SQL instance db-3 goes off with the automated backups") {
		t.Errorf("stderr: %s", out)
	}
}

// A terminal asks for what the flags left out, the size the disk grows to
// at most among it.
func TestSQLInstanceCreateAsks(t *testing.T) {
	h, _ := createHarness(t, app.Flags{})
	p := h.interactive("db-3", "MYSQL_8_4", "db-custom-2-8192", "us-central1", "50", "200")
	h.rt.Stdin = strings.NewReader(newPassword + "\n" + newPassword + "\ny\n")
	if err := h.run("sql", "instance", "create"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	h.quiet("a terminal")
	raw := h.created()
	if !strings.Contains(raw, `"rootPassword":"`+newPassword+`"`) || !strings.Contains(raw, `"dataDiskSizeGb":"50"`) || !strings.Contains(raw, `"storageAutoResizeLimit":"200"`) {
		t.Errorf("request: %s", raw)
	}
	if l := prompttest.Labels(p.Asked[2].Options); !strings.Contains(l, "4 vCPUs, 16GB  Enterprise") || !strings.Contains(l, "Enterprise Plus") || !strings.Contains(l, "Another size...") {
		t.Errorf("sizes offered: %s", l)
	}
	if !strings.Contains(h.stderr.String(), "Create Cloud SQL instance db-3 via gcp/lab, project proj?") {
		t.Errorf("stderr: %s", h.stderr.String())
	}
	if q := p.Asked[5]; !strings.Contains(q.Title, "GB the disk grows to at most") || q.Default != "1000" {
		t.Errorf("the limit is asked as %+v", q)
	}
	// MySQL 5.7 has no Enterprise Plus; a size typed in is checked.
	h, _ = createHarness(t, app.Flags{})
	p = h.interactive(prompttest.Label("Another size..."), "3H8G", "2H8G", "us-central1")
	h.rt.Stdin = strings.NewReader(newPassword + "\n" + newPassword + "\nn\n")
	if err := h.run("sql", "instance", "create", "db-4", "--database-version", "MYSQL_5_7", "--disk-size", "20", "--disk-auto-resize=false"); err != nil && !strings.Contains(err.Error(), "no instance was created") {
		t.Fatal(err)
	}
	p.Done()
	if l := prompttest.Labels(p.Asked[0].Options); strings.Contains(l, "Enterprise Plus") {
		t.Errorf("sizes offered: %s", l)
	}
	if out := h.stderr.String(); !strings.Contains(out, "db-custom-2-8192 (2 vCPUs, 8GB)") || !strings.Contains(out, "20GB ssd, keeps its size") || len(h.sqlSent()) != 0 {
		t.Errorf("stderr: %s", out)
	}
}

// A creation goes on when the flags of the version cannot be read.
// A --database-flag value Cloud SQL lists nothing of is sent as written, as
// "sql flag set" sends it: a preview that passes says nothing about it,
// which a note and the row say here too.
func TestSQLInstanceCreateFlagsUnchecked(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	args := []string{"sql", "instance", "create", "db-9", "--database-version", "MYSQL_8_4", "--tier", "4H16G", "--region", "us-central1", "--root-password-file", pw}
	const note = "note: Cloud SQL lists neither values nor a range for optimizer_switch, long_query_time: the values are held against nothing here, and whether the server takes them shows when the instance is created, not before\n"
	with := append(slices.Clone(args), "--database-flag", "optimizer_switch=no_such_option=on", "--database-flag", "long_query_time=0.5", "--database-flag", "wait_timeout=600")
	if err := h.runDry(with...); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Attrs["flags_unchecked"] != "optimizer_switch,long_query_time" || !strings.Contains(h.stderr.String(), note) {
		t.Errorf("dry run: attrs %v\n%s", c.Attrs, h.stderr.String())
	}
	if err := h.run(append(with, "--yes")...); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Attrs["flags_unchecked"] != "optimizer_switch,long_query_time" || !strings.Contains(h.stderr.String(), note) {
		t.Errorf("created: attrs %v\n%s", c.Attrs, h.stderr.String())
	}
	// Values Cloud SQL lists are held against its list.
	args[3] = "db-10"
	if err := h.runDry(append(slices.Clone(args), "--database-flag", "log_output=TABLE", "--database-flag", "wait_timeout=600")...); err != nil {
		t.Fatal(err)
	}
	if c := h.report().Changes[0]; c.Attrs["flags_unchecked"] != "" || strings.Contains(h.stderr.String(), "Cloud SQL lists") {
		t.Errorf("listed: attrs %v\n%s", c.Attrs, h.stderr.String())
	}
}

func TestSQLInstanceCreateFlagsUnread(t *testing.T) {
	h, pw := createHarness(t, app.Flags{})
	h.gce.state().noFlags = true
	if err := h.run("sql", "instance", "create", "db-9", "--database-version", "MYSQL_8_4", "--tier", "2H8G", "--region", "us-central1", "--database-flag", "Any Flag=1", "--root-password-file", pw, "--yes"); err != nil {
		t.Fatal(err)
	}
	if raw := h.created(); !strings.Contains(raw, `"databaseFlags":[{"name":"Any Flag","value":"1"}]`) {
		t.Errorf("request: %s", raw)
	}
}
