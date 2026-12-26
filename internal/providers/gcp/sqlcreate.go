package gcp

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A new Cloud SQL instance: its version, its size, where it runs, its disk
// and the network of its private address. How it is protected takes the
// flags of sql instance update.

const (
	sqlEnterprise = "ENTERPRISE"
	sqlZonal      = "ZONAL"

	// The disk types of the Cloud SQL Admin API.
	sqlSSD       = "PD_SSD"
	sqlHDD       = "PD_HDD"
	sqlHyperdisk = "HYPERDISK_BALANCED"

	// sqlMaxDiskGB is the largest disk, 64TB.
	sqlMaxDiskGB = 65536
	// sqlGrowLimitGB is how large polyctl lets the disk of a new instance
	// grow unless a flag says otherwise: Cloud SQL would set no limit.
	sqlGrowLimitGB = 1000
	// sqlFullNameMax bounds the name of an instance together with the id of
	// its project.
	sqlFullNameMax = 98
	// servicesPeering is the peering of a network with the network of the
	// Google services: private services access, where the private address of
	// a Cloud SQL instance comes from.
	servicesPeering = "servicenetworking-googleapis-com"
)

// sqlEditionFlag writes an edition as --edition takes it.
var sqlEditionFlag = map[string]string{sqlEnterprise: "enterprise", sqlEnterprisePlus: "enterprise-plus"}

// sqlEditionTitle writes an edition in sentences and lists.
var sqlEditionTitle = map[string]string{sqlEnterprise: "Enterprise", sqlEnterprisePlus: "Enterprise Plus"}

// sqlDiskFlag writes a disk type as --disk-type takes it.
var sqlDiskFlag = map[string]string{sqlSSD: "ssd", sqlHDD: "hdd", sqlHyperdisk: "hyperdisk-balanced"}

var sqlVersionRE = regexp.MustCompile(`^(MYSQL_\d_\d+(_\d+)?|POSTGRES_(9_6|[1-9]\d)|SQLSERVER_\d{4}_(ENTERPRISE|EXPRESS|STANDARD|WEB))$`)

// parseSQLVersion reads a --database-version: the name of the API, or the
// way people write it ("mysql-8.4", "postgresql-17").
func parseSQLVersion(s string) (string, error) {
	v := strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(strings.ToUpper(strings.TrimSpace(s)))
	v = strings.Replace(v, "POSTGRESQL_", "POSTGRES_", 1)
	if !sqlVersionRE.MatchString(v) {
		return "", app.UsageErrf("--database-version %q is not a version of Cloud SQL: write it as MYSQL_8_4, POSTGRES_17 or SQLSERVER_2022_STANDARD", s)
	}
	return v, nil
}

// apiWord finds the API value whose flag word s is; the API value is taken
// too.
func apiWord(flag, s string, words map[string]string) (string, error) {
	want := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", "-")
	var known []string
	for api, word := range words {
		if want == word || want == strings.ReplaceAll(strings.ToLower(api), "_", "-") {
			return api, nil
		}
		known = append(known, word)
	}
	slices.Sort(known)
	return "", app.UsageErrf("--%s %q is not one of %s", flag, s, strings.Join(known, ", "))
}

// sqlTier is what the name of a tier says: the edition it belongs to, its
// size in words, and whether its disk is a Hyperdisk Balanced.
type sqlTier struct {
	id, edition, size string
	hyperdisk         bool
}

var (
	sqlCustomTierRE = regexp.MustCompile(`^db-custom-(N4-)?(\d+)-(\d+)$`)
	sqlPlusTierRE   = regexp.MustCompile(`^db-(perf-optimized-(?:N|C4|C4D)|c4a-highmem)-(\d+)$`)
)

// sqlC4DTier starts the names of the tiers of the C4D machines, which have
// no data cache.
const sqlC4DTier = "db-perf-optimized-C4D-"

// sqlPlusMemoryGB are the sizes of the Enterprise Plus tiers
// db-perf-optimized-N-<vCPUs>, with their memory.
var sqlPlusMemoryGB = map[int]int{2: 16, 4: 32, 8: 64, 16: 128, 32: 256, 48: 384, 64: 512, 80: 640, 96: 768, 128: 864}

// sqlTierOf reads the name of a tier. known is false for a tier polyctl
// does not know: Cloud SQL then says whether it exists.
func sqlTierOf(id string) (t sqlTier, known bool) {
	t = sqlTier{id: id}
	if i := slices.Index(sqlSharedCoreTiers, id); i >= 0 {
		t.edition, t.size = sqlEnterprise, "shared vCPU, "+[]string{"0.6GB", "1.7GB"}[i]
		return t, true
	}
	if m := sqlCustomTierRE.FindStringSubmatch(id); m != nil {
		mib, _ := strconv.ParseFloat(m[3], 64)
		t.edition, t.hyperdisk = sqlEnterprise, m[1] != ""
		t.size = vCPUs(m[2]) + ", " + strconv.FormatFloat(mib/1024, 'f', -1, 64) + "GB"
		return t, true
	}
	if m := sqlPlusTierRE.FindStringSubmatch(id); m != nil {
		n, _ := strconv.Atoi(m[2])
		t.edition, t.hyperdisk, t.size = sqlEnterprisePlus, m[1] != "perf-optimized-N", vCPUs(m[2])
		if gb := sqlPlusMemoryGB[n]; gb > 0 && !t.hyperdisk {
			t.size += fmt.Sprintf(", %dGB", gb)
		}
		return t, true
	}
	return t, false
}

func vCPUs(n string) string {
	if n == "1" {
		return "1 vCPU"
	}
	return n + " vCPUs"
}

// sqlTierForSize is the tier of an edition with a size written as 4H16G:
// a custom one of Enterprise, one of the fixed sizes of Enterprise Plus.
func sqlTierForSize(size platform.TypeShorthand, edition string) (string, error) {
	mib := size.MemoryMiB()
	if edition == sqlEnterprisePlus {
		if gb := sqlPlusMemoryGB[size.Cores]; gb > 0 && gb*1024 == mib {
			return fmt.Sprintf("db-perf-optimized-N-%d", size.Cores), nil
		}
		var sizes []string
		for _, n := range slices.Sorted(maps.Keys(sqlPlusMemoryGB)) {
			sizes = append(sizes, fmt.Sprintf("%dH%dG", n, sqlPlusMemoryGB[n]))
		}
		return "", app.UsageErrf("--tier %s is not a size of the Enterprise Plus edition: those are %s", size.Text, strings.Join(sizes, ", "))
	}
	perCPU := float64(mib) / 1024 / float64(size.Cores)
	switch {
	case size.Cores > 96 || size.Cores > 1 && size.Cores%2 != 0:
		return "", app.UsageErrf("--tier %s: the Enterprise edition has 1 vCPU, or an even number of them up to 96", size.Text)
	case perCPU < 0.9 || perCPU > 6.5 || mib < 3840:
		return "", app.UsageErrf("--tier %s: the Enterprise edition has 0.9 to 6.5GB of memory for each vCPU, and 3.75GB or more", size.Text)
	case mib%256 != 0:
		return "", app.UsageErrf("--tier %s: the memory is a multiple of 0.25GB", size.Text)
	}
	return fmt.Sprintf("db-custom-%d-%d", size.Cores, mib), nil
}

var sqlFlagRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// parseSQLFlags reads the --database-flag values: <name>=<value>, or <name>
// for a flag that takes none.
func parseSQLFlags(specs []string) ([]*sqladmin.DatabaseFlags, error) {
	var out []*sqladmin.DatabaseFlags
	for _, s := range specs {
		name, value, valued := strings.Cut(s, "=")
		name = strings.TrimSpace(name)
		switch {
		case !sqlFlagRE.MatchString(name):
			return nil, app.UsageErrf("--database-flag %q is not <name>=<value>, such as max_connections=500, nor the <name> of a flag that takes no value", s)
		case slices.ContainsFunc(out, func(f *sqladmin.DatabaseFlags) bool { return f.Name == name }):
			return nil, app.UsageErrf("--database-flag %s is given twice", name)
		}
		f := &sqladmin.DatabaseFlags{Name: name, Value: value}
		if valued {
			// An empty value is one; a flag that takes none must have none.
			f.ForceSendFields = []string{"Value"}
		}
		out = append(out, f)
	}
	return out, nil
}

// sqlCreateOptions are the flags of sql instance create. parse turns the
// words of a flag into the values of the API.
type sqlCreateOptions struct {
	sqlSettingOptions
	version, edition, tier string
	region, zone           string
	ha                     bool
	diskType               string
	diskGB                 int64
	network                string
	publicIP               bool
	flagSpecs              []string
	flags                  []*sqladmin.DatabaseFlags
	password               app.PasswordFlags

	// size is the tier in words, "" for one polyctl does not know.
	size string
}

func newSQLCreateOptions() *sqlCreateOptions {
	o := &sqlCreateOptions{password: app.PasswordFlags{Name: "root-password", What: "password of the built-in user"}}
	o.sqlConfig = sqlConfig{grow: true, backup: true, pitr: true, protect: true}
	return o
}

func (o *sqlCreateOptions) addFlags(f *pflag.FlagSet) {
	f.StringVar(&o.version, "database-version", "", "database server and version, such as MYSQL_8_4, POSTGRES_17, SQLSERVER_2022_WEB")
	f.StringVar(&o.edition, "edition", "", "enterprise or enterprise-plus (default: the edition of --tier, else enterprise)")
	f.StringVar(&o.tier, "tier", "", "vCPUs and memory: a size such as 4H16G, or the exact name of a tier")
	f.StringVar(&o.region, "region", "", "region of the instance, such as us-central1")
	f.StringVar(&o.zone, "zone", "", "zone of the instance (default: one Cloud SQL picks in the region)")
	f.BoolVar(&o.ha, "high-availability", false, "keep a standby in a second zone; costs twice as much")
	f.StringVar(&o.diskType, "disk-type", "", "ssd, hdd or hyperdisk-balanced (default: the one of the tier, ssd for most)")
	f.Int64Var(&o.diskGB, "disk-size", sqlMinDiskGB, "size of the disk in GB")
	f.StringVar(&o.network, "network", "", "VPC network of the private address, by name or as projects/<id>/global/networks/<name>")
	f.BoolVar(&o.publicIP, "public-ip", false, "give the instance a public address; a private one then only with --network")
	f.StringArrayVar(&o.flagSpecs, "database-flag", nil, "flag of the database server, such as max_connections=500, or its name alone (repeatable)")
	for name, value := range map[string]string{"database-version": "version", "edition": "edition", "tier": "size|tier", "region": "region", "zone": "zone",
		"disk-type": "type", "disk-size": "GB", "network": "network", "database-flag": "name[=value]"} {
		app.FlagValue(f, name, value)
	}
	o.password.AddFlags(f)
	o.sqlSettingOptions.addFlags(f)
	f.Lookup(sqlOptGrowLimit).Usage = "GB the disk grows to at most; 0 is no limit (default 1000, or twice a larger --disk-size)"
}

// defaultGrowLimit is how large the disk may grow when nothing says it.
func (o *sqlCreateOptions) defaultGrowLimit() int64 {
	return min(max(sqlGrowLimitGB, 2*o.diskGB), sqlMaxDiskGB)
}

// parse checks the flags given and brings them into the words of the API.
// It runs again on a terminal, once what was missing is chosen.
func (o *sqlCreateOptions) parse() (err error) {
	if o.version != "" {
		if o.version, err = parseSQLVersion(o.version); err != nil {
			return err
		}
	}
	if o.edition != "" {
		if o.edition, err = apiWord("edition", o.edition, sqlEditionFlag); err != nil {
			return err
		}
	}
	if o.diskType != "" {
		if o.diskType, err = apiWord("disk-type", o.diskType, sqlDiskFlag); err != nil {
			return err
		}
	}
	if o.diskGB < sqlMinDiskGB || o.diskGB > sqlMaxDiskGB {
		return app.UsageErrf("--disk-size must be %d to %d GB, got %d", sqlMinDiskGB, sqlMaxDiskGB, o.diskGB)
	}
	if o.flags, err = parseSQLFlags(o.flagSpecs); err != nil {
		return err
	}
	if o.zone != "" {
		if !zoneNameRE.MatchString(o.zone) {
			return app.UsageErrf("--zone %q is not a zone, such as us-central1-a", o.zone)
		}
		if o.region != "" && o.region != regionOf(o.zone) {
			return app.UsageErrf("--zone %s is not in --region %s", o.zone, o.region)
		}
		o.region = regionOf(o.zone)
	}
	if o.tier != "" {
		if err := o.parseTier(); err != nil {
			return err
		}
	}
	if o.edition == sqlEnterprisePlus && !sqlHasPlus(o.version) {
		return app.UsageErrf("%s has the Enterprise edition only", o.version)
	}
	return nil
}

// parseTier reads --tier: with it the edition and the disk type are known.
func (o *sqlCreateOptions) parseTier() error {
	o.tier = strings.TrimSpace(o.tier)
	size, short, err := platform.ParseTypeShorthand(o.tier)
	if err != nil {
		return err
	}
	if short {
		o.edition = cmp.Or(o.edition, sqlEnterprise)
		if o.tier, err = sqlTierForSize(size, o.edition); err != nil {
			return err
		}
	}
	t, known := sqlTierOf(o.tier)
	switch {
	case !known && !strings.HasPrefix(o.tier, "db-"):
		return app.UsageErrf("--tier %q is neither a size such as 4H16G nor the name of a tier, such as db-custom-4-16384", o.tier)
	case !known && o.edition == "":
		return app.UsageErrf("polyctl does not know the tier %s: pass --edition enterprise or enterprise-plus to say which edition it is of", o.tier)
	case !known:
		o.diskType = cmp.Or(o.diskType, sqlSSD)
		return nil
	case o.edition != "" && o.edition != t.edition:
		return app.UsageErrf("tier %s is of the edition %s, not of --edition %s", o.tier, sqlEditionFlag[t.edition], sqlEditionFlag[o.edition])
	}
	o.edition, o.size = t.edition, t.size
	switch {
	case t.hyperdisk && o.diskType != "" && o.diskType != sqlHyperdisk:
		return app.UsageErrf("tier %s has disks of the type hyperdisk-balanced only", o.tier)
	case !t.hyperdisk && o.diskType == sqlHyperdisk:
		return app.UsageErrf("tier %s has no disks of the type hyperdisk-balanced: the N4, C4, C4A and C4D tiers have them, such as db-custom-N4-4-16384", o.tier)
	case t.edition == sqlEnterprisePlus && o.diskType == sqlHDD:
		return app.UsageErrf("tier %s has no disks of the type hdd: the Enterprise edition has them", o.tier)
	}
	if t.hyperdisk {
		o.diskType = sqlHyperdisk
	}
	o.diskType = cmp.Or(o.diskType, sqlSSD)
	return nil
}

// sqlHasPlus reports whether a version comes in the Enterprise Plus
// edition: all but MySQL 5.
func sqlHasPlus(version string) bool { return !strings.HasPrefix(version, "MYSQL_5_") }

// ask chooses what the flags left out, on a terminal: the version, the
// size, the region, and the disk with how large it may grow. In scripts
// the first three are usage errors.
func (o *sqlCreateOptions) ask(ctx context.Context, rt *app.Runtime, c *client, profile string) error {
	var err error
	if o.version == "" {
		if o.version, err = askSQLVersion(rt); err != nil {
			return err
		}
	}
	if o.tier == "" {
		if o.tier, err = o.askTier(rt); err != nil {
			return err
		}
	}
	if err := o.parse(); err != nil {
		return err
	}
	if o.region == "" {
		if o.region, err = pickRegion(ctx, rt, c, profile, "Region of the instance"); err != nil {
			return err
		}
	}
	return nil
}

// askDisk asks for the size of the disk and the size it grows to at most,
// on a terminal; in scripts the disk has the defaults of both.
func (o *sqlCreateOptions) askDisk(rt *app.Runtime, sizeGiven bool) error {
	askLimit := o.grow && !o.set[sqlOptGrowLimit]
	if !rt.Interactive() {
		if askLimit {
			o.growLimit, o.set[sqlOptGrowLimit] = o.defaultGrowLimit(), true
		}
		return nil
	}
	number := func(arg, title, def string, lowest int64, none bool) (int64, error) {
		read := func(s string) (int64, error) {
			n, err := parseSQLSize(s, arg)
			if err == nil && !(none && n == 0) && (n < lowest || n > sqlMaxDiskGB) {
				err = fmt.Errorf("a size of %d to %d GB", lowest, sqlMaxDiskGB)
			}
			return n, err
		}
		v, err := rt.AskInput(arg, title, def, func(s string) error { _, err := read(s); return err })
		if err != nil {
			return 0, err
		}
		return read(v)
	}
	var err error
	if !sizeGiven {
		if o.diskGB, err = number("--disk-size", "Size of the disk in GB", strconv.Itoa(sqlMinDiskGB), sqlMinDiskGB, false); err != nil {
			return err
		}
	}
	if askLimit {
		if o.growLimit, err = number("--"+sqlOptGrowLimit, "GB the disk grows to at most as it fills up (0 is no limit)", strconv.FormatInt(o.defaultGrowLimit(), 10), o.diskGB, true); err != nil {
			return err
		}
		o.set[sqlOptGrowLimit] = true
	}
	return nil
}

// sqlVersionsOffered are the versions a terminal lists; another one is
// typed.
var sqlVersionsOffered = []struct{ version, title string }{
	{"MYSQL_8_4", "MySQL 8.4"}, {"MYSQL_9_7", "MySQL 9.7"}, {"MYSQL_8_0", "MySQL 8.0"},
	{"POSTGRES_18", "PostgreSQL 18"}, {"POSTGRES_17", "PostgreSQL 17"}, {"POSTGRES_16", "PostgreSQL 16"}, {"POSTGRES_15", "PostgreSQL 15"}, {"POSTGRES_14", "PostgreSQL 14"},
	{"SQLSERVER_2022_STANDARD", "SQL Server 2022 Standard"}, {"SQLSERVER_2022_ENTERPRISE", "SQL Server 2022 Enterprise"},
	{"SQLSERVER_2022_WEB", "SQL Server 2022 Web"}, {"SQLSERVER_2022_EXPRESS", "SQL Server 2022 Express"},
}

func askSQLVersion(rt *app.Runtime) (string, error) {
	var opts []prompt.Option
	for _, v := range sqlVersionsOffered {
		opts = append(opts, prompt.Option{Label: prompt.Cells(v.title, v.version), Value: v.version})
	}
	return rt.Choose(app.Choice{Title: "Database server", Arg: "--database-version", Options: opts, Required: true, What: "version",
		CreateLabel: "Another version...", CreateAsks: true, Create: func() (string, error) {
			return rt.AskInput("--database-version", "Version, such as MYSQL_8_0_40", "", func(s string) error { _, err := parseSQLVersion(s); return plainUsage(err) })
		}})
}

// sqlTiersOffered are the sizes a terminal lists; another one is typed.
var sqlTiersOffered = []string{"db-f1-micro", "db-g1-small", "db-custom-1-3840", "db-custom-2-8192", "db-custom-4-16384", "db-custom-8-32768", "db-custom-16-65536",
	"db-perf-optimized-N-2", "db-perf-optimized-N-4", "db-perf-optimized-N-8", "db-perf-optimized-N-16"}

func (o *sqlCreateOptions) askTier(rt *app.Runtime) (string, error) {
	var opts []prompt.Option
	for _, id := range sqlTiersOffered {
		t, _ := sqlTierOf(id)
		switch {
		case o.edition != "" && t.edition != o.edition, t.edition == sqlEnterprisePlus && !sqlHasPlus(o.version),
			// SQL Server has no tier with a shared vCPU.
			slices.Contains(sqlSharedCoreTiers, id) && sqlEngine(o.version) == sqlSQLServer:
			continue
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(t.size, sqlEditionTitle[t.edition], id), Value: id})
	}
	return rt.Choose(app.Choice{Title: "vCPUs and memory", Arg: "--tier", Options: opts, Required: true, What: "tier",
		CreateLabel: "Another size...", CreateAsks: true, Create: func() (string, error) {
			return rt.AskInput("--tier", "Size, such as 4H16G, or the exact name of a tier", "", func(s string) error {
				try := *o
				try.tier = s
				return plainUsage(try.parseTier())
			})
		}})
}

// findNetwork sets the network of the private address, as the path the API
// takes: --network, else the default of the settings, else the network
// named default or the one chosen. An instance with a public address has a
// private one only when --network asks for it.
func (o *sqlCreateOptions) findNetwork(ctx context.Context, rt *app.Runtime, c *client, profile string) error {
	if o.publicIP && o.network == "" {
		return nil
	}
	n, err := rt.Setting(profile, platform.GCP, "network", o.network)
	if err != nil {
		return err
	}
	if n == "" {
		if n, err = builtinNetwork(ctx, rt, c); err != nil {
			return err
		}
	}
	if i := strings.Index(n, "projects/"); i >= 0 {
		// Of another project, for a Shared VPC, or the URL of one.
		o.network = n[i:]
	} else {
		o.network = c.networkPath(strings.TrimPrefix(n, "global/networks/"))
	}
	if !sqlNetworkRE.MatchString(o.network) {
		return app.UsageErrf("--network %q is not a VPC network: pass its name, or projects/<id>/global/networks/<name>", n)
	}
	return c.checkServicesAccess(ctx, rt, o.network)
}

var sqlNetworkRE = regexp.MustCompile(`^projects/([^/]+)/global/networks/([^/]+)$`)

// servicesAccessHint says how a network gets private services access.
func servicesAccessHint(network string) string {
	m := sqlNetworkRE.FindStringSubmatch(network)
	if m == nil {
		return ""
	}
	return fmt.Sprintf(`set it up once, with the Google Cloud CLI:
  gcloud services enable servicenetworking.googleapis.com --project=%[1]s
  gcloud compute addresses create google-managed-services-%[2]s --global \
    --purpose=VPC_PEERING --prefix-length=16 --network=%[2]s --project=%[1]s
  gcloud services vpc-peerings connect --network=%[2]s --project=%[1]s \
    --service=servicenetworking.googleapis.com \
    --ranges=google-managed-services-%[2]s`, m[1], m[2])
}

// checkServicesAccess checks that a network has private services access,
// without which Cloud SQL cannot give an instance a private address: that
// would show only once the creation has failed. A network that cannot be
// read, one of another project for example, is left to Cloud SQL.
func (c *client) checkServicesAccess(ctx context.Context, rt *app.Runtime, path string) error {
	m := sqlNetworkRE.FindStringSubmatch(path)
	if m == nil {
		return app.UsageErrf("%q is not a VPC network", path)
	}
	nc := c.inProject(m[1])
	n, err := nc.network(ctx, m[2])
	switch {
	case absent(err):
		return err
	case err != nil:
		rt.Verbosef("read network %s: %v", path, err)
		return nil
	}
	for _, p := range n.Peerings {
		if p != nil && p.Name == servicesPeering {
			return nil
		}
	}
	return fmt.Errorf("network %s in %s has no private services access, which the private address of a Cloud SQL instance comes from; %s", m[2], nc.at(""), servicesAccessHint(path))
}

// sqlCreateErr adds how private services access is set up to the failure
// of a creation for want of it.
func sqlCreateErr(err error, network string) error {
	if err == nil || network == "" || !strings.Contains(err.Error(), "NETWORK_NOT_PEERED") && !strings.Contains(err.Error(), "SERVICE_NETWORKING_NOT_ENABLED") {
		return err
	}
	return fmt.Errorf("%w\nnetwork %s has no private services access: %s", err, lastSegment(network), servicesAccessHint(network))
}

// body is the instance as the API creates it. Every switch is sent, on or
// off, so that the instance is what the summary says and not what the
// defaults of Cloud SQL make of it.
func (o *sqlCreateOptions) body(name string, to sqlConfig, password string) *sqladmin.DatabaseInstance {
	other := sqlConfig{grow: !to.grow, growLimit: -1, backup: !to.backup, pitr: !to.pitr, keep: !to.keep, final: !to.final, protect: !to.protect}
	s := sqlSettingsPatch(o.version, other, to)
	s.Edition, s.Tier, s.AvailabilityType = o.edition, o.tier, sqlZonal
	if o.ha {
		s.AvailabilityType = sqlRegional
	}
	s.DataDiskType, s.DataDiskSizeGb, s.DatabaseFlags = o.diskType, o.diskGB, o.flags
	s.IpConfiguration = &sqladmin.IpConfiguration{Ipv4Enabled: o.publicIP, PrivateNetwork: o.network, ForceSendFields: []string{"Ipv4Enabled"}}
	if strings.HasPrefix(o.tier, sqlC4DTier) {
		// Cloud SQL switches the data cache of an Enterprise Plus instance
		// on by itself, and refuses it for these.
		s.DataCacheConfig = &sqladmin.DataCacheConfig{ForceSendFields: []string{"DataCacheEnabled"}}
	}
	if o.zone != "" {
		s.LocationPreference = &sqladmin.LocationPreference{Zone: o.zone}
	}
	return &sqladmin.DatabaseInstance{Name: name, Region: o.region, DatabaseVersion: o.version, RootPassword: password, Settings: s}
}

// say writes the instance to be created, as the question about it shows it.
func (o *sqlCreateOptions) say(rt *app.Runtime, to sqlConfig) {
	rt.Infof("  version     %s, %s edition", o.version, sqlEditionTitle[o.edition])
	size := o.tier
	if o.size != "" {
		size += " (" + o.size + ")"
	}
	rt.Infof("  tier        %s", size)
	place := o.region
	if o.zone != "" {
		place = o.zone
	}
	if o.ha {
		place += ", with a standby in a second zone, which doubles the price"
	} else {
		place += ", one zone"
	}
	rt.Infof("  place       %s", place)
	disk := fmt.Sprintf("%dGB %s", o.diskGB, sqlDiskFlag[o.diskType])
	switch {
	case !to.grow:
		disk += ", keeps its size"
	case to.growLimit > 0:
		disk += fmt.Sprintf(", grows to %dGB at most", to.growLimit)
	default:
		disk += ", grows WITHOUT A LIMIT"
	}
	rt.Infof("  disk        %s", disk)
	switch {
	case o.network == "":
		rt.Infof("  network     public address only")
	case o.publicIP:
		rt.Infof("  network     private address in %s, and a public one", o.network)
	default:
		rt.Infof("  network     private address in %s, no public one", o.network)
	}
	if len(o.flags) > 0 {
		var set []string
		for _, f := range o.flags {
			if len(f.ForceSendFields) == 0 {
				set = append(set, f.Name)
				continue
			}
			set = append(set, f.Name+"="+f.Value)
		}
		rt.Infof("  flags       %s", strings.Join(set, ", "))
	}
	backup := "off"
	if to.backup {
		backup = "daily"
		if to.start != "" {
			backup += " from " + to.start + " UTC"
		}
		if to.retained > 0 {
			backup += fmt.Sprintf(", the newest %d kept", to.retained)
		}
	}
	recovery := switchWord(to.pitr)
	if to.pitr && to.logDays > 0 {
		recovery += ", " + output.Count(int(to.logDays), "day", "days") + " of logs"
	}
	rt.Infof("  backups     %s; point-in-time recovery %s", backup, recovery)
	after := "its backups are deleted with it"
	if to.keep {
		after = "its backups are kept after a deletion"
	}
	if to.final {
		after += ", a final one is taken"
		if to.finalDays > 0 {
			after += " and kept " + output.Count(int(to.finalDays), "day", "days")
		}
	}
	rt.Infof("  protection  deletion protection %s; %s", switchWord(to.protect), after)
}

func sqlInstanceCreateCmd(rt *app.Runtime) *cobra.Command {
	o := newSQLCreateOptions()
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a Cloud SQL instance",
		Long: help(docSQLCreate,
			`Create a Cloud SQL instance of MySQL, PostgreSQL or SQL Server. A name
that exists is refused. The instance is billed until you delete it.`,
			`Unless a flag says otherwise it has:
  - the Enterprise edition, in one zone
  - a disk of 10GB that grows as it fills up, to 1000GB at most
  - a private address in your VPC network, and no public one; the network
    needs private services access
  - daily backups, point-in-time recovery and deletion protection`,
			`The password of its built-in user (root of MySQL, sqlserver of SQL
Server) comes from --root-password-file, -stdin or -env, or is typed on
a terminal, hidden. postgres of PostgreSQL can get one later, with "sql
user set-password".`,
			`On a terminal you choose the version, the size, the region and the disk
when their flags are missing, and confirm the instance. In scripts
--database-version, --tier, --region (or --zone) and --yes are required
(exit code 2).`),
		Example: `  polyctl gcp sql instance create db-3

  # MySQL 8.4 with 4 vCPUs and 16GB, whose disk grows to 200GB at most
  polyctl gcp sql instance create db-3 --database-version MYSQL_8_4 \
    --tier 4H16G --region us-central1 --disk-size 50 \
    --disk-auto-resize-limit 200 --network prod \
    --root-password-file root.pw

  # with a standby in a second zone, and a flag of the server
  polyctl gcp sql instance create db-4 --database-version POSTGRES_17 \
    --tier 8H32G --region us-central1 --high-availability \
    --database-flag max_connections=500`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			o.given(cmd.Flags())
			if err := o.check(); err != nil {
				return err
			}
			if err := o.parse(); err != nil {
				return err
			}
			if len(args) > 0 {
				if err := checkSQLName(args[0], "<name>"); err != nil {
					return err
				}
			}
			if !rt.Interactive() {
				for _, f := range []struct{ value, flag string }{{o.version, "--database-version"}, {o.tier, "--tier"}, {o.region, "--region (or --zone)"}} {
					if f.value == "" {
						return app.UsageErrf("%s is required", f.flag)
					}
				}
				if o.needsPassword(rt) {
					// Its usage error, before anything is looked up.
					if _, err := o.password.Read(ctx, rt); err != nil {
						return err
					}
				}
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			if c, err = newProject(ctx, rt, c, "the new Cloud SQL instance"); err != nil {
				return err
			}
			free := func(name string) error {
				if n := len(name) + len(c.project); n > sqlFullNameMax {
					return app.UsageErrf("the name %s is too long: with the id of its project it has %d characters, %d at most", name, n, sqlFullNameMax)
				}
				return c.sqlInstanceFree(ctx, name, "<name>")
			}
			name := app.Arg(args, 0)
			if name == "" {
				if name, err = rt.AskInput("<name>", "Name of the new instance", "", func(s string) error {
					if err := checkSQLName(strings.TrimSpace(s), "<name>"); err != nil {
						return err
					}
					return free(strings.TrimSpace(s))
				}); err != nil {
					return err
				}
				name = strings.TrimSpace(name)
			}
			if err := free(name); err != nil {
				return err
			}
			if err := o.ask(ctx, rt, c, profile); err != nil {
				return err
			}
			if err := o.askDisk(rt, cmd.Flags().Changed("disk-size")); err != nil {
				return err
			}
			return o.create(ctx, rt, c, profile, name, wait, timeout)
		},
	}
	o.addFlags(cmd.Flags())
	app.AddWaitFlags(cmd, &wf, true, sqlRestoreTimeout)
	return cmd
}

// needsPassword says that the password of the built-in user is missing.
// Cloud SQL refuses an instance of SQL Server without one, and root of
// MySQL would log in from anywhere in the network with none; postgres
// cannot log in before it has one. A dry run needs none.
func (o *sqlCreateOptions) needsPassword(rt *app.Runtime) bool {
	engine := sqlEngine(o.version)
	return (engine == sqlSQLServer || engine == sqlMySQL) && !o.password.Given() && !rt.DryRun()
}

// create confirms and creates the instance, then says where it is and what
// comes next.
func (o *sqlCreateOptions) create(ctx context.Context, rt *app.Runtime, c *client, profile, name string, wait bool, timeout time.Duration) error {
	from := newSQLCreateOptions().sqlConfig
	to, notes, err := o.apply(sqlSubject{name: name, plus: o.edition == sqlEnterprisePlus, diskGB: o.diskGB}, from)
	if err != nil {
		return err
	}
	if o.ha && !(to.backup && to.pitr) {
		return app.UsageErrf("--high-availability needs the automated backups and point-in-time recovery: leave out --%s=false and --%s=false", sqlOptBackup, sqlOptPITR)
	}
	if err := o.findNetwork(ctx, rt, c, profile); err != nil {
		return err
	}
	password := ""
	if o.password.Given() || o.needsPassword(rt) {
		if password, err = o.password.Read(ctx, rt); err != nil {
			return err
		}
	}
	var plan platform.Plan
	plan.Add(platform.Step{Resource: "sql-instance/" + name, Action: platform.Created, ID: name, Desc: strings.Join([]string{o.version, o.tier, o.region}, ", "),
		Apply: func(ctx context.Context) (platform.Change, error) {
			call := c.sql.Instances.Insert(c.project, o.body(name, to, password))
			c.asProject(call)
			op, err := call.Context(ctx).Do()
			return platform.Change{}, app.HidePassword(sqlCreateErr(c.finishSQLOp(ctx, op, err, "sql-instance/"+name, "created", wait, timeout), o.network), password)
		}})
	target := c.at("")
	rt.Infof("new Cloud SQL instance %s %s", name, target.Via())
	o.say(rt, to)
	for _, n := range notes {
		rt.Infof("note: %s", n)
	}
	if err := askAndEnsure(ctx, rt, "gcp.sql.instance.create", target, &plan, fmt.Sprintf("Create Cloud SQL instance %s %s?", name, target.Via()), "no instance was created"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("Cloud SQL instance %s is being created; `polyctl gcp sql instance get %s` shows it", name, name)
		return nil
	}
	if in, err := c.sqlInstance(ctx, name); err == nil {
		v := sqlInstanceFromAPI(in)
		rt.Infof("Cloud SQL instance %s is %s, private ip %s", name, v.State, orNone(strings.Join(v.PrivateIPs, ", ")))
	}
	if password == "" {
		rt.Infof("its user postgres logs in once it has a password: polyctl gcp sql user set-password %s postgres", name)
	}
	rt.Infof("next, a database and its user:")
	rt.Infof("  polyctl gcp sql database create %s <database>", name)
	rt.Infof("  polyctl gcp sql user create %s <user>", name)
	return nil
}
