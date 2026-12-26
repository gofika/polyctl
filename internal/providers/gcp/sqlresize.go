package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The vCPUs and the memory of a Cloud SQL instance: its tier, which a
// restart changes.

// resizeTiersOffered are the tiers a terminal lists for the instance: those
// of its edition whose disk is the one it has, without the tier it has.
func (l *locatedSQL) resizeTiersOffered() []string {
	v := l.view()
	var ids []string
	own, _, plus := sqlFamilyOf(v.Tier)
	switch {
	case plus:
		ids = own.tiers()
	case strings.HasPrefix(v.Tier, sqlN4Tier):
		for _, size := range []string{"2-8192", "4-16384", "8-32768", "16-65536", "32-131072"} {
			ids = append(ids, sqlN4Tier+size)
		}
	default:
		ids = slices.DeleteFunc(slices.Clone(sqlTiersOffered), func(id string) bool {
			t, _ := sqlTierOf(id)
			return t.edition != cmp.Or(v.Edition, sqlEnterprise) || sqlTierFault(id, v.DatabaseVersion) != ""
		})
	}
	now, _ := sqlTierOf(v.Tier)
	return slices.DeleteFunc(ids, func(id string) bool {
		t, _ := sqlTierOf(id)
		return id == v.Tier || t.size() == now.size()
	})
}

// sqlTierNextTo is the tier of ids, which are in the order of their sizes,
// that a list of new sizes starts at: the next larger one than now, or the
// largest when there is none, not the smallest of them all.
func sqlTierNextTo(now sqlTier, ids []string) string {
	for _, id := range ids {
		if t, _ := sqlTierOf(id); t.cores > now.cores || t.cores == now.cores && t.gb > now.gb {
			return id
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

// checkSize refuses a <size> that is neither one nor the name of a tier,
// before anything is looked up.
func checkSize(s string) error {
	if fault := sqlTierNameFault(s); fault != "" {
		return app.UsageErrf("<size> %q: %s", s, fault)
	}
	if _, short, err := platform.ParseTypeShorthand(s); short || strings.HasPrefix(s, "db-") {
		return err
	}
	return app.UsageErrf("<size> %q is neither a size such as 4H16G nor the name of a tier, such as db-custom-4-16384", s)
}

// tierFor is the tier <size> means for the instance: one of its edition,
// for the disk it has, that Cloud SQL lists. A size it has already is its
// own tier.
func (l *locatedSQL) tierFor(ctx context.Context, rt *app.Runtime, s string) (string, error) {
	tier, err := l.tierNamed(s)
	if err != nil || tier == l.view().Tier {
		return tier, err
	}
	return tier, l.c.checkSQLTierListed(ctx, rt, tier)
}

// tierNamed is tierFor by what the names of the tiers say.
func (l *locatedSQL) tierNamed(s string) (string, error) {
	s = strings.TrimSpace(s)
	if err := checkSize(s); err != nil {
		return "", err
	}
	v := l.view()
	now, _ := sqlTierOf(v.Tier)
	edition := cmp.Or(v.Edition, now.edition, sqlEnterprise)
	size, short, err := platform.ParseTypeShorthand(s)
	if err != nil {
		return "", err
	}
	if short {
		if size.Cores == now.cores && float64(size.MemoryMiB()) == now.gb*1024 {
			return v.Tier, nil
		}
		if s, err = sqlTierForSize("<size>", size, edition, v.Tier); err != nil {
			return "", err
		}
	}
	t, known := sqlTierOf(s)
	fault := sqlTierFault(s, v.DatabaseVersion)
	switch hyperdisk := v.DiskType == sqlHyperdisk; {
	case !known || s == v.Tier:
		// Cloud SQL says whether a tier polyctl does not know exists.
	case t.edition != edition:
		return "", app.UsageErrf("tier %s is of the %s edition, and Cloud SQL instance %s has the %s edition: a new size keeps the edition", s, sqlEditionTitle[t.edition], v.Name, sqlEditionTitle[edition])
	case t.hyperdisk != hyperdisk:
		return "", app.UsageErrf("tier %s has no disks of the type %s, which Cloud SQL instance %s has: a move to it moves the data to another type of disk, which this command does not do", s, cmp.Or(sqlDiskFlag[v.DiskType], v.DiskType), v.Name)
	case fault != "":
		return "", app.UsageErrf("tier %s: %s", s, fault)
	}
	return s, nil
}

// sqlDurableFlags are the values of flags of MySQL that a change of the size
// without downtime needs: they are the defaults.
var sqlDurableFlags = map[string]string{"sync_binlog": "1", "innodb_flush_log_at_trx_commit": "1", "replica_skip_errors": "off", "slave_skip_errors": "off", "binlog_order_commits": "on"}

// nearZeroDowntime reports whether the instance meets what Google asks for
// to change its size within a second.
func (l *locatedSQL) nearZeroDowntime() bool {
	v := l.view()
	switch engine := sqlEngine(v.DatabaseVersion); {
	case v.Edition != sqlEnterprisePlus || v.Replica:
		return false
	case engine == sqlMySQL:
		for name, value := range v.DatabaseFlags {
			if want, ok := sqlDurableFlags[name]; ok && !strings.EqualFold(value, want) {
				return false
			}
		}
		return v.Backup.PointInTimeRecovery
	case engine == sqlPostgres:
		// A replication slot has to be free.
		for _, name := range []string{"max_wal_senders", "max_replication_slots"} {
			if n, err := strconv.Atoi(v.DatabaseFlags[name]); err == nil && n <= len(v.Replicas) {
				return false
			}
		}
		return true
	}
	return false
}

// resizeDowntime is for how long the database is away while the size of the
// instance changes, as Google documents it.
func (l *locatedSQL) resizeDowntime() string {
	engine := sqlEngine(l.inst.DatabaseVersion)
	switch {
	case l.inst.InstanceType == sqlReadPool:
		return "less than a second"
	case l.nearZeroDowntime():
		return "less than a second as a rule, longer when it is made smaller twice within three hours"
	case engine == sqlMySQL:
		return "several minutes"
	}
	return "less than a minute"
}

// sqlMemoryFlags are the flags of a database server whose value goes with
// the memory: one that is set stays as it is when the size changes.
var sqlMemoryFlags = []string{
	"max_connections", "innodb_buffer_pool_size", "tmp_table_size", "max_heap_table_size",
	"shared_buffers", "effective_cache_size", "work_mem", "maintenance_work_mem",
	"max server memory (mb)", "user connections",
}

// sqlMemoryShareFlags are the flags Cloud SQL allows a share of the memory
// of the instance, and no more: the buffer pool of MySQL, the shared buffers
// of PostgreSQL.
var sqlMemoryShareFlags = []string{"innodb_buffer_pool_size", "shared_buffers"}

// memoryFlags are the flags set on the instance that go with its memory.
func (l *locatedSQL) memoryFlags() (set []*sqladmin.DatabaseFlags) {
	for _, f := range l.setFlags() {
		if f != nil && slices.Contains(sqlMemoryFlags, f.Name) {
			set = append(set, f)
		}
	}
	return set
}

func sqlInstanceResizeCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "resize <instance> [<size>]",
		Short: "Change the vCPUs and the memory of an instance",
		Long: help(docSQLResize,
			`Change the vCPUs and the memory of a Cloud SQL instance. Its data,
addresses and other settings stay. --dry-run shows the size it has and
the one it gets.`,
			`A restart:
  Cloud SQL restarts the instance, which closes its connections. Google
  says that the database is away for several minutes with MySQL and for
  less than a minute with PostgreSQL and SQL Server; for less than a
  second, as a rule, on Enterprise Plus. The command says which.`,
			`The size:
  <size> is 4H16G for 4 vCPUs and 16GB, or the exact name of a tier. The
  edition and the kind of machine stay; a shared vCPU becomes vCPUs of
  its own. A read replica has a size of its own.`,
			sqlArgHelp,
			confirmHelp(`  Without <size> you choose one from a list. You confirm the change.`)),
		Example: `  # what would change
  polyctl gcp sql instance resize db-1 4H16G --dry-run

  # in a script: without the question
  polyctl gcp sql instance resize db-1 4H16G --yes

  # by the name of a tier
  polyctl gcp sql instance resize db-2 db-perf-optimized-N-8`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			size := ""
			if len(args) > 1 {
				size = strings.TrimSpace(args[1])
				if err := checkSize(size); err != nil {
					return err
				}
			} else if !rt.Interactive() {
				return app.UsageErrf("<size> is required: the new size, such as 4H16G, or the name of a tier")
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			if size == "" {
				now, _ := sqlTierOf(l.view().Tier)
				offered := l.resizeTiersOffered()
				if size, err = askSQLTier(rt, fmt.Sprintf("New size of %s (now %s)", l.titled(), now.words()), "<size>", offered, sqlTierNextTo(now, offered), func(s string) error {
					_, err := l.tierFor(ctx, rt, s)
					return err
				}); err != nil {
					return err
				}
			}
			tier, err := l.tierFor(ctx, rt, size)
			if err != nil {
				return err
			}
			return runSQLResize(ctx, rt, l, tier, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlWaitTimeout)
	return cmd
}

// runSQLResize shows the size the instance has and the one it gets, says
// what the restart means, confirms the change and applies it.
func runSQLResize(ctx context.Context, rt *app.Runtime, l *locatedSQL, tier string, wait bool, timeout time.Duration) error {
	const event = "gcp.sql.instance.resize"
	name, v := l.name(), l.view()
	from, _ := sqlTierOf(v.Tier)
	to, _ := sqlTierOf(tier)
	res := l.resource() + "/tier"
	var plan platform.Plan
	if tier == v.Tier {
		plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: name, Desc: from.String(), Attrs: map[string]string{"from": tier, "to": tier}})
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	settings := &sqladmin.Settings{Tier: tier}
	if d := l.inst.Settings.DataCacheConfig; d != nil && d.DataCacheEnabled && strings.HasPrefix(tier, sqlC4DTier) {
		settings.DataCacheConfig = &sqladmin.DataCacheConfig{ForceSendFields: []string{"DataCacheEnabled"}}
		rt.Infof("note: the data cache of Cloud SQL instance %s goes off: the C4D machines have none", name)
	}
	// The report says what the table and the warning say: both sizes, and
	// what the change costs.
	desc := from.String() + " -> " + to.String()
	attrs := map[string]string{"from": v.Tier, "to": tier, "restart": strconv.FormatBool(!v.Stopped)}
	if !v.Stopped {
		desc += "; restarts the instance"
		attrs["downtime"] = l.resizeDowntime()
	}
	set := l.memoryFlags()
	// A flag set by hand that holds more memory than the instance gets.
	var over []*sqladmin.DatabaseFlags
	for _, f := range set {
		unit := sqlFlagUnit(v.DatabaseVersion, f.Name)
		n, err := strconv.ParseInt(f.Value, 10, 64)
		if err != nil || unit.size == 0 || to.gb == 0 || float64(n)*float64(unit.size) <= to.gb*(1<<30) {
			continue
		}
		// One that Cloud SQL allows a share of the memory only cannot stay
		// as it is: the flag comes first.
		if slices.Contains(sqlMemoryShareFlags, f.Name) {
			return app.UsageErrf("<size>: %s is set to %s on Cloud SQL instance %s, more than the %s of memory it would get, and Cloud SQL allows this flag a share of the memory only: change the flag first, with `polyctl gcp sql flag set %s %s=<value>`, or give it its default again, with `polyctl gcp sql flag remove %s %s`",
				f.Name, shownFlag(v.DatabaseVersion, f.Name, f.Value), name, memoryGB(to.gb), l.ref(), f.Name, l.ref(), f.Name)
		}
		over = append(over, f)
	}
	if len(over) > 0 {
		var names []string
		for _, f := range over {
			names = append(names, f.Name)
		}
		attrs["flags_over_memory"] = strings.Join(names, ",")
	}
	// The read replicas of PostgreSQL take max_connections over, and that
	// follows the memory when it is not set: with the same memory it stays.
	follow := sqlEngine(v.DatabaseVersion) == sqlPostgres && len(v.Replicas) > 0 && (to.gb != from.gb || to.gb == 0) &&
		!slices.ContainsFunc(set, func(f *sqladmin.DatabaseFlags) bool { return f.Name == "max_connections" })
	if len(v.Replicas) > 0 {
		attrs["replicas"], attrs["replicas_restart"] = strings.Join(l.replicaNames(), ","), "false"
		if follow {
			attrs["replicas_restart"] = "possible"
		}
	}
	plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: name, Desc: desc, Attrs: attrs, Apply: func(ctx context.Context) (platform.Change, error) {
		in, err := l.unchanged(ctx)
		if err != nil {
			return platform.Change{}, err
		}
		if in.Settings == nil || in.Settings.Tier != v.Tier {
			return platform.Change{}, l.meanwhile("got another size")
		}
		ch, err := l.c.patchSQLInstance(ctx, name, settings, wait, timeout)
		return withAttrs(ch, attrs), l.startFirst(err)
	}})
	question := fmt.Sprintf("Change Cloud SQL instance %s from %s to %s?", l.label(), from.words(), to.words())
	back := "to go back to " + from.words()
	if !v.Stopped {
		rt.Infof("warning: this restarts Cloud SQL instance %s, to change it from %s to %s: its connections are closed, and Google says that the database is away for %s", name, from.words(), to.words(), attrs["downtime"])
		question = fmt.Sprintf("Restart Cloud SQL instance %s to change it from %s to %s?", l.label(), from.words(), to.words())
		back += ", with a restart like this one"
	}
	if len(over) > 0 {
		ask := "this database flag asks for"
		if len(over) > 1 {
			ask = "these database flags ask for"
		}
		rt.Infof("warning: %s more than the %s of memory the instance gets: %s; `polyctl gcp sql flag set %s <name>=<value>` changes a flag, `polyctl gcp sql flag remove %s <name>` gives it the default of Cloud SQL again",
			ask, memoryGB(to.gb), strings.Join(sqlFlagsShown(v.DatabaseVersion, over), ", "), l.ref(), l.ref())
	}
	if len(set) > 0 {
		rt.Infof("note: these database flags were set by hand and keep their values with the new memory: %s (`polyctl gcp sql flag set %s <name>=<value>` changes them)", strings.Join(sqlFlagsShown(v.DatabaseVersion, set), ", "), l.ref())
	}
	for _, r := range l.replicaNames() {
		rt.Infof("note: its read replica %s keeps the size it has; to change that one too: polyctl gcp sql instance resize %s %s", r, l.refOf(r), tier)
	}
	if follow {
		rt.Infof("note: its read replicas may restart too: max_connections follows the memory of the primary, and they take it over")
	}
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, "Cloud SQL instance "+name+" keeps its size"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the new size of Cloud SQL instance %s is requested; `polyctl gcp sql operation list %s` shows how it goes", name, l.ref())
	}
	rt.Infof("%s: polyctl gcp sql instance resize %s %s", back, l.ref(), v.Tier)
	return nil
}
