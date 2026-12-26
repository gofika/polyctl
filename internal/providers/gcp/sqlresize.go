package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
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
			return t.edition != cmp.Or(v.Edition, sqlEnterprise) || !sqlTierRuns(id, v.DatabaseVersion)
		})
	}
	now, _ := sqlTierOf(v.Tier)
	return slices.DeleteFunc(ids, func(id string) bool {
		t, _ := sqlTierOf(id)
		return id == v.Tier || t.size() == now.size()
	})
}

// checkSize refuses a <size> that is neither one nor the name of a tier,
// before anything is looked up.
func checkSize(s string) error {
	if _, short, err := platform.ParseTypeShorthand(s); short || strings.HasPrefix(s, "db-") {
		return err
	}
	return app.UsageErrf("<size> %q is neither a size such as 4H16G nor the name of a tier, such as db-custom-4-16384", s)
}

// tierFor is the tier <size> means for the instance: one of its edition,
// for the disk it has. A size it has already is its own tier.
func (l *locatedSQL) tierFor(s string) (string, error) {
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
		return sqlTierForSize("<size>", size, edition, v.Tier)
	}
	t, known := sqlTierOf(s)
	switch hyperdisk := v.DiskType == sqlHyperdisk; {
	case !known || s == v.Tier:
		// Cloud SQL says whether a tier polyctl does not know exists.
	case t.edition != edition:
		return "", app.UsageErrf("tier %s is of the %s edition, and Cloud SQL instance %s has the %s edition: a new size keeps the edition", s, sqlEditionTitle[t.edition], v.Name, sqlEditionTitle[edition])
	case t.hyperdisk != hyperdisk:
		return "", app.UsageErrf("tier %s has no disks of the type %s, which Cloud SQL instance %s has: Cloud SQL does not change the type of a disk", s, cmp.Or(sqlDiskFlag[v.DiskType], v.DiskType), v.Name)
	case !sqlTierRuns(s, v.DatabaseVersion):
		return "", app.UsageErrf("tier %s does not run SQL Server", s)
	}
	return s, nil
}

// resizeDowntime is for how long the database is away while the size of the
// instance changes, as Google documents it.
func (l *locatedSQL) resizeDowntime() string {
	v := l.view()
	engine := sqlEngine(v.DatabaseVersion)
	switch {
	case v.Edition == sqlEnterprisePlus && !v.Replica && (engine == sqlPostgres || engine == sqlMySQL && v.Backup.PointInTimeRecovery):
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

// memoryFlags are the flags set on the instance that go with its memory, as
// "max_connections=500".
func (l *locatedSQL) memoryFlags() (set []string) {
	if l.inst.Settings == nil {
		return nil
	}
	for _, f := range l.inst.Settings.DatabaseFlags {
		if f != nil && slices.Contains(sqlMemoryFlags, strings.ToLower(f.Name)) {
			set = append(set, f.Name+"="+f.Value)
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
  <size> is a size such as 4H16G (4 vCPUs, 16GB), or the exact name of a
  tier. The instance keeps its edition and its kind of machine. A read
  replica has a size of its own.`,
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
				if size, err = askSQLTier(rt, fmt.Sprintf("New size of %s (now %s)", l.name(), now.words()), "<size>", l.resizeTiersOffered(), func(s string) error {
					_, err := l.tierFor(s)
					return err
				}); err != nil {
					return err
				}
			}
			tier, err := l.tierFor(size)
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
		plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: name, Desc: from.String()})
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	settings := &sqladmin.Settings{Tier: tier}
	if d := l.inst.Settings.DataCacheConfig; d != nil && d.DataCacheEnabled && strings.HasPrefix(tier, sqlC4DTier) {
		settings.DataCacheConfig = &sqladmin.DataCacheConfig{ForceSendFields: []string{"DataCacheEnabled"}}
		rt.Infof("note: the data cache of Cloud SQL instance %s goes off: the C4D machines have none", name)
	}
	plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: name, Desc: from.String() + " -> " + to.String(), Apply: func(ctx context.Context) (platform.Change, error) {
		return platform.Change{}, l.startFirst(l.c.patchSQLInstance(ctx, name, settings, wait, timeout))
	}})
	question := fmt.Sprintf("Change Cloud SQL instance %s from %s to %s?", l.label(), from.words(), to.words())
	if !v.Stopped {
		rt.Infof("warning: this restarts Cloud SQL instance %s: its connections are closed, and Google says that the database is away for %s", name, l.resizeDowntime())
		question = fmt.Sprintf("Restart Cloud SQL instance %s to change it from %s to %s?", l.label(), from.words(), to.words())
	}
	set := l.memoryFlags()
	if len(set) > 0 {
		rt.Infof("note: these flags were set by hand and keep their values with the new memory: %s", strings.Join(set, ", "))
	}
	if sqlEngine(v.DatabaseVersion) == sqlPostgres && len(v.Replicas) > 0 && !slices.ContainsFunc(set, func(s string) bool { return strings.HasPrefix(s, "max_connections=") }) {
		rt.Infof("note: its read replicas may restart too: max_connections follows the memory of the primary, and they take it over")
	}
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, "Cloud SQL instance "+name+" keeps its size"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the new size of Cloud SQL instance %s is requested; `polyctl gcp sql operation list %s` shows how it goes", name, name)
	}
	for _, r := range v.Replicas {
		rt.Infof("its read replica %s keeps the size it has: polyctl gcp sql instance resize %s %s", sqlNameOf(r), sqlNameOf(r), tier)
	}
	return nil
}
