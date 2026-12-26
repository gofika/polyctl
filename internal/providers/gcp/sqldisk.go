package gcp

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// The disk of a Cloud SQL instance: how small it can get, and making it
// smaller, during which the instance is down.

// sqlShrinkTimeout bounds the wait for a disk that gets smaller, which
// takes longer the more data it holds.
const sqlShrinkTimeout = 6 * time.Hour

// sqlDiskView is the output shape of sql disk get.
type sqlDiskView struct {
	Instance string `json:"instance" yaml:"instance"`
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	SizeGB   int64  `json:"size_gb" yaml:"size_gb"`
	Type     string `json:"type" yaml:"type"`
	// AutoResize says the disk grows as it fills up, to AutoResizeLimitGB
	// at most: 0 is no limit.
	AutoResize        bool  `json:"auto_resize" yaml:"auto_resize"`
	AutoResizeLimitGB int64 `json:"auto_resize_limit_gb" yaml:"auto_resize_limit_gb"`
	// MinimumSizeGB is the smallest size the disk can be shrunk to now, nil
	// when Cloud SQL does not say (Note tells why).
	MinimumSizeGB *int64 `json:"minimum_size_gb" yaml:"minimum_size_gb"`
	// EstimatedTime is how long Google Cloud expects a shrink to take,
	// "20 minutes".
	EstimatedTime string `json:"estimated_time,omitempty" yaml:"estimated_time,omitempty"`
	Note          string `json:"note,omitempty" yaml:"note,omitempty"`
}

// sqlEstimateRE finds the estimate in the message that comes with the
// smallest size: "The estimated operation time is 20 minutes."
var sqlEstimateRE = regexp.MustCompile(`(?i)estimated\s+operation\s+time\s+is\s+([^.]*[^.\s])`)

// sqlSharedCoreTiers are the tiers whose disk Cloud SQL does not shrink.
var sqlSharedCoreTiers = []string{"db-f1-micro", "db-g1-small"}

// sqlInstalledVersion is the version an instance runs, the minor one when
// Cloud SQL says it: MYSQL_8_0_41.
func sqlInstalledVersion(in *sqladmin.DatabaseInstance) string {
	return cmp.Or(in.DatabaseInstalledVersion, in.DatabaseVersion)
}

// noShrink says why the disk of the instance cannot be shrunk as things
// are, or why its smallest size is not known: "" when nothing is in the
// way.
func (l *locatedSQL) noShrink() string {
	v := l.view()
	switch {
	case v.Stopped:
		return fmt.Sprintf("it is stopped, and Cloud SQL shrinks the disk of a running instance only: start it with `polyctl gcp sql instance start %s`", l.ref())
	case l.inst.InstanceType == sqlReadPool:
		return "it is a read pool, and Cloud SQL does not shrink the disks of those"
	case slices.Contains(sqlSharedCoreTiers, v.Tier):
		return fmt.Sprintf("its tier, %s, shares a core, and Cloud SQL does not shrink the disk of such an instance", v.Tier)
	}
	return ""
}

// disk reads the disk of the instance and how small it can get.
func (l *locatedSQL) disk(ctx context.Context) (sqlDiskView, error) {
	v := l.view()
	d := sqlDiskView{Instance: v.Name, Profile: v.Profile, Project: v.Project, SizeGB: v.DiskSizeGB, Type: v.DiskType,
		AutoResize: v.DiskAutoResize, AutoResizeLimitGB: v.DiskAutoResizeLimitGB}
	if v.Replica {
		d.Note = fmt.Sprintf("it is a read replica: its disk can get as small as the one of its primary, %s, is", orNone(v.Primary))
		return d, nil
	}
	if d.Note = l.noShrink(); d.Note != "" {
		return d, nil
	}
	call := l.c.sql.Projects.Instances.GetDiskShrinkConfig(l.c.project, v.Name)
	l.c.asProject(call)
	res, err := call.Context(ctx).Do()
	if err != nil {
		return d, l.c.sqlErr(err)
	}
	if res.MinimalTargetSizeGb > 0 {
		d.MinimumSizeGB = &res.MinimalTargetSizeGb
	} else {
		d.Note = "Cloud SQL does not say how small the disk can get"
	}
	if m := sqlEstimateRE.FindStringSubmatch(res.Message); m != nil {
		d.EstimatedTime = strings.Join(strings.Fields(m[1]), " ")
	}
	return d, nil
}

// roomy is a size that leaves the room Google recommends above the
// smallest one: 100GB or 20 percent, whichever is more. 0 when that is not
// smaller than the disk is.
func (d sqlDiskView) roomy() int64 {
	if d.MinimumSizeGB == nil {
		return 0
	}
	size := *d.MinimumSizeGB + max(100, (*d.MinimumSizeGB+4)/5)
	if size >= d.SizeGB {
		return 0
	}
	return size
}

func newSQLDiskCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "disk",
		Short: "Show and shrink the disk of an instance",
		Long: help(docSQLDisk,
			`Show how large the disk of a Cloud SQL instance is and how small it can
get, and shrink it.`,
			`How large a disk may grow by itself is a setting of the instance:
"sql instance update --disk-auto-resize-limit".`),
	}
	cmd.AddCommand(sqlDiskGetCmd(rt), sqlDiskShrinkCmd(rt))
	return cmd
}

func sqlDiskGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <instance>",
		Short: "Show the disk of an instance and how small it can get",
		Long: help(docSQLDisk,
			`Show the disk of a Cloud SQL instance: its size, how large it may grow by
itself, the smallest size it can be shrunk to now, and how long Google
Cloud expects that to take.`,
			`Cloud SQL works the smallest size out from what the disk holds. It does
not say it for a read replica, whose disk can get as small as the one of
its primary, nor for an instance that is stopped.`,
			sqlArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql disk get db-1

  # the smallest size, for a script
  polyctl gcp sql disk get db-1 -o json | jq .minimum_size_gb`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			d, err := l.disk(ctx)
			if err != nil {
				return err
			}
			title := fmt.Sprintf("disk of Cloud SQL instance %s %s", l.name(), l.target().Via())
			return rt.RenderTitled(title, d, func() output.Grid {
				smallest := "not known"
				if d.MinimumSizeGB != nil {
					smallest = gb(*d.MinimumSizeGB)
				}
				return output.KV("size", gb(d.SizeGB), "type", dash(d.Type), "grows by itself", l.view().grows(),
					"smallest size", smallest, "time to shrink", dash(d.EstimatedTime), "note", dash(d.Note))
			})
		},
	}
}

// gb writes a size of a Cloud SQL disk: "200GB".
func gb(n int64) string { return strconv.FormatInt(n, 10) + "GB" }

var sqlSizeRE = regexp.MustCompile(`^([0-9]{1,6})\s*(?:[gG][bB]?)?$`)

// parseSQLSize reads the size of a disk in GB: "200", "200GB".
func parseSQLSize(s, arg string) (int64, error) {
	m := sqlSizeRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, app.UsageErrf("%s %q is not a size in GB, such as 200", arg, s)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return n, nil
}

// shrinksTo checks the size a disk is to be shrunk to.
func (d sqlDiskView) shrinksTo(size int64) error {
	switch {
	case size > d.SizeGB:
		return app.UsageErrf("the disk of Cloud SQL instance %s has %s: %s is no smaller", d.Instance, gb(d.SizeGB), gb(size))
	case d.MinimumSizeGB != nil && size < *d.MinimumSizeGB:
		return app.UsageErrf("the disk of Cloud SQL instance %s can be shrunk to %s now, not to %s", d.Instance, gb(*d.MinimumSizeGB), gb(size))
	case size < sqlMinDiskGB:
		return app.UsageErrf("the smallest disk of a Cloud SQL instance has %s, not %s", gb(sqlMinDiskGB), gb(size))
	}
	return nil
}

func sqlDiskShrinkCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "shrink <instance> [<GB>]",
		Short: "Make the disk of an instance smaller, which takes it down",
		Long: help(docSQLDisk,
			`Make the disk of a Cloud SQL instance smaller, in place: the instance
keeps its name, its addresses and its data.`,
			`Downtime:
  The instance is down while its disk is shrunk, for as long as "sql disk
  get" says, and takes no other operation then, such as a backup. Stop
  what uses the database before, not the instance: it has to run.`,
			`The size:
  <GB> is the new size, no less than the smallest size "sql disk get"
  shows. Google recommends to leave room: 100GB or 20 percent more than
  the data takes, whichever is more.`,
			`A read replica gets the size of its primary: shrink the primary first,
then the replica, without <GB>.`,
			sqlArgHelp,
			confirmHelp(`  Without <GB> you are asked for the size. You confirm the shrink.`)),
		Example: `  polyctl gcp sql disk shrink db-1 200

  # start it and look after it later
  polyctl gcp sql disk shrink db-1 200 --yes --no-wait
  polyctl gcp sql operation list db-1

  # a read replica, once its primary is shrunk
  polyctl gcp sql disk shrink db-1-replica`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			var size int64
			if len(args) > 1 {
				if size, err = parseSQLSize(args[1], "<GB>"); err != nil {
					return err
				}
			}
			l, err := sqlArg(ctx, rt, args, "running Cloud SQL instance", func(in *sqladmin.DatabaseInstance) bool {
				return !sqlInstanceFromAPI(in).Stopped
			})
			if err != nil {
				return err
			}
			if why := l.noShrink(); why != "" {
				return fmt.Errorf("the disk of Cloud SQL instance %s cannot be shrunk: %s", l.label(), why)
			}
			d, err := l.disk(ctx)
			if err != nil {
				return err
			}
			if size, err = l.shrinkSize(ctx, rt, d, size); err != nil {
				return err
			}
			return runSQLDiskShrink(ctx, rt, l, d, size, wait, timeout)
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlShrinkTimeout)
	return cmd
}

// shrinkSize settles the new size of the disk d: size as given (0: not
// given), asked for on a terminal, or, of a read replica, the size of the
// disk of its primary.
func (l *locatedSQL) shrinkSize(ctx context.Context, rt *app.Runtime, d sqlDiskView, size int64) (int64, error) {
	v := l.view()
	if v.Replica {
		if size != 0 {
			return 0, app.UsageErrf("Cloud SQL instance %s is a read replica: its disk gets the size of the one of its primary, %s; leave out <GB>", v.Name, orNone(v.Primary))
		}
		p, err := l.c.sqlInstance(ctx, v.Primary)
		if err != nil {
			return 0, fmt.Errorf("the disk of %s, the primary of Cloud SQL instance %s, could not be read: %w", orNone(v.Primary), v.Name, err)
		}
		if p.InstanceType == sqlReplica {
			return 0, fmt.Errorf("the disk of Cloud SQL instance %s cannot be shrunk: it is a replica of a replica, %s, and Cloud SQL does not shrink the disks of those", v.Name, v.Primary)
		}
		size = sqlInstanceFromAPI(p).DiskSizeGB
		if size >= v.DiskSizeGB {
			rt.Infof("the disk of its primary, %s, has %s; to make both smaller, shrink that one first: polyctl gcp sql disk shrink %s", v.Primary, gb(size), l.refOf(v.Primary))
			return v.DiskSizeGB, nil
		}
		if has, gets := sqlInstalledVersion(l.inst), sqlInstalledVersion(p); has != gets {
			rt.Infof("warning: Cloud SQL makes the replica again for this, with the version of its primary: %s has %s and gets %s", v.Name, has, gets)
		}
		return size, nil
	}
	if size == 0 {
		if !rt.Interactive() {
			return 0, app.UsageErrf("<GB> is required: the new size of the disk; `polyctl gcp sql disk get %s` shows the smallest one", l.ref())
		}
		smallest := int64(sqlMinDiskGB)
		if d.MinimumSizeGB != nil {
			smallest = *d.MinimumSizeGB
		}
		if smallest >= d.SizeGB {
			return 0, app.NothingToDof("the disk of Cloud SQL instance %s cannot get smaller: it has %s, and %s is the smallest size now", v.Name, gb(d.SizeGB), gb(smallest))
		}
		def := ""
		if n := d.roomy(); n > 0 {
			def = strconv.FormatInt(n, 10)
		}
		in, err := rt.AskInput("<GB>", fmt.Sprintf("New size of the disk of %s in GB, %d or more (now %d)", l.titled(), smallest, d.SizeGB), def, func(s string) error {
			n, err := parseSQLSize(s, "<GB>")
			if err != nil || n < smallest || n >= d.SizeGB {
				return fmt.Errorf("a number of GB from %d to %d", smallest, d.SizeGB-1)
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
		if size, err = parseSQLSize(in, "<GB>"); err != nil {
			return 0, err
		}
	}
	return size, d.shrinksTo(size)
}

// runSQLDiskShrink says what a shrink takes, confirms it and shrinks the
// disk to size.
func runSQLDiskShrink(ctx context.Context, rt *app.Runtime, l *locatedSQL, d sqlDiskView, size int64, wait bool, timeout time.Duration) error {
	const event = "gcp.sql.disk.shrink"
	name, v := l.name(), l.view()
	res := l.resource() + "/disk"
	var plan platform.Plan
	if size == d.SizeGB {
		plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, ID: name, Desc: gb(size)})
		return rt.Ensure(ctx, event, l.target(), &plan)
	}
	plan.Add(platform.Step{Resource: res, Action: platform.Updated, ID: name, Desc: gb(d.SizeGB) + " -> " + gb(size), Apply: func(ctx context.Context) (platform.Change, error) {
		return l.shrinkDisk(ctx, size, wait, timeout)
	}})
	down := "warning: Cloud SQL instance " + name + " is down while its disk is shrunk, and restarts at the end"
	if d.EstimatedTime != "" {
		down += "; Google Cloud expects it to take " + d.EstimatedTime
	}
	rt.Infof("%s", down)
	if n := d.roomy(); n > size {
		rt.Infof("note: %s leaves little room: Google recommends 100GB or 20 percent more than the data takes, whichever is more (%s here)", gb(size), gb(n))
	}
	if !v.Replica {
		l.sayNewestBackup(ctx, rt)
	}
	question := fmt.Sprintf("Take Cloud SQL instance %s down and shrink its disk from %s to %s?", l.label(), gb(d.SizeGB), gb(size))
	if err := askAndEnsure(ctx, rt, event, l.target(), &plan, question, "the disk of Cloud SQL instance "+name+" was not shrunk"); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the disk of Cloud SQL instance %s is being shrunk; `polyctl gcp sql operation list %s` shows how it goes", name, l.ref())
	}
	if v.DiskAutoResize && v.DiskAutoResizeLimitGB == 0 && !v.Replica {
		rt.Infof("note: the disk may grow again without a limit; `polyctl gcp sql instance update %s --disk-auto-resize-limit <GB>` sets one", l.ref())
	}
	for _, r := range v.Replicas {
		rt.Infof("its read replica %s keeps the disk it has: polyctl gcp sql disk shrink %s", sqlNameOf(r), l.refOf(sqlNameOf(r)))
	}
	return nil
}

// shrinkDisk shrinks the disk of the instance to size; a read replica
// takes the size of its primary and is sent none.
func (l *locatedSQL) shrinkDisk(ctx context.Context, size int64, wait bool, timeout time.Duration) (platform.Change, error) {
	req := &sqladmin.PerformDiskShrinkContext{TargetSizeGb: size}
	if v := l.view(); v.Replica {
		// The request names no size: the one that was confirmed must still
		// be the size of the primary.
		p, err := l.c.sqlInstance(ctx, v.Primary)
		if err != nil {
			return platform.Change{}, err
		}
		if now := sqlInstanceFromAPI(p).DiskSizeGB; now != size {
			return platform.Change{}, fmt.Errorf("the disk of %s, the primary of Cloud SQL instance %s, has %s by now, not %s: the replica was not shrunk; run the command again", v.Primary, v.Name, gb(now), gb(size))
		}
		req.TargetSizeGb = 0
	}
	call := l.c.sql.Projects.Instances.PerformDiskShrink(l.c.project, l.name(), req)
	l.c.asProject(call)
	op, err := call.Context(ctx).Do()
	return l.c.finishSQLOp(ctx, op, err, l.resource(), "shrunk", wait, timeout)
}

// ------------------------------------------------------------ operations

// sqlOperationView is the output shape of an operation on a Cloud SQL
// instance. Who asked for it is left out.
type sqlOperationView struct {
	ID       string `json:"id" yaml:"id"`
	Instance string `json:"instance" yaml:"instance"`
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	// Type is what it does (UPDATE, BACKUP_VOLUME, ...), Status PENDING,
	// RUNNING or DONE; a DONE one that failed has Error.
	Type       string `json:"type" yaml:"type"`
	Status     string `json:"status" yaml:"status"`
	Error      string `json:"error,omitempty" yaml:"error,omitempty"`
	InsertTime string `json:"insert_time,omitempty" yaml:"insert_time,omitempty"`
	StartTime  string `json:"start_time,omitempty" yaml:"start_time,omitempty"`
	EndTime    string `json:"end_time,omitempty" yaml:"end_time,omitempty"`
}

func sqlOperationFromAPI(op *sqladmin.Operation) sqlOperationView {
	return sqlOperationView{ID: op.Name, Instance: op.TargetId, Type: op.OperationType, Status: op.Status, Error: sqlOpErrors(op),
		InsertTime: op.InsertTime, StartTime: op.StartTime, EndTime: op.EndTime}
}

// took is how long the operation has been running, or ran.
func (v sqlOperationView) took() string {
	from, to := parseAPITime(v.StartTime), parseAPITime(v.EndTime)
	if from.IsZero() {
		return "-"
	}
	if to.IsZero() {
		to = instanceClock.Now()
	}
	return max(to.Sub(from), 0).Round(time.Second).String()
}

func newSQLOperationCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "operation",
		Short: "Show what is running on an instance, and what ran",
		Long: help(docSQLOperations,
			`Every change of a Cloud SQL instance is an operation: a restart, a
backup, a disk that is shrunk. list shows the newest ones, which of them
is still running, and why one failed.`),
	}
	cmd.AddCommand(sqlOperationListCmd(rt))
	return cmd
}

func sqlOperationListCmd(rt *app.Runtime) *cobra.Command {
	var limit int64
	cmd := &cobra.Command{
		Use:   "list <instance>",
		Short: "List the newest operations of a Cloud SQL instance",
		Long: help(docSQLOperations,
			`List the newest operations of a Cloud SQL instance, newest first: what
each one does, whether it is waiting, running or done, how long it has
been running or took, and why it failed when it did.`,
			`Look here after a command with --no-wait, or to see how long a disk has
been shrinking. Cloud SQL gives no percentage. A shrink is an UPDATE.`,
			sqlArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql operation list db-1

  # the newest one, as JSON
  polyctl gcp sql operation list db-1 --limit 1 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if limit < 1 || limit > 500 {
				return app.UsageErrf("--limit must be 1 to 500, got %d", limit)
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			rows, more, err := l.operations(ctx, limit)
			if err != nil {
				return err
			}
			title := fmt.Sprintf("%s of Cloud SQL instance %s %s", output.CountOrNo(len(rows), "operation", "operations", "operations"), l.name(), l.target().Via())
			if more {
				title = fmt.Sprintf("the newest %s of Cloud SQL instance %s %s (--limit shows more)", output.Count(len(rows), "operation", "operations"), l.name(), l.target().Via())
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"TYPE", "STATUS", "STARTED", "ENDED", "TOOK", "ID", "ERROR"}, Empty: "no operations", Optional: []string{"ERROR"}}
				for _, v := range rows {
					g.Rows = append(g.Rows, []string{v.Type, v.Status, dash(v.StartTime), dash(v.EndTime), v.took(), v.ID, dash(v.Error)})
				}
				return g
			})
		},
	}
	cmd.Flags().Int64Var(&limit, "limit", 20, "how many operations to show, 1 to 500")
	app.FlagValue(cmd.Flags(), "limit", "count")
	return cmd
}

// operations lists the limit newest operations of the instance, newest
// first as the API gives them; more says there are older ones.
func (l *locatedSQL) operations(ctx context.Context, limit int64) (rows []sqlOperationView, more bool, err error) {
	rows = []sqlOperationView{}
	page := ""
	for int64(len(rows)) < limit {
		call := l.c.sql.Operations.List(l.c.project).Instance(l.name()).MaxResults(limit - int64(len(rows)))
		if page != "" {
			call = call.PageToken(page)
		}
		l.c.asProject(call)
		res, err := call.Context(ctx).Do()
		if err != nil {
			return nil, false, l.c.sqlErr(err)
		}
		for _, op := range res.Items {
			if op == nil {
				continue
			}
			if int64(len(rows)) == limit {
				return rows, true, nil
			}
			v := sqlOperationFromAPI(op)
			v.Instance, v.Profile, v.Project = l.name(), l.profile, l.c.project
			rows = append(rows, v)
		}
		if page = res.NextPageToken; page == "" {
			return rows, false, nil
		}
	}
	return rows, true, nil
}
