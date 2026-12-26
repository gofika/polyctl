package gcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A restore drill: a backup of a Cloud SQL instance, or the instance as it
// was at one moment, becomes a new instance, which is deleted once the
// drill is done. polyctl never restores into an instance that exists.

// sqlRestoreTimeout bounds the wait for a restore, a clone or a deletion.
const sqlRestoreTimeout = time.Hour

// sqlInstanceFree checks that the project of c holds no instance called
// name: a restore makes a new instance and never overwrites one.
func (c *client) sqlInstanceFree(ctx context.Context, name string) error {
	_, err := c.sqlInstance(ctx, name)
	switch {
	case err == nil:
		return fmt.Errorf("%w: a Cloud SQL instance called %s exists %s: a restore makes a new instance and never overwrites one; pass another <new-instance>",
			platform.ErrInvalidInput, name, c.at("").Via())
	case absent(err):
		return nil
	}
	return err
}

// restoreSQLBackup restores a backup of the project (its name,
// projects/<p>/backups/<id>) into a new instance called target, which
// takes the settings of the instance the backup is of, but for its database
// flags and its backup settings: Cloud SQL sets those to its defaults.
func (c *client) restoreSQLBackup(ctx context.Context, backup, target string, wait bool, timeout time.Duration) error {
	// The empty settings are what makes Cloud SQL create the instance.
	req := &sqladmin.InstancesRestoreBackupRequest{Backup: backup, RestoreInstanceSettings: &sqladmin.DatabaseInstance{}}
	call := c.sql.Instances.RestoreBackup(c.project, target, req)
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return c.sqlErr(err)
	}
	if !wait {
		return nil
	}
	_, err = c.waitSQLOp(ctx, op, "sql-instance/"+target, "restored", timeout)
	return err
}

// cloneSQLInstance makes a new instance called target of source as it was
// at moment (RFC 3339).
func (c *client) cloneSQLInstance(ctx context.Context, source, target, moment string, wait bool, timeout time.Duration) error {
	req := &sqladmin.InstancesCloneRequest{CloneContext: &sqladmin.CloneContext{DestinationInstanceName: target, PointInTime: moment}}
	call := c.sql.Instances.Clone(c.project, source, req)
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return c.sqlErr(err)
	}
	if !wait {
		return nil
	}
	_, err = c.waitSQLOp(ctx, op, "sql-instance/"+target, "restored", timeout)
	return err
}

// deleteSQLInstance deletes an instance of the project.
func (c *client) deleteSQLInstance(ctx context.Context, name string, wait bool, timeout time.Duration) error {
	call := c.sql.Instances.Delete(c.project, name)
	c.asProject(call)
	op, err := call.Context(ctx).Do()
	if err != nil {
		return c.sqlErr(err)
	}
	if !wait {
		return nil
	}
	_, err = c.waitSQLOp(ctx, op, "sql-instance/"+name, "deleted", timeout)
	return err
}

// sqlFlagNames are the names of the database flags set on an instance.
func sqlFlagNames(in *sqladmin.DatabaseInstance) []string {
	if in.Settings == nil {
		return nil
	}
	var names []string
	for _, f := range in.Settings.DatabaseFlags {
		names = append(names, f.Name)
	}
	return names
}

// sqlRestoreName names the instance of a restore after the instance it
// comes from and the UTC time: db-1-restore-20260102-0304. source is cut
// to fit the 63 characters polyctl keeps such a name within.
func sqlRestoreName(source string) string {
	return withSuffix(source, "-restore-"+instanceClock.Now().UTC().Format("20060102-1504"))
}

// sqlLatest is the --backup value for the newest successful backup.
const sqlLatest = "latest"

// sqlSource is what a restore takes: a backup, or a moment (RFC 3339).
type sqlSource struct {
	backup *sqlBackupView
	moment string
}

// String says the source in a report: "backup 17... of db-1 (AUTOMATED,
// 2026-01-01T18:05:00Z)", "db-1 as it was at 2026-01-02T03:04:05Z".
func (s sqlSource) String(instance string) string {
	if s.backup != nil {
		return fmt.Sprintf("backup %s of %s (%s, %s)", s.backup.ID, instance, s.backup.Type, s.backup.StartTime)
	}
	return fmt.Sprintf("%s as it was at %s", instance, s.moment)
}

// sqlMoment reads a --point-in-time: RFC 3339, in the past. It is sent in
// UTC.
func sqlMoment(s string) (string, error) {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return "", app.UsageErrf("--point-in-time %q is not a moment: write it as RFC 3339, such as 2026-01-02T03:04:05Z", s)
	}
	if !t.Before(instanceClock.Now()) {
		return "", app.UsageErrf("--point-in-time %s is not in the past", s)
	}
	return t.UTC().Format(time.RFC3339), nil
}

// sqlRestoreSource finds what to restore: the backup --backup names (its
// id, or "latest"), the moment of --point-in-time, or, on a terminal
// without either, a choice among the successful backups and a moment.
func sqlRestoreSource(ctx context.Context, rt *app.Runtime, l *locatedSQL, backup, moment string) (sqlSource, error) {
	name := l.name()
	pitr := l.view().Backup.PointInTimeRecovery
	if moment != "" {
		at, err := sqlMoment(moment)
		if err != nil {
			return sqlSource{}, err
		}
		if !pitr {
			return sqlSource{}, app.UsageErrf("Cloud SQL instance %s has point-in-time recovery off: restore one of its backups with --backup <id|latest>", name)
		}
		return sqlSource{moment: at}, nil
	}
	if backup == "" && !rt.Interactive() {
		return sqlSource{}, app.UsageErrf("what to restore is required: pass --backup <id|latest> or --point-in-time <time>")
	}
	backups, err := l.c.sqlBackups(ctx, rt, l.profile, name)
	if err != nil {
		return sqlSource{}, err
	}
	l.noteVault(rt)
	pick := func(b *sqlBackupView) (sqlSource, error) {
		switch {
		case b.Status != sqlBackupSuccessful:
			return sqlSource{}, fmt.Errorf("backup %s of Cloud SQL instance %s is %s: only a SUCCESSFUL backup is restored", b.ID, name, b.Status)
		case b.Name == "":
			return sqlSource{}, fmt.Errorf("backup %s of Cloud SQL instance %s is not in the project's list of backups, which names it for a restore into a new instance; run again with --verbose for why",
				b.ID, name)
		}
		return sqlSource{backup: b}, nil
	}
	switch {
	case backup == sqlLatest:
		b := newestBackup(backups, sqlBackupSuccessful)
		if b == nil {
			return sqlSource{}, fmt.Errorf("%w: a successful backup of Cloud SQL instance %s %s", platform.ErrNotFound, name, l.target().Via())
		}
		return pick(b)
	case backup != "":
		for i := range backups {
			if backups[i].ID == backup {
				return pick(&backups[i])
			}
		}
		return sqlSource{}, fmt.Errorf("%w: backup %q of Cloud SQL instance %s %s; `polyctl gcp sql backup list %s` shows the ids", platform.ErrNotFound, backup, name, l.target().Via(), name)
	}
	const aMoment = "moment"
	var opts []prompt.Option
	for _, b := range backups {
		if b.Status == sqlBackupSuccessful {
			opts = append(opts, prompt.Option{Label: prompt.Cells(b.StartTime, b.Type, dash(storedSize(b.SizeBytes)), b.Description), Value: b.ID})
		}
	}
	if pitr {
		opts = append(opts, prompt.Option{Label: "A moment within the logs kept (point-in-time recovery)", Value: aMoment})
	}
	if len(opts) == 0 {
		return sqlSource{}, fmt.Errorf("%w: Cloud SQL instance %s has no successful backup and point-in-time recovery off: there is nothing to restore", platform.ErrNotFound, name)
	}
	v, err := rt.Choose(app.Choice{Title: "What to restore of " + name, Arg: "--backup or --point-in-time", Options: opts})
	if err != nil {
		return sqlSource{}, err
	}
	if v != aMoment {
		for i := range backups {
			if backups[i].ID == v {
				return pick(&backups[i])
			}
		}
	}
	at, err := rt.AskInput("--point-in-time", "Moment to restore, as RFC 3339 (such as 2026-01-02T03:04:05Z)", "", func(s string) error {
		_, err := sqlMoment(s)
		return err
	})
	if err != nil {
		return sqlSource{}, err
	}
	at, err = sqlMoment(at)
	return sqlSource{moment: at}, err
}

func sqlInstanceRestoreCmd(rt *app.Runtime) *cobra.Command {
	var backup, moment string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "restore <instance> [<new-instance>]",
		Short: "Restore a Cloud SQL backup or moment into a new instance",
		Long: help(docSQLRestore,
			`Restore a backup of a Cloud SQL instance, or the instance as it was at
one moment, into a new instance: a restore drill. The instance the data
comes from is not touched, and none is ever overwritten: a
<new-instance> that exists is refused.`,
			`What to restore:
  --backup takes the id of a backup, or "latest" for the newest
  successful one. --point-in-time takes a moment within the logs kept,
  as RFC 3339; the instance needs point-in-time recovery.`,
			`The new instance:
  It gets the settings of the instance (tier, region, network), an
  address of its own, and the databases and users. From a backup, its
  database flags and backup settings are the defaults of Cloud SQL.
  Without <new-instance> it is named after the instance and the UTC
  time. It is billed like the instance until you delete it with "sql
  instance delete".`,
			sqlArgHelp,
			`On a terminal you choose a backup from the list, or a moment, and
confirm the new instance. Scripts pass --backup or --point-in-time
(exit code 2 without one), and --yes.`),
		Example: `  # a drill with the newest backup
  polyctl gcp sql instance restore db-1 --backup latest --yes

  # one backup, into an instance you name
  polyctl gcp sql instance restore db-1 db-1-drill --backup 1767290700000

  # the instance as it was at one moment
  polyctl gcp sql instance restore db-1 --point-in-time 2026-01-02T03:04:05Z`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if backup != "" && moment != "" {
				return app.UsageErrf("--backup and --point-in-time are two ways to say what to restore: pass one")
			}
			target := strings.TrimSpace(app.Arg(args, 1))
			if target != "" {
				if err := checkSQLName(target, "<new-instance>"); err != nil {
					return err
				}
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			var first []string
			if len(args) > 0 {
				first = args[:1]
			}
			l, err := sqlArg(ctx, rt, first, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			src, err := sqlRestoreSource(ctx, rt, l, strings.TrimSpace(backup), moment)
			if err != nil {
				return err
			}
			if target == "" {
				target = sqlRestoreName(l.name())
			}
			if err := l.c.sqlInstanceFree(ctx, target); err != nil {
				return err
			}
			return runSQLRestore(ctx, rt, l, src, target, wait, timeout)
		},
	}
	f := cmd.Flags()
	f.StringVar(&backup, "backup", "", `backup to restore: its id, or "latest" for the newest successful one`)
	f.StringVar(&moment, "point-in-time", "", "moment to restore the instance as it was at, such as 2026-01-02T03:04:05Z")
	app.FlagValue(f, "backup", "id|latest")
	app.FlagValue(f, "point-in-time", "time")
	app.AddWaitFlags(cmd, &wf, true, sqlRestoreTimeout)
	return cmd
}

// runSQLRestore confirms and makes the new instance, then says where it is
// and how to delete it.
func runSQLRestore(ctx context.Context, rt *app.Runtime, l *locatedSQL, src sqlSource, target string, wait bool, timeout time.Duration) error {
	name, v := l.name(), l.view()
	detail := "from " + src.String(name)
	res := "sql-instance/" + target
	var plan platform.Plan
	plan.Add(platform.Step{Resource: res, Action: platform.Created, ID: target, Desc: detail, Apply: func(ctx context.Context) (platform.Change, error) {
		// Again, right before the request: an instance of that name made
		// while the question was open must not be restored into.
		err := l.c.sqlInstanceFree(ctx, target)
		if err != nil {
			return platform.Change{}, err
		}
		if src.backup != nil {
			err = l.c.restoreSQLBackup(ctx, src.backup.Name, target, wait, timeout)
		} else {
			err = l.c.cloneSQLInstance(ctx, name, target, src.moment, wait, timeout)
		}
		return platform.Change{}, err
	}})
	rt.Infof("new Cloud SQL instance %s %s, %s", target, l.target().Via(), detail)
	rt.Infof("  it gets the settings of %s (%s, %s) and is billed like it until it is deleted", name, v.Tier, v.Region)
	if src.backup != nil {
		// A restore of a backup, unlike a clone, leaves these out.
		rt.Infof("  its backup settings are the defaults of Cloud SQL")
		if flags := sqlFlagNames(l.inst); len(flags) > 0 {
			rt.Infof("  the database flags of %s are not set on it: %s", name, strings.Join(flags, ", "))
		}
	}
	rt.Infof("  Cloud SQL instance %s is not touched", name)
	if !rt.DryRun() {
		ok, err := rt.Confirm(ctx, fmt.Sprintf("Create Cloud SQL instance %s %s?", target, detail), false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("nothing was restored")
		}
	}
	if err := rt.Ensure(ctx, "gcp.sql.instance.restore", l.target(), &plan); err != nil || rt.DryRun() {
		return err
	}
	if !wait {
		rt.Infof("the restore into Cloud SQL instance %s is requested; `polyctl gcp sql instance get %s` shows it once it is there", target, target)
	} else if in, err := l.c.sqlInstance(ctx, target); err == nil {
		nv := sqlInstanceFromAPI(in)
		rt.Infof("Cloud SQL instance %s is %s, private ip %s", target, nv.State, orNone(strings.Join(nv.PrivateIPs, ", ")))
	}
	rt.Infof("when the drill is done, delete it: polyctl gcp sql instance delete %s", target)
	return nil
}

// ------------------------------------------------------------ delete

func sqlInstanceDeleteCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <instance>",
		Short: "Delete a Cloud SQL instance",
		Long: help(docSQLDelete,
			`Delete a Cloud SQL instance with its data, such as the instance of a
restore drill once the drill is done. This cannot be undone.`,
			`What is refused:
  - an instance with deletion protection: switch it off first with "sql
    instance update --deletion-protection=false"
  - an instance that has read replicas: delete them first`,
			sqlArgHelp,
			confirmHelp(`  The instance is shown with what becomes of its backups (kept, or
  deleted with it) and whether a final backup is taken, and you confirm
  the deletion.`)),
		Example: `  polyctl gcp sql instance delete db-1-restore-20260102-0304

  # in a script: without the question
  polyctl gcp sql instance delete db-1-restore-20260102-0304 --yes

  # show what would be deleted, and delete nothing
  polyctl gcp sql instance delete db-1-restore-20260102-0304 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", func(in *sqladmin.DatabaseInstance) bool {
				return in.Settings == nil || !in.Settings.DeletionProtectionEnabled
			})
			if err != nil {
				return err
			}
			name, v := l.name(), l.view()
			switch {
			case v.DeletionProtection:
				return fmt.Errorf("Cloud SQL instance %s has deletion protection: switch it off first (`polyctl gcp sql instance update %s --deletion-protection=false`)", l.label(), name)
			case len(v.Replicas) > 0:
				return fmt.Errorf("Cloud SQL instance %s has read replicas (%s): delete them first", l.label(), strings.Join(v.Replicas, ", "))
			}
			target := l.target()
			rt.Infof("Cloud SQL instance %s %s", name, target.Via())
			rt.Infof("  version     %s, %s, %dGB", v.DatabaseVersion, v.Tier, v.DiskSizeGB)
			rt.Infof("  state       %s", v.State)
			rt.Infof("  private ip  %s", orNone(strings.Join(v.PrivateIPs, ", ")))
			rt.Infof("  created     %s", dash(v.CreateTime))
			switch b := v.Backup; {
			case b.Enhanced:
				rt.Infof("  its enhanced backups stay in their backup vault, for as long as the backup plan keeps them")
			case b.RetainedAfterDelete && b.FinalBackup:
				rt.Infof("  its backups are kept, and a final backup is taken")
			case b.RetainedAfterDelete:
				rt.Infof("  its backups are kept; no final backup is taken")
			case b.FinalBackup:
				rt.Infof("  WARNING: its backups are deleted with it; a final backup is taken")
			default:
				rt.Infof("  WARNING: its backups are deleted with it and no final backup is taken: its data is gone for good")
			}
			ch := platform.Change{Resource: l.resource(), Action: platform.Deleted, ID: name, Detail: fmt.Sprintf("%s, %s", v.DatabaseVersion, v.Tier)}
			if done, err := rt.WouldWrite(target, ch); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete Cloud SQL instance %s?", l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("Cloud SQL instance %s was not deleted", name)
			}
			if err := l.c.deleteSQLInstance(ctx, name, wait, timeout); err != nil {
				return err
			}
			if !wait {
				ch.Detail += "; requested"
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch}})
		},
	}
	app.AddWaitFlags(cmd, &wf, true, sqlRestoreTimeout)
	return cmd
}
