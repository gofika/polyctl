package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The backups a command works on: those of an instance, or the ones an
// instance left when it was deleted. The project lists the latter; the
// instance they belong to is known from what they remember of it.

// sqlDeletedFlag is the flag that names a deleted instance.
const sqlDeletedFlag = "deleted"

// sqlDeletedHelp says what the <instance> of a command on backups takes.
const sqlDeletedHelp = `<instance> is the name of a Cloud SQL instance, or of a deleted one that
left backups; polyctl finds it in every enabled project. --deleted means
the deleted one when its name is in use again. On a terminal, leave
<instance> out to choose from a list.`

// sqlBackupFromAPI flattens a backup the project lists; Profile and
// Project are the caller's.
func sqlBackupFromAPI(b *sqladmin.Backup) sqlBackupView {
	v := sqlBackupView{ID: lastSegment(b.Name), Instance: b.Instance, Type: b.Type, Status: b.State, SizeBytes: b.MaxChargeableBytes, Location: b.Location,
		ExpiryTime: b.ExpiryTime, Description: b.Description, Name: b.Name, InstanceDeletedAt: b.InstanceDeletionTime, run: lastSegment(b.BackupRun), of: b.InstanceSettings}
	if b.BackupInterval != nil {
		v.StartTime, v.EndTime = b.BackupInterval.StartTime, b.BackupInterval.EndTime
	}
	if b.Error != nil {
		v.Error = strings.TrimSpace(b.Error.Code + " " + b.Error.Message)
	}
	return v
}

// is reports whether id names the backup: by the id shown, by its name
// in the project, or by the id of its backup run.
func (v sqlBackupView) is(id string) bool {
	return id != "" && slices.Contains([]string{v.ID, v.Name, v.run, lastSegment(v.Name)}, id)
}

// projectSQLBackups lists the backups of the project, or those of the
// instances called instance. unreachable are the regions whose backups the
// answer leaves out.
func (c *client) projectSQLBackups(ctx context.Context, instance string) (out []*sqladmin.Backup, unreachable []string, err error) {
	call := c.sql.Backups.ListBackups("projects/" + c.project)
	if instance != "" {
		call = call.Filter("instance:" + instance)
	}
	c.asProject(call)
	err = call.Pages(ctx, func(l *sqladmin.ListBackupsResponse) error {
		for _, b := range l.Backups {
			if b != nil && (instance == "" || b.Instance == instance) {
				out = append(out, b)
			}
		}
		unreachable = addUnreachable(unreachable, l.Warnings)
		return nil
	})
	if err != nil {
		return nil, nil, c.sqlErr(err)
	}
	return out, unreachable, nil
}

// leftBackups are the backups the deleted instances of a project that had
// one name left, newest first.
type leftBackups struct {
	c       *client
	profile string
	name    string
	backups []sqlBackupView
	// unread are the regions whose backups could not be listed.
	unread []string
}

// located is the deleted instance, as far as its newest backup remembers
// it: its settings, not its state or its addresses.
func (d leftBackups) located() *locatedSQL {
	in := &sqladmin.DatabaseInstance{Name: d.name}
	for _, b := range d.backups {
		if b.of != nil {
			in.Region, in.DatabaseVersion, in.Settings = b.of.Region, b.of.DatabaseVersion, b.of.Settings
			break
		}
	}
	return &locatedSQL{c: d.c, profile: d.profile, inst: in}
}

func (d leftBackups) label() string {
	return prompt.Cells(d.name, "deleted "+strings.Join(deletedOn(d.backups), " and "), output.Count(len(d.backups), "backup", "backups"), "project "+d.c.project, "gcp/"+d.profile)
}

// set is what a command on the backups works with. Instances of one name
// that were deleted one after the other are told apart by the day only, so
// it says that there were several.
func (d leftBackups) set(rt *app.Runtime) *sqlBackupSet {
	if on := deletedOn(d.backups); len(on) > 1 {
		rt.Infof("note: %d instances called %s were deleted, on %s: these are the backups of all of them", len(on), d.name, strings.Join(on, " and "))
	}
	l := d.located()
	l.byProject = pinnedProject(rt) != ""
	return &sqlBackupSet{locatedSQL: l, deleted: true, backups: d.backups, unread: d.unread}
}

// deletions are the times the instances of backups were deleted, one for
// each instance, "" for one that exists.
func deletions(backups []sqlBackupView) []string {
	var at []string
	for _, b := range backups {
		if !slices.ContainsFunc(at, func(t string) bool { return sameDeletion(t, b.InstanceDeletedAt) }) {
			at = append(at, b.InstanceDeletedAt)
		}
	}
	return at
}

// sameDeletion reports whether two backups with these deletion times are of
// one instance. The times need not be equal to the second; another instance
// of the name is not made and deleted within a few minutes.
func sameDeletion(a, b string) bool {
	return a == b || a != "" && b != "" && parseAPITime(a).Sub(parseAPITime(b)).Abs() < 5*time.Minute
}

// deletedOn are the days of deletions.
func deletedOn(backups []sqlBackupView) []string {
	on := deletions(backups)
	for i, at := range on {
		on[i] = day(at)
	}
	return on
}

// day is the date of a time of the API.
func day(s string) string {
	if t := parseAPITime(s); !t.IsZero() {
		return t.UTC().Format(time.DateOnly)
	}
	return dash(s)
}

// leftBackupsNamed finds the backups that deleted instances called name
// (every one for "") left, in every enabled project of every selected GCP
// account.
func leftBackupsNamed(ctx context.Context, rt *app.Runtime, name string) ([]leftBackups, []string, error) {
	var out unreached
	hits, searched, missed, err := walkScopes(ctx, rt, "Cloud SQL backups", func(ctx context.Context, c *client, sc scope) ([]leftBackups, error) {
		list, unread, err := c.projectSQLBackups(ctx, name)
		if err != nil {
			return nil, err
		}
		if len(unread) > 0 {
			warnUnread(rt, sc, []string{"the backups of " + strings.Join(unread, ", ")})
			out.keep(sc, unread)
		}
		var found []leftBackups
		for _, b := range list {
			if b.InstanceDeletionTime == "" {
				continue
			}
			v := sqlBackupFromAPI(b)
			v.Profile, v.Project = sc.profile, c.project
			i := slices.IndexFunc(found, func(d leftBackups) bool { return d.name == b.Instance })
			if i < 0 {
				found = append(found, leftBackups{c: c, profile: sc.profile, name: b.Instance, unread: unread})
				i = len(found) - 1
			}
			found[i].backups = append(found[i].backups, v)
		}
		for _, d := range found {
			newestFirst(d.backups)
		}
		return found, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if missed == nil {
		missed = out.err()
	}
	if len(hits) == 0 && missed != nil {
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot list every backup of a deleted Cloud SQL instance: %w", missed))
	}
	slices.SortStableFunc(hits, func(a, b leftBackups) int {
		return cmp.Or(cmp.Compare(a.profile, b.profile), cmp.Compare(a.c.project, b.c.project), cmp.Compare(a.name, b.name))
	})
	return hits, searched, nil
}

// sqlBackupSet is the instance a command named, with its backups, newest
// first.
type sqlBackupSet struct {
	*locatedSQL
	// deleted says the instance is gone and left these backups.
	deleted bool
	backups []sqlBackupView
	// unread are the regions whose backups could not be listed.
	unread []string
}

// title names the instance in sentences: "Cloud SQL instance db-1",
// "deleted Cloud SQL instance db-1".
func (s *sqlBackupSet) title() string { return s.kind() + s.name() }

// kind is what title has before the name.
func (s *sqlBackupSet) kind() string {
	if s.deleted {
		return "deleted Cloud SQL instance "
	}
	return "Cloud SQL instance "
}

// find is the backup id names, or ErrNotFound with the command that lists
// them.
func (s *sqlBackupSet) find(id string) (*sqlBackupView, error) {
	for i := range s.backups {
		if s.backups[i].is(id) {
			return &s.backups[i], nil
		}
	}
	list := "polyctl gcp sql backup list " + s.name()
	if s.deleted {
		list += " --" + sqlDeletedFlag
	}
	return nil, fmt.Errorf("%w: backup %q of %s %s; `%s` shows the ids", platform.ErrNotFound, id, s.title(), s.target().Via(), list)
}

// sqlBackupsArg finds the instance of a command that works on backups, and
// reads them: <instance>, which may be a deleted one that left backups
// (only such a one with deleted), or, without it on a terminal, a pick
// among both. Without list the backups of an instance that exists are not
// read: a restore to a moment needs none, nor the right to list them.
func sqlBackupsArg(ctx context.Context, rt *app.Runtime, args []string, deleted, list bool) (*sqlBackupSet, error) {
	if len(args) == 0 {
		return pickSQLBackups(ctx, rt, deleted, list)
	}
	name := strings.TrimSpace(args[0])
	var gone error
	if !deleted {
		l, err := locateSQL(ctx, rt, name)
		if err == nil {
			return l.withBackups(ctx, rt, list)
		}
		if !errors.Is(err, platform.ErrNotFound) || errors.Is(err, platform.ErrUnanswered) {
			return nil, err
		}
		gone = err
	} else if err := checkSQLName(name, "<instance>"); err != nil {
		return nil, err
	}
	left, searched, err := leftBackupsNamed(ctx, rt, name)
	if err != nil && gone != nil {
		// The instance is not there, and whether it left backups cannot be
		// read: the first is the answer, the second goes with it.
		return nil, platform.Unanswered(fmt.Errorf("%w; %w", gone, err))
	}
	if err != nil {
		return nil, err
	}
	switch {
	case len(left) == 0 && gone != nil:
		return nil, fmt.Errorf("%w, nor a backup that a deleted instance of that name left", gone)
	case len(left) == 0:
		return nil, fmt.Errorf("%w: a backup that a deleted Cloud SQL instance %q left in %s", platform.ErrNotFound, name, strings.Join(searched, "; "))
	}
	cands := make([]cand, 0, len(left))
	for _, d := range left {
		cands = append(cands, cand{profile: d.profile, project: d.c.project, detail: output.Count(len(d.backups), "backup", "backups")})
	}
	d := left[0]
	if len(left) > 1 {
		if d, err = app.OneOf(rt, ambiguous("deleted Cloud SQL instance", name, cands, "", ""), left, leftBackups.label); err != nil {
			return nil, err
		}
	}
	if gone != nil {
		rt.Infof("note: Cloud SQL instance %s is deleted; these are the backups it left", name)
	}
	s := d.set(rt)
	s.byProject = s.byProject || len(left) > 1
	return s, nil
}

func (l *locatedSQL) withBackups(ctx context.Context, rt *app.Runtime, list bool) (*sqlBackupSet, error) {
	if !list {
		return &sqlBackupSet{locatedSQL: l}, nil
	}
	backups, err := l.c.sqlBackups(ctx, rt, l.profile, l.name())
	if err != nil {
		return nil, err
	}
	l.noteVault(rt)
	return &sqlBackupSet{locatedSQL: l, backups: backups}, nil
}

// pickSQLBackups asks for the instance on a terminal: those that exist,
// then the deleted ones that left backups (the latter only with deleted).
func pickSQLBackups(ctx context.Context, rt *app.Runtime, deleted, list bool) (*sqlBackupSet, error) {
	if !rt.Interactive() {
		return nil, app.UsageErrf("<instance> is required")
	}
	var live []locatedSQL
	var err error
	if !deleted {
		if live, _, err = sqlInstancesNamed(ctx, rt, "", nil); err != nil {
			return nil, err
		}
	}
	left, _, err := leftBackupsNamed(ctx, rt, "")
	if err != nil {
		if deleted {
			return nil, err
		}
		rt.Infof("warning: %v", err)
	}
	type either struct {
		live *locatedSQL
		left *leftBackups
	}
	var all []either
	for i := range live {
		all = append(all, either{live: &live[i]})
	}
	for i := range left {
		all = append(all, either{left: &left[i]})
	}
	e, err := app.PickOf(rt, app.Choice{Title: "Cloud SQL instance", Arg: "<instance>", What: "Cloud SQL instance with backups"}, all, func(e either) string {
		if e.left != nil {
			return e.left.label()
		}
		return sqlLabel(*e.live)
	})
	if err != nil {
		return nil, err
	}
	// One of several of its name is named with its project.
	others := func(name, project string) bool {
		return slices.ContainsFunc(all, func(o either) bool {
			if o.left != nil {
				return o.left.name == name && o.left.c.project != project
			}
			return o.live.inst.Name == name && o.live.c.project != project
		})
	}
	if e.left != nil {
		s := e.left.set(rt)
		s.byProject = s.byProject || others(e.left.name, e.left.c.project)
		return s, nil
	}
	e.live.byProject = pinnedProject(rt) != "" || others(e.live.inst.Name, e.live.c.project)
	return e.live.withBackups(ctx, rt, list)
}

// ------------------------------------------------------------ list

func sqlBackupListCmd(rt *app.Runtime) *cobra.Command {
	var deleted bool
	cmd := &cobra.Command{
		Use:   "list [<instance>]",
		Short: "List the backups of a Cloud SQL instance, or of deleted ones",
		Long: help(docSQLBackups,
			`List the backups of a Cloud SQL instance, newest first: when each one
started, whether it was automated or on demand, its status, its size and
where it is stored. A backup that FAILED says why.`,
			`EXPIRES is the day Cloud SQL deletes the backup. Without one, an
automated backup goes when newer ones take its place, and an on-demand
backup stays until you delete it.`,
			`--deleted lists the backups that deleted instances left, in every
enabled project; with <instance>, those of one of them.`,
			sqlDeletedHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql backup list db-1

  # what is left of the instances that were deleted
  polyctl gcp sql backup list --deleted

  # as JSON, for a check that the last backup succeeded
  polyctl gcp sql backup list db-1 -o json`,
		Args: func(cmd *cobra.Command, args []string) error {
			if deleted {
				return cobra.MaximumNArgs(1)(cmd, args)
			}
			return app.ArgsOrInteractive(rt, 1, nil)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if deleted && len(args) == 0 {
				left, _, err := leftBackupsNamed(ctx, rt, "")
				if err != nil {
					return err
				}
				rows := []sqlBackupView{}
				for _, d := range left {
					rows = append(rows, d.backups...)
				}
				title := output.CountOrNo(len(rows), "backup", "backups", "backups") + " of deleted Cloud SQL instances"
				return rt.RenderTitled(title, rows, func() output.Grid { return sqlBackupGrid(rows, true) })
			}
			s, err := sqlBackupsArg(ctx, rt, args, deleted, true)
			if err != nil {
				return err
			}
			title := fmt.Sprintf("%s of %s %s", output.CountOrNo(len(s.backups), "backup", "backups", "backups"), s.title(), s.target().Via())
			return rt.RenderTitled(title, s.backups, func() output.Grid { return sqlBackupGrid(s.backups, s.deleted) })
		},
	}
	cmd.Flags().BoolVar(&deleted, sqlDeletedFlag, false, "the backups that deleted instances left")
	return cmd
}

// sqlBackupGrid is the table of sql backup list; left adds the columns of
// the backups that deleted instances left.
func sqlBackupGrid(rows []sqlBackupView, left bool) output.Grid {
	g := output.Grid{Headers: []string{"ID", "TYPE", "STATUS", "STARTED", "SIZE", "EXPIRES", "LOCATION", "NOTE"}, Empty: "no backups",
		Optional: []string{"LOCATION", "NOTE"}}
	if left {
		g.Headers = slices.Concat([]string{"INSTANCE", headerProject, "DELETED"}, g.Headers)
		g.Context = []string{headerProject}
	}
	for _, v := range rows {
		note := v.Description
		if v.Error != "" {
			note = v.Error
		}
		row := []string{v.ID, v.Type, v.Status, dash(v.StartTime), dash(storedSize(v.SizeBytes)), dash(v.ExpiryTime), dash(v.Location), dash(note)}
		if left {
			row = slices.Concat([]string{v.Instance, v.Project, day(v.InstanceDeletedAt)}, row)
		}
		g.Rows = append(g.Rows, row)
	}
	return g
}

// ------------------------------------------------------------ delete

func sqlBackupDeleteCmd(rt *app.Runtime) *cobra.Command {
	var deleted bool
	cmd := &cobra.Command{
		Use:   "delete <instance> <backup-id>...",
		Short: "Delete backups you took, or that a deleted instance left",
		Long: help(docSQLBackups,
			`Delete backups of a Cloud SQL instance. This cannot be undone.`,
			`What can be deleted:
  - of an instance that exists, the on-demand backups. The automated
    ones are what point-in-time recovery starts from: Cloud SQL deletes
    them as newer ones take their place ("sql instance update
    --retained-backups" says how many stay).
  - of a deleted instance, every backup it left.`,
			`<backup-id> is an id of "sql backup list".`,
			sqlDeletedHelp,
			confirmHelp(`  Without <backup-id> you choose from the list. The backups are shown,
  and you confirm the deletion.`)),
		Example: `  polyctl gcp sql backup delete db-1 1767290700000

  # a backup that a deleted instance left, in a script
  polyctl gcp sql backup delete db-0 1767290700000 --deleted --yes

  # show what would be deleted, and delete nothing
  polyctl gcp sql backup delete db-1 1767290700000 --dry-run`,
		Args: app.MinArgsOrInteractive(rt, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			s, err := sqlBackupsArg(ctx, rt, args[:min(len(args), 1)], deleted, true)
			if err != nil {
				return err
			}
			var ids []string
			if len(args) > 1 {
				ids = args[1:]
			} else {
				var opts []prompt.Option
				for _, b := range s.backups {
					if s.deletable(b) {
						opts = append(opts, prompt.Option{Label: prompt.Cells(b.StartTime, b.Type, b.Status, dash(storedSize(b.SizeBytes)), b.ID, b.Description), Value: b.ID})
					}
				}
				what := "on-demand backup of " + s.title()
				if ids, err = rt.ChooseMany(app.Choice{Title: "Backups to delete of " + s.kind() + s.titled(), Arg: "<backup-id>", What: what, Options: opts}); err != nil {
					return err
				}
			}
			var picked []sqlBackupView
			for _, id := range ids {
				b, err := s.find(id)
				if err != nil {
					return err
				}
				if !s.deletable(*b) {
					return fmt.Errorf("%w: backup %s of Cloud SQL instance %s is %s: Cloud SQL deletes those itself, as newer ones take their place (`polyctl gcp sql instance update %s --retained-backups <count>` says how many stay)",
						platform.ErrInvalidInput, b.ID, s.name(), b.Type, s.ref())
				}
				if !slices.ContainsFunc(picked, func(p sqlBackupView) bool { return p.ID == b.ID }) {
					picked = append(picked, *b)
				}
			}
			return runSQLBackupDelete(ctx, rt, s, picked)
		},
	}
	cmd.Flags().BoolVar(&deleted, sqlDeletedFlag, false, "the backups that a deleted instance called <instance> left")
	return cmd
}

// deletable reports a backup that is for its owner to delete: of an
// instance that exists, one taken on demand.
func (s *sqlBackupSet) deletable(b sqlBackupView) bool {
	return s.deleted || b.Type == sqlBackupOnDemand
}

// runSQLBackupDelete shows the backups, confirms and deletes them.
func runSQLBackupDelete(ctx context.Context, rt *app.Runtime, s *sqlBackupSet, picked []sqlBackupView) error {
	// Several fail as a whole; the error of a single one is the answer.
	plan := platform.Plan{ContinueOnError: len(picked) > 1}
	for _, b := range picked {
		desc := fmt.Sprintf("%s, %s, %s", b.Type, b.StartTime, b.Status)
		if b.Description != "" {
			desc += ", " + strconv.Quote(b.Description)
		}
		rt.Infof("  backup %s  %s  %s", b.ID, desc, dash(storedSize(b.SizeBytes)))
		plan.Add(platform.Step{Resource: "sql-backup/" + s.name() + "/" + b.ID, Action: platform.Deleted, ID: b.ID, Desc: desc,
			Apply: func(ctx context.Context) (platform.Change, error) { return platform.Change{}, s.deleteBackup(ctx, b) }})
	}
	// What each instance can still come back from.
	of := deletions(s.backups)
	for _, at := range of {
		ofIt := func(b sqlBackupView) bool { return sameDeletion(at, b.InstanceDeletedAt) }
		if !slices.ContainsFunc(picked, ofIt) || slices.ContainsFunc(s.backups, func(b sqlBackupView) bool {
			return ofIt(b) && b.Status == sqlBackupSuccessful && !slices.ContainsFunc(picked, func(p sqlBackupView) bool { return p.ID == b.ID })
		}) {
			continue
		}
		which := s.title()
		if len(of) > 1 {
			which += ", the one deleted " + day(at) + ","
		}
		if s.deleted {
			rt.Infof("warning: no successful backup of %s is left then: its data is gone for good", which)
		} else {
			rt.Infof("warning: no successful backup of %s is left then", which)
		}
	}
	what := "backup " + picked[0].ID
	if len(picked) > 1 {
		what = output.Count(len(picked), "backup", "backups")
	}
	return askAndEnsure(ctx, rt, "gcp.sql.backup.delete", s.target(), &plan, fmt.Sprintf("Delete %s of %s (%s)?", what, s.title(), s.target()), "no backup was deleted")
}

// deleteBackup deletes a backup: by its run for an instance that exists,
// by its name in the project for one that is gone.
func (s *sqlBackupSet) deleteBackup(ctx context.Context, b sqlBackupView) error {
	res := "sql-backup/" + b.ID
	if s.deleted {
		call := s.c.sql.Backups.DeleteBackup(b.Name)
		s.c.asProject(call)
		op, err := call.Context(ctx).Do()
		_, err = s.c.finishSQLOp(ctx, op, err, res, "deleted", true, sqlWaitTimeout)
		return err
	}
	id, err := strconv.ParseInt(b.ID, 10, 64)
	if err != nil {
		return fmt.Errorf("backup %q has no numeric id", b.ID)
	}
	call := s.c.sql.BackupRuns.Delete(s.c.project, s.name(), id)
	s.c.asProject(call)
	op, err := call.Context(ctx).Do()
	_, err = s.c.finishSQLOp(ctx, op, err, res, "deleted", true, sqlWaitTimeout)
	return err
}
