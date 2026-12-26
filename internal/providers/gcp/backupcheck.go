package gcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// backup check looks at every disk and every database of the enabled
// projects: when the last snapshot or backup was taken, how long it is
// kept, and what is missing. It is made for cron: a gap, and anything it
// could not read, ends it with exit code 1.

// defaultBackupAge is how old the newest backup may be: a day, and two
// hours for a daily one that starts late or takes long.
const defaultBackupAge = 26 * time.Hour

// sqlPrimaryInstance is the instance type of a Cloud SQL instance that
// holds data of its own.
const sqlPrimaryInstance = "CLOUD_SQL_INSTANCE"

// sqlNeverActive is the activation policy of a stopped instance.
const sqlNeverActive = "NEVER"

// The kinds of a row of backup check.
const (
	backupOfDisk     = "disk"
	backupOfDatabase = "database"
)

// backupView is the output shape of a row of backup check.
type backupView struct {
	Name    string `json:"name" yaml:"name"`
	Profile string `json:"profile" yaml:"profile"`
	Project string `json:"project" yaml:"project"`
	// Location is the zone of a disk (the region of a regional one), and
	// the region of a database.
	Location string `json:"location" yaml:"location"`
	// Kind is disk or database.
	Kind string `json:"kind" yaml:"kind"`
	// Schedule says when backups are taken: the names of the snapshot
	// schedules of a disk, or the daily backup of a database; "" for never.
	Schedule string `json:"schedule" yaml:"schedule"`
	// Retention says how long they are kept: "14 days", "7 backups, 7 days
	// of logs"; "" when none are taken.
	Retention string `json:"retention" yaml:"retention"`
	// Newest is when the newest good snapshot or backup was taken, and
	// AgeHours how long ago; "" and null without one.
	Newest   string   `json:"newest" yaml:"newest"`
	AgeHours *float64 `json:"age_hours" yaml:"age_hours"`
	// DeletionProtection is that of the database, or of every instance the
	// disk is attached to; null when it could not be read.
	DeletionProtection *bool `json:"deletion_protection" yaml:"deletion_protection"`
	// DeletedWith names the instances without deletion protection that
	// take the disk along when they are deleted.
	DeletedWith []string `json:"deleted_with" yaml:"deleted_with"`
	// OK says there is no gap; Problems are the gaps. Note explains a row
	// that is not judged like the others.
	OK       bool     `json:"ok" yaml:"ok"`
	Problems []string `json:"problems" yaml:"problems"`
	Note     string   `json:"note,omitempty" yaml:"note,omitempty"`
}

// judge fills the age of the newest backup, taken at newest (zero: there
// is none), and the gaps that follow from it. what is "snapshot" or
// "backup". Something created within maxAge that is backed up on a
// schedule has no backup yet, which is no gap.
func (v *backupView) judge(what string, newest, created, now time.Time, maxAge time.Duration) {
	switch {
	case !newest.IsZero():
		v.Newest = newest.UTC().Format(time.RFC3339)
		age := math.Round(now.Sub(newest).Hours()*10) / 10
		v.AgeHours = &age
		if now.Sub(newest) > maxAge {
			v.Problems = append(v.Problems, fmt.Sprintf("the newest %s is older than %s", what, hoursText(maxAge)))
		}
	case v.Schedule != "" && !created.IsZero() && now.Sub(created) <= maxAge:
		v.Note = "new, no " + what + " yet"
	default:
		v.Problems = append(v.Problems, "no "+what)
	}
}

// done settles OK once the gaps are known.
func (v *backupView) done() backupView {
	v.OK = len(v.Problems) == 0
	return *v
}

// result is the RESULT cell: "ok", "ok: new, no snapshot yet", or the
// gaps.
func (v backupView) result() string {
	switch {
	case !v.OK:
		return strings.Join(v.Problems, "; ")
	case v.Note != "":
		return "ok: " + v.Note
	}
	return "ok"
}

// protection is the PROTECTED cell.
func (v backupView) protection() string {
	switch {
	case v.DeletionProtection == nil:
		return "-"
	case *v.DeletionProtection:
		return "yes"
	case len(v.DeletedWith) > 0:
		return "no: deleted with " + strings.Join(v.DeletedWith, ",")
	}
	return "no"
}

// age is the AGE cell: "6h", "3d".
func (v backupView) age() string {
	if v.AgeHours == nil {
		return "-"
	}
	if h := *v.AgeHours; h < 48 {
		return strconv.Itoa(int(h)) + "h"
	}
	return strconv.Itoa(int(*v.AgeHours/24)) + "d"
}

// hoursText writes the duration of --max-age: "26 hours", "1h30m".
func hoursText(d time.Duration) string {
	if d%time.Hour == 0 {
		return output.Count(int(d/time.Hour), "hour", "hours")
	}
	return strings.TrimSuffix(d.String(), "0s")
}

// diskSurroundings is what a disk is judged by, of its project: each part
// by URL path.
type diskSurroundings struct {
	snapshots map[string][]*compute.Snapshot // by the disk they are of
	schedules map[string]scheduleSpec
	instances map[string]*compute.Instance
	// noSnapshots says the snapshots could not be read, someSchedules that
	// schedules has not all there are.
	noSnapshots, someSchedules bool
}

// diskBackup judges a disk.
func diskBackup(d *compute.Disk, by diskSurroundings, now time.Time, maxAge time.Duration) backupView {
	v := backupView{Name: d.Name, Kind: backupOfDisk, Location: diskPlace(d), DeletedWith: []string{}, Problems: []string{}}
	var names, kept []string
	for _, p := range d.ResourcePolicies {
		s, known := by.schedules[resourceKey(p)]
		if !known && !by.someSchedules {
			continue // a policy of another kind, such as a consistency group
		}
		names = append(names, lastSegment(p))
		if known && !slices.Contains(kept, s.keeps()) {
			kept = append(kept, s.keeps())
		}
	}
	sort.Strings(names)
	v.Schedule, v.Retention = strings.Join(names, ","), strings.Join(kept, ", ")
	v.DeletionProtection, v.DeletedWith = protectionOf(d, by.instances)
	if v.Schedule == "" {
		v.Problems = append(v.Problems, "no snapshot schedule")
	}
	if by.noSnapshots {
		v.Problems = append(v.Problems, "its snapshots could not be read")
		return v.done()
	}
	// Snapshots of a deleted disk of the same name are not of this one.
	snaps := slices.DeleteFunc(slices.Clone(by.snapshots[resourceKey(d.SelfLink)]), func(s *compute.Snapshot) bool {
		return s.SourceDiskId != "" && d.Id != 0 && s.SourceDiskId != strconv.FormatUint(d.Id, 10)
	})
	var newest, failed time.Time
	if s := newestReady(snaps); s != nil {
		newest = parseAPITime(s.CreationTimestamp)
	}
	for _, s := range snaps {
		if t := parseAPITime(s.CreationTimestamp); s.Status == snapshotFailed && t.After(failed) {
			failed = t
		}
	}
	if failed.After(newest) {
		v.Problems = append(v.Problems, "the newest snapshot failed")
	}
	v.judge("snapshot", newest, parseAPITime(d.CreationTimestamp), now, maxAge)
	return v.done()
}

// protectionOf reports whether every instance the disk is attached to has
// deletion protection (nil: one of them is not in instances, and none of
// the others is without), and names the ones without it that take the disk
// along.
func protectionOf(d *compute.Disk, instances map[string]*compute.Instance) (protected *bool, deletedWith []string) {
	yes, unknown, deletedWith := len(d.Users) > 0, false, []string{}
	for _, u := range d.Users {
		in := instances[resourceKey(u)]
		switch {
		case in == nil:
			unknown = true
		case !in.DeletionProtection:
			yes = false
			if ad := attachedAs(in, d.SelfLink); ad != nil && ad.AutoDelete {
				deletedWith = append(deletedWith, in.Name)
			}
		}
	}
	if yes && unknown {
		return nil, deletedWith
	}
	return &yes, deletedWith
}

// databaseBackup judges a Cloud SQL instance by its backup runs (with
// unread: they could not be read).
func databaseBackup(in *sqladmin.DatabaseInstance, runs []*sqladmin.BackupRun, unread bool, now time.Time, maxAge time.Duration) backupView {
	s := sqlInstanceFromAPI(in)
	v := backupView{Name: s.Name, Kind: backupOfDatabase, Location: s.Region, DeletionProtection: &s.DeletionProtection, DeletedWith: []string{}, Problems: []string{}}
	if !holdsData(in) {
		v.Note = "no data of its own"
		if s.Primary != "" {
			v.Note = "a replica of " + s.Primary
		}
		return v.done()
	}
	if byBackupDR(in) {
		// What Cloud SQL lists of such an instance is older than its backup
		// plan, and says nothing of how it is backed up now.
		v.Schedule = "Backup and DR Service"
		v.Problems = append(v.Problems, "not known: polyctl does not read the enhanced backups of the Backup and DR Service")
		return v.done()
	}
	// Why the backups may be missing: said with the gap.
	aside := ""
	if in.Settings != nil && in.Settings.ActivationPolicy == sqlNeverActive {
		aside = "the instance is stopped, and no automated backup is taken"
	}
	switch b := s.Backup; {
	case b.Enabled:
		v.Schedule = "daily"
		if b.StartTime != "" {
			v.Schedule += " " + b.StartTime + " UTC"
		}
		var kept []string
		if b.RetainedBackups > 0 {
			kept = append(kept, output.Count(int(b.RetainedBackups), "backup", "backups"))
		}
		if b.PointInTimeRecovery && b.LogRetentionDays > 0 {
			kept = append(kept, output.Count(int(b.LogRetentionDays), "day", "days")+" of logs")
		}
		v.Retention = strings.Join(kept, ", ")
	default:
		v.Problems = append(v.Problems, "automated backups are off")
	}
	if unread {
		v.Problems = append(v.Problems, "its backups could not be read")
		return v.done()
	}
	var newest, failed time.Time
	why := ""
	for _, r := range runs {
		b := sqlBackupFromRun(r)
		switch t := parseAPITime(b.StartTime); {
		case b.Status == sqlBackupSuccessful && t.After(newest):
			newest = t
		case b.Status == sqlBackupFailed && t.After(failed):
			failed, why = t, b.Error
		}
	}
	if failed.After(newest) {
		p := "the newest backup failed"
		if why != "" {
			p += " (" + why + ")"
		}
		v.Problems = append(v.Problems, p)
	}
	before := len(v.Problems)
	v.judge("backup", newest, parseAPITime(s.CreateTime), now, maxAge)
	if len(v.Problems) > before && aside != "" {
		v.Problems[before] += " (" + aside + ")"
	}
	return v.done()
}

// byBackupDR reports an instance whose backups the Backup and DR Service
// takes and keeps, not Cloud SQL.
func byBackupDR(in *sqladmin.DatabaseInstance) bool {
	s := in.Settings
	return s != nil && s.BackupConfiguration != nil && slices.Contains([]string{"ENHANCED", "ADVANCED"}, s.BackupConfiguration.BackupTier)
}

// holdsData reports a Cloud SQL instance with data of its own: not a
// replica, which its primary backs up, nor the entry of a server outside
// Cloud SQL.
func holdsData(in *sqladmin.DatabaseInstance) bool {
	return in.InstanceType == "" || in.InstanceType == sqlPrimaryInstance
}

// projectBackups is what backup check found in one project.
type projectBackups struct {
	project string
	rows    []backupView
	// excluded are the names of the disks and databases that were left out.
	excluded []string
	// unread says what could not be read, and why; noDisks and noDatabases
	// that the API of these is not enabled.
	unread               []string
	noDisks, noDatabases bool
}

// checkBackups judges the disks and the databases of the project of c, but
// for those whose name excluded accepts: nothing more is read of them. What
// cannot be read is told in the result: the rest is still checked.
func (c *client) checkBackups(ctx context.Context, now time.Time, maxAge time.Duration, excluded func(name string) bool) projectBackups {
	p := projectBackups{project: c.project}
	leaves := func(name string) bool {
		if !excluded(name) {
			return false
		}
		p.excluded = append(p.excluded, name)
		return true
	}
	missed := func(what string, err error) { p.unread = append(p.unread, what+" ("+err.Error()+")") }

	disks, unreachable, err := c.disksOfScopes(ctx, "")
	switch {
	case isAPIDisabled(err):
		p.noDisks = true
	case err != nil:
		missed("disks", err)
	}
	for _, s := range unreachable {
		p.unread = append(p.unread, "the disks of "+s)
	}
	disks = slices.DeleteFunc(disks, func(d *compute.Disk) bool { return leaves(d.Name) })
	if len(disks) > 0 {
		by := diskSurroundings{snapshots: map[string][]*compute.Snapshot{}, schedules: map[string]scheduleSpec{}}
		snaps, err := c.listSnapshots(ctx, "")
		if err != nil {
			missed("snapshots", err)
			by.noSnapshots = true
		}
		for _, s := range snaps {
			of := resourceKey(s.SourceDisk)
			by.snapshots[of] = append(by.snapshots[of], s)
		}
		policies, unreachable, err := c.listSchedules(ctx, "")
		if err != nil {
			missed("snapshot schedules", err)
		}
		for _, s := range unreachable {
			p.unread = append(p.unread, "the snapshot schedules of "+s)
		}
		by.someSchedules = err != nil || len(unreachable) > 0
		for _, s := range policies {
			by.schedules[resourceKey(s.SelfLink)] = specOf(s)
		}
		if by.instances, unreachable, err = c.instancesByPath(ctx); err != nil {
			missed("instances", err)
		}
		for _, s := range unreachable {
			p.unread = append(p.unread, "the instances of "+s)
		}
		for _, d := range disks {
			p.rows = append(p.rows, diskBackup(d, by, now, maxAge))
		}
	}

	list, unreachable, err := c.listSQLInstances(ctx)
	for _, r := range unreachable {
		p.unread = append(p.unread, "the databases of "+r)
	}
	switch {
	case isAPIDisabled(err):
		p.noDatabases = true
	case err != nil:
		missed("Cloud SQL instances", err)
	}
	for _, in := range list {
		if leaves(in.Name) {
			continue
		}
		var runs []*sqladmin.BackupRun
		var err error
		if holdsData(in) && !byBackupDR(in) {
			if runs, err = c.listSQLBackupRuns(ctx, in.Name); err != nil {
				missed("the backups of "+in.Name, err)
			}
		}
		p.rows = append(p.rows, databaseBackup(in, runs, err != nil, now, maxAge))
	}
	for i := range p.rows {
		p.rows[i].Project = c.project
	}
	return p
}

func newBackupCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Check that every disk and database is backed up",
		Long: help(docBackupCheck,
			`Check the backups of your projects in one go: the snapshots of the disks
and the backups of the Cloud SQL instances.`,
			`Start here:
  polyctl gcp backup check  show what is backed up, and fail on a gap`),
	}
	cmd.AddCommand(backupCheckCmd(rt))
	addProjectFlag(rt, cmd)
	return cmd
}

// backupCheckEvent is the event a failed check sends to hooks.on_failure.
const backupCheckEvent = "gcp.backup.check"

func backupCheckCmd(rt *app.Runtime) *cobra.Command {
	var maxAge time.Duration
	var exclude []string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Check the newest backup of every disk and database",
		Long: help(docBackupCheck,
			`Show every disk and every Cloud SQL instance of the enabled projects:
when its newest snapshot or backup was taken, on which schedule, how
long backups are kept, and whether it is protected from deletion.`,
			`A gap ends the command with exit code 1, for cron or a monitor:
  - a disk without a snapshot schedule, or a database whose automated
    backups are off
  - no snapshot or backup, or the newest one older than --max-age
  - the newest snapshot or backup failed
  - something could not be read, so it is not known`,
			`Every kind of backup counts, those you take by hand included, failed
ones too. The PROTECTED column shows the deletion protection and takes
no part in the result.`,
			`A project in which the API of the disks or the databases is off holds
none of them; a note says so. --exclude leaves out what needs no backup.
A failed check is also sent to hooks.on_failure, when it is set.`,
			readLiveHelp),
		Example: `  polyctl gcp backup check

  # leave out the disks that hold nothing to keep
  polyctl gcp backup check --exclude 'tmp-*' --exclude build-1

  # accept a newest backup of up to 8 days, for weekly schedules
  polyctl gcp backup check --max-age 192h`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if maxAge <= 0 {
				return app.UsageErrf("--max-age must be a positive duration, got %s", maxAge)
			}
			for _, p := range exclude {
				if _, err := path.Match(p, ""); err != nil || strings.TrimSpace(p) == "" {
					return app.UsageErrf("--exclude %q is not a name or a pattern such as 'tmp-*'", p)
				}
			}
			run := &backupCheck{rt: rt, maxAge: maxAge, exclude: exclude, matched: map[string]bool{}}
			ctx := cmd.Context()
			err := rt.EachProfileList(platform.GCP, func() error { return run.account(ctx) })
			if err == nil {
				err = run.finish()
			}
			if err != nil && !errors.Is(err, app.ErrUsage) && ctx.Err() == nil {
				rt.NotifyFailure(ctx, app.FailureAt(backupCheckEvent+".failed", platform.Target{Platform: platform.GCP, Profile: run.onlyProfile()}, run.told(err)))
			}
			return err
		},
	}
	f := cmd.Flags()
	f.DurationVar(&maxAge, "max-age", defaultBackupAge, "how old the newest snapshot or backup may be, such as 26h or 48h")
	f.StringArrayVar(&exclude, "exclude", nil, "leave out the disks and databases of this name or pattern (repeatable)")
	app.FlagValue(f, "exclude", "name")
	return cmd
}

// backupCheck is a run of backup check over the accounts.
type backupCheck struct {
	rt      *app.Runtime
	maxAge  time.Duration
	exclude []string
	// matched are the patterns of exclude that left something out, and
	// excluded how much they did.
	matched  map[string]bool
	excluded int
	profiles []string
	total    int
	gaps     []backupView
	// unread names what could not be read, accounts included.
	unread []string
}

// account checks the account of one profile and renders its rows. An
// account that fails counts as unread: EachProfileList goes on with the
// others.
func (b *backupCheck) account(ctx context.Context) error {
	rt := b.rt
	c, profile, err := openGCP(ctx, rt)
	if err != nil {
		b.unread = append(b.unread, err.Error())
		return err
	}
	b.profiles = append(b.profiles, profile)
	projects, err := c.sweep(ctx)
	if err != nil {
		b.unread = append(b.unread, err.Error())
		return err
	}
	now := instanceClock.Now()
	results := runProjects(ctx, c, projects, func(ctx context.Context, pc *client) ([]projectBackups, error) {
		return []projectBackups{pc.checkBackups(ctx, now, b.maxAge, b.excludes)}, nil
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	rows := []backupView{}
	var noDisks, noDatabases []string
	for _, r := range results {
		for _, p := range r.Res {
			if p.noDisks {
				noDisks = append(noDisks, p.project)
			}
			if p.noDatabases {
				noDatabases = append(noDatabases, p.project)
			}
			for _, u := range p.unread {
				b.unread = append(b.unread, u+" of project "+p.project)
			}
			warnUnread(rt, c.inProject(p.project).at(""), p.unread)
			for _, name := range p.excluded {
				b.leftOut(name)
			}
			for _, v := range p.rows {
				v.Profile = profile
				rows = append(rows, v)
				if !v.OK {
					b.gaps = append(b.gaps, v)
				}
			}
		}
	}
	b.total += len(rows)
	for _, off := range []struct {
		projects []string
		api      string
		what     string
	}{{noDisks, "Compute Engine API", "disks"}, {noDatabases, apiCloudSQL.name, "databases"}} {
		if len(off.projects) > 0 {
			rt.Infof("note: %s: no %s looked for in %s: the %s is not enabled there", placeOf(profile, "", ""), off.what,
				nameWords("project", off.projects), off.api)
		}
	}
	// What has a gap comes first.
	sort.SliceStable(rows, func(i, j int) bool {
		x, y := rows[i], rows[j]
		if x.OK != y.OK {
			return !x.OK
		}
		return slices.Compare([]string{x.Project, x.Kind, x.Location, x.Name}, []string{y.Project, y.Kind, y.Location, y.Name}) < 0
	})
	counted := "no disks or databases"
	if len(rows) > 0 {
		counted = countKinds(rows)
	}
	title, said := c.listTitle(ctx, counted, profile)
	return rt.RenderTitled(title, rows, func() output.Grid { return backupGrid(rows, said) })
}

// countKinds counts the rows by kind: "12 disks and 2 databases".
func countKinds(rows []backupView) string {
	disks := 0
	for _, v := range rows {
		if v.Kind == backupOfDisk {
			disks++
		}
	}
	return output.CountOrNo(disks, "disk", "disks", "disks") + " and " + output.CountOrNo(len(rows)-disks, "database", "databases", "databases")
}

// excludes reports whether --exclude leaves out the name. The projects are
// checked at the same time, so that it only reads.
func (b *backupCheck) excludes(name string) bool {
	return slices.ContainsFunc(b.exclude, func(p string) bool {
		ok, _ := path.Match(p, name)
		return ok
	})
}

// leftOut counts a name that --exclude left out.
func (b *backupCheck) leftOut(name string) {
	b.excluded++
	for _, p := range b.exclude {
		if ok, _ := path.Match(p, name); ok {
			b.matched[p] = true
		}
	}
}

// finish says how the check ended: an error when there is a gap, or when
// something could not be read.
func (b *backupCheck) finish() error {
	for _, p := range b.exclude {
		if !b.matched[p] {
			b.rt.Infof("note: --exclude %s matches no disk or database", p)
		}
	}
	if b.excluded > 0 {
		b.rt.Infof("note: %s left out by --exclude", output.Count(b.excluded, "disk or database", "disks and databases"))
	}
	var parts []string
	if n := len(b.gaps); n > 0 {
		has := "have a gap in their backups"
		if n == 1 {
			has = "has a gap in its backups"
		}
		parts = append(parts, fmt.Sprintf("%d of %s %s", n, output.Count(b.total, "disk or database", "disks and databases"), has))
	}
	if len(b.unread) > 0 {
		parts = append(parts, "not everything could be read (see the warnings)")
	}
	if len(parts) > 0 {
		return errors.New(strings.Join(parts, "; "))
	}
	if b.total > 0 {
		b.rt.Infof("no gap: the newest backup of each is at most %s old", hoursText(b.maxAge))
	}
	return nil
}

// told is err with the gaps and what could not be read by name, for
// hooks.on_failure: whoever gets the alarm sees neither the table nor the
// warnings.
func (b *backupCheck) told(err error) error {
	const most = 20
	var all []string
	for _, v := range b.gaps {
		all = append(all, fmt.Sprintf("%s %s (project %s): %s", v.Kind, v.Name, v.Project, v.result()))
	}
	for _, u := range b.unread {
		if !strings.Contains(err.Error(), u) {
			all = append(all, "could not be read: "+u)
		}
	}
	if n := len(all) - most; n > 0 {
		all = append(all[:most], fmt.Sprintf("and %d more", n))
	}
	if len(all) == 0 {
		return err
	}
	return fmt.Errorf("%w: %s", err, strings.Join(all, "; "))
}

// onlyProfile is the profile checked when it was a single one.
func (b *backupCheck) onlyProfile() string {
	if len(b.profiles) == 1 {
		return b.profiles[0]
	}
	return ""
}

// backupGrid is the table of backup check.
func backupGrid(rows []backupView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, "LOCATION", "KIND", "NEWEST", "AGE", "SCHEDULE", "KEPT", "PROTECTED", "RESULT"},
		Empty: "no disks or databases", Context: []string{headerProject, "LOCATION"}, Said: said}
	for _, v := range rows {
		schedule := v.Schedule
		if schedule == "" {
			schedule = "none"
			if v.OK {
				schedule = "-"
			}
		}
		g.Rows = append(g.Rows, []string{v.Name, v.Project, v.Location, v.Kind, dash(v.Newest), v.age(), schedule, dash(v.Retention), v.protection(), v.result()})
	}
	return g
}
