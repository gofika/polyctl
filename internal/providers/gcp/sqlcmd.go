package gcp

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// sqlArgHelp says what the <instance> of a Cloud SQL command takes.
const sqlArgHelp = `<instance> is the name of the Cloud SQL instance; polyctl finds its
account and project itself. On a terminal, leave it out to choose the
instance from a list.`

// sameSQLHelp is the paragraph of every Cloud SQL command that finds an
// instance by its name: what happens to a name that several projects hold
// (noteSameName).
const sameSQLHelp = `A name found in several projects is asked about on a terminal. In
scripts it is exit code 5: pass --project <id>.`

// sqlSecretsHelp says what the Cloud SQL commands never print.
const sqlSecretsHelp = `Only the configuration and the state are shown: never a password, a
user of the database or a connection string.`

func newSQLCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sql",
		Short: "Manage Cloud SQL instances, their backups, databases and users",
		Long: help(docSQL,
			`Create, protect, restore, stop and delete the Cloud SQL instances of
your projects, and manage what is in them: databases, users and their
passwords, backups, database flags, and the size of the disk.`,
			`Start here:
  polyctl gcp sql instance list               list the instances
  polyctl gcp sql instance create <name>      create one
  polyctl gcp sql instance update <instance>  change its protection
  polyctl gcp sql instance resize <instance>  change its vCPUs and memory
  polyctl gcp sql backup create <instance>    take a backup now
  polyctl gcp sql instance restore <instance> restore into a new one
  polyctl gcp sql database list <instance>    list its databases
  polyctl gcp sql user create <instance>      create a database user
  polyctl gcp sql flag list <instance>        list its database flags
  polyctl gcp sql disk get <instance>         see how small it can get`,
			`Lists and lookups cover every enabled project of your account in which
the Cloud SQL Admin API is enabled.`),
	}
	instance := &cobra.Command{
		Use:   "instance",
		Short: "Create, show, protect, resize, restore and delete instances",
		Long: help(docSQL,
			`List and show Cloud SQL instances: where each one is, its addresses, and
how it is protected (backups, point-in-time recovery, high availability,
deletion protection). create makes a new one.`,
			`update changes the protection and how far the disk may grow, and resize
the vCPUs and the memory.`,
			`stop and start keep an instance without paying for its CPUs and memory.
restore makes a new instance of a backup or of one moment, and delete
removes one with its data.`,
			sqlSecretsHelp),
	}
	instance.AddCommand(sqlInstanceListCmd(rt), sqlInstanceGetCmd(rt), sqlInstanceCreateCmd(rt), sqlInstanceUpdateCmd(rt), sqlInstanceResizeCmd(rt), sqlInstanceStopCmd(rt), sqlInstanceStartCmd(rt),
		sqlInstanceRestoreCmd(rt), sqlInstanceDeleteCmd(rt))
	backup := &cobra.Command{
		Use:   "backup",
		Short: "List, take and delete backups of Cloud SQL instances",
		Long: help(docSQLBackups,
			`List the backups of a Cloud SQL instance: when each one was taken,
whether it was automated or on demand, and whether it succeeded. create
takes a backup now, and delete removes one you took.`,
			`An instance that keeps its backups after its deletion leaves them in the
project: list, delete and "sql instance restore" find those too.`),
	}
	backup.AddCommand(sqlBackupListCmd(rt), sqlBackupCreateCmd(rt), sqlBackupDeleteCmd(rt))
	cmd.AddCommand(instance, backup, newSQLDatabaseCmd(rt), newSQLUserCmd(rt), newSQLFlagCmd(rt), newSQLDiskCmd(rt), newSQLOperationCmd(rt))
	addProjectFlag(rt, cmd)
	return cmd
}

func sqlInstanceListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the Cloud SQL instances of the enabled projects",
		Long: help(docSQL,
			`List the Cloud SQL instances of every enabled project, with their
private address, their disk and how each one is protected: the daily
backup, point-in-time recovery, high availability and deletion
protection.`,
			`GROWS says how large the disk may grow by itself: "no limit" is the
default of Cloud SQL.`,
			sqlSecretsHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql instance list

  # the instances of one project, as JSON
  polyctl gcp sql instance list --project acme-prod -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			type projectSQL struct {
				project     string
				rows        []sqlInstanceView
				unreachable []string
			}
			found, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]projectSQL, error) {
				list, unreachable, err := pc.listSQLInstances(ctx)
				if err != nil {
					return nil, err
				}
				own := projectSQL{project: pc.project, unreachable: unreachable}
				for _, in := range list {
					v := sqlInstanceFromAPI(in)
					v.Profile, v.Project = profile, pc.project
					own.rows = append(own.rows, v)
				}
				return []projectSQL{own}, nil
			})
			if err != nil {
				return err
			}
			rows := []sqlInstanceView{}
			for _, p := range found {
				rows = append(rows, p.rows...)
				warnUnread(rt, c.inProject(p.project).at(""), p.unreachable)
			}
			sort.Slice(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				return a.Name < b.Name
			})
			title, said := c.listTitle(ctx, output.CountOrNo(len(rows), "Cloud SQL instance", "Cloud SQL instances", "Cloud SQL instances"), profile)
			return rt.RenderTitled(title, rows, func() output.Grid { return sqlInstanceGrid(rows, said) })
		}),
	}
}

// sqlInstanceGrid is the table of sql instance list.
func sqlInstanceGrid(rows []sqlInstanceView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, headerRegion, "VERSION", "STATE", "PRIVATE_IP", "DISK", "GROWS", "BACKUP", "STORED", "PITR", "HA", "PROTECTED", "ON-DELETE", "PUBLIC_IP", "TIER"},
		Empty: "no Cloud SQL instances", Context: []string{headerProject, headerRegion}, Said: said, Optional: []string{"VERSION", "PUBLIC_IP", "TIER"}}
	for _, v := range rows {
		g.Rows = append(g.Rows, []string{v.Name, v.Project, v.Region, v.DatabaseVersion, v.status(), dash(strings.Join(v.PrivateIPs, ",")),
			fmt.Sprintf("%dGB", v.DiskSizeGB), v.grows(), v.Backup.daily(), v.Backup.stored(), v.Backup.pitr(), yesNo(v.HighAvailability), yesNo(v.DeletionProtection), v.Backup.onDelete(), dash(strings.Join(v.PublicIPs, ",")), v.Tier})
	}
	return g
}

// stored says where the backups are in a cell: "us", "default" for the
// multi-region closest to the instance.
func (b sqlBackupSettings) stored() string {
	switch {
	case b.Enhanced:
		return "vault"
	case b.Location == "":
		return "default"
	}
	return b.Location
}

// onDelete says in a cell what becomes of the backups once the instance is
// deleted: "keep" or "delete", and "+final" when a last one is taken.
func (b sqlBackupSettings) onDelete() string {
	s := "delete"
	if b.Enhanced || b.RetainedAfterDelete {
		s = "keep"
	}
	if b.FinalBackup {
		s += "+final"
	}
	return s
}

// daily says the automated backup in a cell: "18:00 UTC, keeps 7", "off".
func (b sqlBackupSettings) daily() string {
	if b.Enhanced {
		return "enhanced"
	}
	if !b.Enabled {
		return "off"
	}
	s := "daily"
	if b.StartTime != "" {
		s = b.StartTime + " UTC"
	}
	if b.RetainedBackups > 0 {
		s += ", keeps " + strconv.FormatInt(b.RetainedBackups, 10)
	}
	return s
}

// pitr says point-in-time recovery in a cell: "7 days", "on", "off".
func (b sqlBackupSettings) pitr() string {
	switch {
	case !b.PointInTimeRecovery:
		return "off"
	case b.LogRetentionDays > 0:
		return output.Count(int(b.LogRetentionDays), "day", "days")
	}
	return "on"
}

func sqlInstanceGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <instance>",
		Short: "Show a Cloud SQL instance and how it is protected",
		Long: help(docSQL,
			`Show a Cloud SQL instance: its place, version, size and addresses, and
how it is protected.`,
			`Protection:
  - the daily backup: its time, how many are kept and where
  - point-in-time recovery, and the days of logs it keeps
  - high availability: a standby in a second zone
  - deletion protection, and what is left of the backups once the
    instance is deleted`,
			sqlArgHelp,
			sqlSecretsHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql instance get db-1

  # as JSON
  polyctl gcp sql instance get db-1 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			l, err := sqlArg(cmd.Context(), rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			v := l.view()
			rt.Infof("Cloud SQL instance %s %s", v.Name, l.target().Via())
			return rt.Render(v, func() output.Grid { return sqlInstanceDetailGrid(v, l.setFlags()) })
		},
	}
}

// sqlInstanceDetailGrid is the view of sql instance get.
func sqlInstanceDetailGrid(v sqlInstanceView, flags []*sqladmin.DatabaseFlags) output.Grid {
	zone := v.Zone
	ha := "no: one zone"
	if v.HighAvailability {
		ha = "yes"
		if v.SecondaryZone != "" {
			ha += ": standby in " + v.SecondaryZone
		}
	}
	b := v.Backup
	backup := "off"
	if b.Enabled {
		backup = "on"
		if b.StartTime != "" {
			backup += ": daily, in the 4 hours from " + b.StartTime + " UTC"
		}
	}
	kept := "-"
	if b.RetainedBackups > 0 {
		kept = "the newest " + strconv.FormatInt(b.RetainedBackups, 10) + " automated backups"
	}
	location := b.Location
	if location == "" {
		location = "default: the multi-region closest to the instance"
	}
	if b.Enhanced {
		backup, kept, location = "enhanced: taken by the Backup and DR Service, by its backup plan", "as the backup plan says", "a backup vault"
	}
	pitr := "off"
	if b.PointInTimeRecovery {
		pitr = "on"
		if b.LogRetentionDays > 0 {
			pitr += ": any moment of the last " + output.Count(int(b.LogRetentionDays), "day", "days")
		}
	}
	after := "deleted with the instance"
	if b.RetainedAfterDelete || b.Enhanced {
		after = "kept"
	}
	final := "none"
	if b.FinalBackup {
		final = "taken when the instance is deleted"
		if b.FinalBackupRetentionDays > 0 {
			final += ", kept " + output.Count(int(b.FinalBackupRetentionDays), "day", "days")
		}
	}
	state := v.State
	if v.Stopped {
		state = v.status() + ": its owner stopped it"
	}
	resize := "off: the disk keeps its size"
	if v.DiskAutoResize {
		resize = "on: the disk grows as it fills up, without a limit"
		if v.DiskAutoResizeLimitGB > 0 {
			resize = fmt.Sprintf("on: the disk grows as it fills up, to %dGB at most", v.DiskAutoResizeLimitGB)
		}
	}
	kind := "primary"
	if v.Replica {
		kind = "read replica of " + orNone(v.Primary)
	}
	tier, _ := sqlTierOf(v.Tier)
	g := output.KV("name", v.Name, "project", v.Project, "region", v.Region, "zone", zone, "version", v.DatabaseVersion, "edition", dash(v.Edition), "tier", tier.String(),
		"state", state, "kind", kind, "replicas", orNone(strings.Join(v.Replicas, ", ")),
		"private ip", orNone(strings.Join(v.PrivateIPs, ", ")), "public ip", orNone(strings.Join(v.PublicIPs, ", ")),
		"disk", fmt.Sprintf("%dGB %s", v.DiskSizeGB, v.DiskType), "disk auto-resize", resize, "high availability", ha, "deletion protection", switchWord(v.DeletionProtection),
		"automated backups", backup, "backups kept", kept, "backup location", location, "point-in-time recovery", pitr,
		"backups after deletion", after, "final backup", final, "database flags", orNone(strings.Join(sqlFlagsShown(v.DatabaseVersion, flags), ", ")), "created", v.CreateTime)
	return g
}

// switchWord writes a switch of a detail view.
func switchWord(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
