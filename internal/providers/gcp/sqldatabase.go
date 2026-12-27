package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The databases of a Cloud SQL instance: listed with their character set,
// created and deleted.

// sqlDatabaseView is the output shape of a database of a Cloud SQL
// instance.
type sqlDatabaseView struct {
	Name      string `json:"name" yaml:"name"`
	Instance  string `json:"instance" yaml:"instance"`
	Profile   string `json:"profile" yaml:"profile"`
	Project   string `json:"project" yaml:"project"`
	Charset   string `json:"charset" yaml:"charset"`
	Collation string `json:"collation" yaml:"collation"`
	// System marks a database of the server itself, which stays.
	System bool `json:"system" yaml:"system"`
}

// The engines of Cloud SQL, as a database version starts.
const (
	sqlMySQL     = "MYSQL"
	sqlPostgres  = "POSTGRES"
	sqlSQLServer = "SQLSERVER"
)

// sqlSystemDatabases are the databases of the server itself, by engine:
// Cloud SQL lists some of them, and none can be deleted.
var sqlSystemDatabases = map[string][]string{
	sqlMySQL:     {"information_schema", "mysql", "performance_schema", "sys"},
	sqlPostgres:  {"postgres", "template0", "template1", "cloudsqladmin"},
	sqlSQLServer: {"master", "model", "msdb", "tempdb"},
}

// sqlEngine is the engine of a database version: MYSQL for MYSQL_8_4.
func sqlEngine(version string) string {
	engine, _, _ := strings.Cut(version, "_")
	return engine
}

// sqlMaxDatabaseName is the longest name of a database.
const sqlMaxDatabaseName = 64

// checkSQLDatabaseName validates the name of a new database.
func checkSQLDatabaseName(name string) error {
	switch {
	case name == "":
		return errors.New("the name of the database is required")
	case len([]rune(name)) > sqlMaxDatabaseName:
		return fmt.Errorf("the name of a database has at most %d characters, %q has %d", sqlMaxDatabaseName, name, len([]rune(name)))
	case strings.ContainsAny(name, "/\\\x00") || strings.TrimSpace(name) != name:
		return fmt.Errorf("%q is not a name for a database: leave out slashes, and spaces at its ends", name)
	}
	return nil
}

// sqlDatabases lists the databases of the instance: its own first, then
// those of the server, each by name.
func (l *locatedSQL) databases(ctx context.Context) ([]sqlDatabaseView, error) {
	call := l.c.sql.Databases.List(l.c.project, l.name())
	l.c.asProject(call)
	res, err := call.Context(ctx).Do()
	if err != nil {
		return nil, l.startFirst(l.c.sqlErr(err))
	}
	system := sqlSystemDatabases[sqlEngine(l.inst.DatabaseVersion)]
	out := make([]sqlDatabaseView, 0, len(res.Items))
	for _, d := range res.Items {
		if d != nil {
			out = append(out, sqlDatabaseView{Name: d.Name, Instance: l.name(), Profile: l.profile, Project: l.c.project, Charset: d.Charset,
				Collation: d.Collation, System: slices.Contains(system, strings.ToLower(d.Name))})
		}
	}
	slices.SortStableFunc(out, func(a, b sqlDatabaseView) int {
		if a.System != b.System {
			return map[bool]int{true: 1, false: -1}[a.System]
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

// startFirst adds to an error of a request that needs the database server
// that the instance is stopped, when it is.
func (l *locatedSQL) startFirst(err error) error {
	if moved := (sqlMoved{}); err == nil || !l.view().Stopped || errors.Is(err, platform.ErrUnauthorized) || errors.As(err, &moved) {
		return err
	}
	return fmt.Errorf("%w (Cloud SQL instance %s is stopped: `polyctl gcp sql instance start %s` starts it)", err, l.name(), l.ref())
}

func newSQLDatabaseCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "database",
		Short: "List, create and delete the databases of an instance",
		Long: help(docSQLDatabases,
			`List the databases of a Cloud SQL instance with the character set and
the collation of each one, create a database and delete databases.`),
	}
	cmd.AddCommand(sqlDatabaseListCmd(rt), sqlDatabaseCreateCmd(rt), sqlDatabaseDeleteCmd(rt))
	return cmd
}

func sqlDatabaseListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list <instance>",
		Short: "List the databases of a Cloud SQL instance",
		Long: help(docSQLDatabases,
			`List the databases of a Cloud SQL instance, with the character set and
the collation of each one.`,
			`SYSTEM marks the databases of the server itself, such as mysql or
postgres, which cannot be deleted. They come last.`,
			sqlArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp sql database list db-1

  # as JSON
  polyctl gcp sql database list db-1 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			rows, err := l.databases(ctx)
			if err != nil {
				return err
			}
			title := fmt.Sprintf("%s of Cloud SQL instance %s %s", output.CountOrNo(len(rows), "database", "databases", "databases"), l.name(), l.target().Via())
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", "CHARSET", "COLLATION", "SYSTEM"}, Empty: "no databases"}
				for _, d := range rows {
					g.Rows = append(g.Rows, []string{d.Name, dash(d.Charset), dash(d.Collation), yesNo(d.System)})
				}
				return g
			})
		},
	}
}

func sqlDatabaseCreateCmd(rt *app.Runtime) *cobra.Command {
	var charset, collation string
	cmd := &cobra.Command{
		Use:   "create <instance> <database>",
		Short: "Create a database in a Cloud SQL instance",
		Long: help(docSQLDatabases,
			`Create an empty database in a Cloud SQL instance. A name the instance
has already is refused.`,
			`Character set and collation:
  --charset and --collation set them, such as utf8mb4 and
  utf8mb4_0900_ai_ci. Without them the database gets the defaults of
  Cloud SQL for the version. On PostgreSQL these are UTF8 and
  en_US.UTF8: it takes others from a SQL client only.`,
			sqlArgHelp,
			confirmHelp(`  A missing <database> is asked for, and you confirm the database.`)),
		Example: `  polyctl gcp sql database create db-1 shop

  # with a character set and a collation, in a script
  polyctl gcp sql database create db-1 shop --charset utf8mb4 \
    --collation utf8mb4_0900_ai_ci --yes`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 1)
			if len(args) > 1 {
				if err := checkSQLDatabaseName(name); err != nil {
					return app.UsageErrf("<database>: %v", err)
				}
			}
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			if name == "" {
				if name, err = rt.AskInput("<database>", "Name of the new database of "+l.name(), "", func(s string) error {
					return checkSQLDatabaseName(strings.TrimSpace(s))
				}); err != nil {
					return err
				}
			}
			if err := checkSQLCharset(l, charset, collation); err != nil {
				return err
			}
			dbs, err := l.databases(ctx)
			if err != nil {
				return err
			}
			if i := slices.IndexFunc(dbs, func(d sqlDatabaseView) bool { return d.Name == name }); i >= 0 {
				return fmt.Errorf("%w: Cloud SQL instance %s has a database %s already (%s, %s)", platform.ErrInvalidInput, l.label(), name,
					orDefault(dbs[i].Charset), orDefault(dbs[i].Collation))
			}
			detail := "character set " + orDefault(charset) + ", collation " + orDefault(collation)
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "sql-database/" + l.name() + "/" + name, Action: platform.Created, ID: name, Desc: detail, Apply: func(ctx context.Context) (platform.Change, error) {
				call := l.c.sql.Databases.Insert(l.c.project, l.name(), &sqladmin.Database{Name: name, Instance: l.name(), Project: l.c.project, Charset: charset, Collation: collation})
				l.c.asProject(call)
				op, err := call.Context(ctx).Do()
				_, err = l.c.finishSQLOp(ctx, op, err, "sql-database/"+name, "created", true, sqlWaitTimeout)
				return platform.Change{}, l.startFirst(err)
			}})
			return askAndEnsure(ctx, rt, "gcp.sql.database.create", l.target(), &plan,
				fmt.Sprintf("Create database %s in Cloud SQL instance %s (%s)?", name, l.label(), detail), "no database was created")
		},
	}
	f := cmd.Flags()
	f.StringVar(&charset, "charset", "", "character set of the database, such as utf8mb4 (default: that of Cloud SQL)")
	f.StringVar(&collation, "collation", "", "collation of the database, such as utf8mb4_0900_ai_ci (default: that of Cloud SQL)")
	app.FlagValue(f, "charset", "name")
	app.FlagValue(f, "collation", "name")
	return cmd
}

// orDefault writes a setting that Cloud SQL chooses when it is not given.
func orDefault(s string) string {
	if s == "" {
		return "the default"
	}
	return s
}

// checkSQLCharset refuses a character set or a collation the Cloud SQL
// Admin API does not take: on PostgreSQL every one but its defaults.
func checkSQLCharset(l *locatedSQL, charset, collation string) error {
	if sqlEngine(l.inst.DatabaseVersion) != sqlPostgres {
		return nil
	}
	if (charset == "" || strings.EqualFold(charset, "UTF8")) && (collation == "" || strings.EqualFold(collation, "en_US.UTF8")) {
		return nil
	}
	return app.UsageErrf("Cloud SQL creates a PostgreSQL database with UTF8 and en_US.UTF8: for others, run CREATE DATABASE in a SQL client (Cloud SQL instance %s)", l.name())
}

func sqlDatabaseDeleteCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <instance> <database>...",
		Short: "Delete databases of a Cloud SQL instance",
		Long: help(docSQLDatabases,
			`Delete one or more databases of a Cloud SQL instance with their data.
The instance and its other databases stay. This cannot be undone: a
deleted database comes back only by a restore of the whole instance into
a new one.`,
			`The databases of the server itself, such as mysql or postgres, are
refused. A smaller database does not make the disk of the instance
smaller: "sql disk shrink" does.`,
			sqlArgHelp,
			confirmHelp(`  Without <database> you choose from the list. The databases are shown
  with the newest backup of the instance, and you confirm the deletion.`)),
		Example: `  polyctl gcp sql database delete db-1 shop_old

  # several, in a script
  polyctl gcp sql database delete db-1 shop_old shop_test --yes

  # show what would be deleted, and delete nothing
  polyctl gcp sql database delete db-1 shop_old --dry-run`,
		Args: app.MinArgsOrInteractive(rt, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
			if err != nil {
				return err
			}
			dbs, err := l.databases(ctx)
			if err != nil {
				return err
			}
			var names []string
			if len(args) > 1 {
				names = args[1:]
			} else {
				var opts []prompt.Option
				for _, d := range dbs {
					if !d.System {
						opts = append(opts, prompt.Option{Label: prompt.Cells(d.Name, d.Charset, d.Collation), Value: d.Name})
					}
				}
				if names, err = rt.ChooseMany(app.Choice{Title: "Databases to delete from " + l.titled(), Arg: "<database>", What: "database of its own in Cloud SQL instance " + l.name(), Options: opts}); err != nil {
					return err
				}
			}
			var picked []sqlDatabaseView
			for _, name := range names {
				i := slices.IndexFunc(dbs, func(d sqlDatabaseView) bool { return d.Name == name })
				switch {
				case i < 0:
					return fmt.Errorf("%w: database %q in Cloud SQL instance %s; `polyctl gcp sql database list %s` shows them", platform.ErrNotFound, name, l.label(), l.ref())
				case dbs[i].System:
					return fmt.Errorf("%w: database %s belongs to the server of Cloud SQL instance %s and cannot be deleted", platform.ErrInvalidInput, name, l.name())
				case !slices.ContainsFunc(picked, func(d sqlDatabaseView) bool { return d.Name == name }):
					picked = append(picked, dbs[i])
				}
			}
			return runSQLDatabaseDelete(ctx, rt, l, picked)
		},
	}
}

// runSQLDatabaseDelete shows the databases and the backup they could come
// back from, confirms and deletes them one after the other: Cloud SQL runs
// one operation of an instance at a time.
func runSQLDatabaseDelete(ctx context.Context, rt *app.Runtime, l *locatedSQL, dbs []sqlDatabaseView) error {
	// Several fail as a whole; the error of a single one is the answer.
	plan := platform.Plan{ContinueOnError: len(dbs) > 1}
	names := make([]string, 0, len(dbs))
	for _, d := range dbs {
		names = append(names, d.Name)
		plan.Add(platform.Step{Resource: "sql-database/" + l.name() + "/" + d.Name, Action: platform.Deleted, ID: d.Name, Desc: strings.TrimSpace(d.Charset + " " + d.Collation),
			Apply: func(ctx context.Context) (platform.Change, error) {
				call := l.c.sql.Databases.Delete(l.c.project, l.name(), d.Name)
				l.c.asProject(call)
				op, err := call.Context(ctx).Do()
				_, err = l.c.finishSQLOp(ctx, op, err, "sql-database/"+d.Name, "deleted", true, sqlWaitTimeout)
				return platform.Change{}, l.startFirst(err)
			}})
	}
	l.sayNewestBackup(ctx, rt)
	what := "database " + names[0]
	if len(names) > 1 {
		what = fmt.Sprintf("%d databases (%s)", len(names), strings.Join(names, ", "))
	}
	return askAndEnsure(ctx, rt, "gcp.sql.database.delete", l.target(), &plan,
		fmt.Sprintf("Delete %s of Cloud SQL instance %s with the data?", what, l.label()), "no database was deleted")
}

// sayNewestBackup says, before something of the instance is deleted or
// changed for good, which backup it could come back from.
func (l *locatedSQL) sayNewestBackup(ctx context.Context, rt *app.Runtime) {
	runs, err := l.c.listSQLBackupRuns(ctx, l.name())
	if err != nil {
		rt.Infof("warning: the backups of Cloud SQL instance %s could not be read: %v", l.name(), err)
		return
	}
	backups := make([]sqlBackupView, 0, len(runs))
	for _, r := range runs {
		backups = append(backups, sqlBackupFromRun(r))
	}
	newestFirst(backups)
	if b := newestBackup(backups, sqlBackupSuccessful); b != nil {
		rt.Infof("the newest backup of Cloud SQL instance %s is %s (%s, %s)", l.name(), b.ID, b.Type, b.StartTime)
		return
	}
	if l.view().Backup.Enhanced {
		l.noteVault(rt)
		return
	}
	rt.Infof("warning: Cloud SQL instance %s has no successful backup; `polyctl gcp sql backup create %s` takes one", l.name(), l.ref())
}
