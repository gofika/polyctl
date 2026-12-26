package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/sqladmin/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The database users of a Cloud SQL instance: one is created, or gets a
// new password. polyctl never prints the list of them, nor a password.
//
// The API would do either by itself: users.insert gives a user that exists
// the new password, and users.update creates one that does not. So the
// list is read first, to do what was asked for and nothing else.

// sqlAnyHost is the host of a MySQL user that may connect from anywhere.
const sqlAnyHost = "%"

// sqlBuiltIn is the type of a user with a password; the API leaves it out
// too. The others log in with an account of Google Cloud or Entra ID.
const sqlBuiltIn = "BUILT_IN"

// sqlUserMax is the longest name of a user, by engine.
var sqlUserMax = map[string]int{sqlMySQL: 32, sqlPostgres: 63, sqlSQLServer: 128}

// checkSQLUserName validates the name of a database user of an engine.
func checkSQLUserName(engine, name string) error {
	longest := cmp.Or(sqlUserMax[engine], 128)
	switch {
	case name == "":
		return app.UsageErrf("the name of the user is required")
	case strings.TrimSpace(name) != name || strings.ContainsAny(name, "\r\n\t\x00"):
		return app.UsageErrf("%q is not a name for a user: leave out spaces at its ends and line breaks", name)
	case engine == sqlMySQL && strings.Contains(name, "@"):
		user, host, _ := strings.Cut(name, "@")
		return app.UsageErrf("%q names a user and a host: pass the user as %s and the host with --host '%s'", name, user, host)
	case len([]rune(name)) > longest:
		return app.UsageErrf("the name of a user has at most %d characters, %q has %d", longest, name, len([]rune(name)))
	}
	return nil
}

// usersNamed are the database users of the instance called name: of MySQL
// one for each host it may connect from.
func (l *locatedSQL) usersNamed(ctx context.Context, name string) ([]*sqladmin.User, error) {
	call := l.c.sql.Users.List(l.c.project, l.name())
	l.c.asProject(call)
	res, err := call.Context(ctx).Do()
	if err != nil {
		return nil, l.startFirst(l.c.sqlErr(err))
	}
	return slices.DeleteFunc(res.Items, func(u *sqladmin.User) bool { return u == nil || u.Name != name }), nil
}

// sqlUserLabel names a user in sentences: "app@%" of MySQL, "app".
func sqlUserLabel(name, host string) string {
	if host == "" {
		return name
	}
	return name + "@" + host
}

// sqlUserOptions are the flags of both commands.
type sqlUserOptions struct {
	host     string
	password app.PasswordFlags
}

func (o *sqlUserOptions) addFlags(cmd *cobra.Command, host string) {
	f := cmd.Flags()
	f.StringVar(&o.host, "host", "", host)
	app.FlagValue(f, "host", "host")
	o.password = app.PasswordFlags{Name: "password", What: "password of the user"}
	o.password.AddFlags(f)
}

// find reads the arguments: the instance, the name of the user and whether
// --host goes with its engine.
func (o *sqlUserOptions) find(ctx context.Context, rt *app.Runtime, args []string, title string) (*locatedSQL, string, error) {
	l, err := sqlArg(ctx, rt, args, "Cloud SQL instance", nil)
	if err != nil {
		return nil, "", err
	}
	engine := sqlEngine(l.inst.DatabaseVersion)
	if o.host != "" && engine != sqlMySQL {
		return nil, "", app.UsageErrf("--host goes with a MySQL user only: Cloud SQL instance %s is %s", l.name(), l.inst.DatabaseVersion)
	}
	name := app.Arg(args, 1)
	if len(args) < 2 {
		if name, err = rt.AskInput("<user>", title+" "+l.name(), "", func(s string) error { return checkSQLUserName(engine, strings.TrimSpace(s)) }); err != nil {
			return nil, "", err
		}
		name = strings.TrimSpace(name)
	}
	return l, name, checkSQLUserName(engine, name)
}

// readPassword reads the password. A dry run needs none, and asks for
// none; one a flag names is read, to check it.
func (o *sqlUserOptions) readPassword(ctx context.Context, rt *app.Runtime) (string, error) {
	if rt.DryRun() && !o.password.Given() {
		return "", nil
	}
	return o.password.Read(ctx, rt)
}

const sqlPasswordHelp = `The password comes from a file (--password-file), from stdin
(--password-stdin) or from an environment variable (--password-env), or
is typed twice on a terminal, hidden. It is never an argument and never
printed.`

func newSQLUserCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Create a database user, and set a password",
		Long: help(docSQLUsers,
			`Create a user of the database server of a Cloud SQL instance, and give a
user a new password. polyctl never prints the list of users.`),
	}
	cmd.AddCommand(sqlUserCreateCmd(rt), sqlUserSetPasswordCmd(rt))
	return cmd
}

func sqlUserCreateCmd(rt *app.Runtime) *cobra.Command {
	o := &sqlUserOptions{}
	cmd := &cobra.Command{
		Use:   "create <instance> <user>",
		Short: "Create a database user with a password",
		Long: help(docSQLUsers,
			`Create a user of the database server of a Cloud SQL instance, with a
password. A user that exists is refused, and keeps its password.`,
			sqlPasswordHelp,
			`Of MySQL, --host says where the user may connect from: an address, a
pattern such as 10.0.0.%, or % for anywhere, which is the default.`,
			`Cloud SQL lets a new user do nearly everything on the instance (the role
cloudsqlsuperuser, on MySQL 5.7 the privileges of root). GRANT and REVOKE
in a SQL client change that.`,
			sqlArgHelp,
			confirmHelp(`  Without <user> you are asked for the name. You confirm the user.`)),
		Example: `  polyctl gcp sql user create db-1 app

  # in a script: the password from a file
  polyctl gcp sql user create db-1 app --password-file app.pw --yes

  # MySQL: only from the addresses of one subnetwork
  polyctl gcp sql user create db-1 app --host '10.0.0.%'`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, name, err := o.find(ctx, rt, args, "Name of the new user of")
			if err != nil {
				return err
			}
			host := o.host
			if host == "" && sqlEngine(l.inst.DatabaseVersion) == sqlMySQL {
				host = sqlAnyHost
			}
			label := sqlUserLabel(name, host)
			users, err := l.usersNamed(ctx, name)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(users, func(u *sqladmin.User) bool { return u.Host == host }) {
				return fmt.Errorf("%w: Cloud SQL instance %s has a user %s already; `polyctl gcp sql user set-password %s %s` gives it another password",
					platform.ErrInvalidInput, l.label(), label, l.name(), name)
			}
			if len(users) > 0 {
				rt.Infof("note: Cloud SQL instance %s has a user %s for another host already: %s is a user of its own", l.name(), name, label)
			}
			password, err := o.readPassword(ctx, rt)
			if err != nil {
				return err
			}
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "sql-user/" + l.name() + "/" + label, Action: platform.Created, ID: label, Desc: "with a password", Apply: func(ctx context.Context) (platform.Change, error) {
				call := l.c.sql.Users.Insert(l.c.project, l.name(), &sqladmin.User{Name: name, Host: host, Password: password})
				l.c.asProject(call)
				op, err := call.Context(ctx).Do()
				_, err = l.c.finishSQLOp(ctx, op, err, "sql-user/"+label, "created", true, sqlWaitTimeout)
				return platform.Change{}, app.HidePassword(l.startFirst(err), password)
			}})
			return askAndEnsure(ctx, rt, "gcp.sql.user.create", l.target(), &plan,
				fmt.Sprintf("Create user %s in Cloud SQL instance %s?", label, l.label()), "no user was created")
		},
	}
	o.addFlags(cmd, "where the MySQL user may connect from, such as 10.0.0.% (default: %, anywhere)")
	return cmd
}

func sqlUserSetPasswordCmd(rt *app.Runtime) *cobra.Command {
	o := &sqlUserOptions{}
	cmd := &cobra.Command{
		Use:   "set-password <instance> <user>",
		Short: "Give a database user a new password",
		Long: help(docSQLUsers,
			`Give a user of the database server of a Cloud SQL instance a new
password. New connections need it at once; open ones stay. A user that
does not exist is exit code 4, and none is created.`,
			sqlPasswordHelp,
			`MySQL keeps a user for each host it may connect from. When the instance
has <user> for one host, that one is taken; for several, --host names it.`,
			`A user that logs in with an IAM account has no password.`,
			sqlArgHelp,
			confirmHelp(`  Without <user> you are asked for the name. You confirm the change.`)),
		Example: `  polyctl gcp sql user set-password db-1 app

  # in a script: the password on stdin
  printf '%s\n' "$PW" | polyctl gcp sql user set-password db-1 app \
    --password-stdin --yes

  # the built-in user of PostgreSQL
  polyctl gcp sql user set-password db-2 postgres`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, name, err := o.find(ctx, rt, args, "User of")
			if err != nil {
				return err
			}
			users, err := l.usersNamed(ctx, name)
			if err != nil {
				return err
			}
			if o.host != "" {
				users = slices.DeleteFunc(users, func(u *sqladmin.User) bool { return u.Host != o.host })
			}
			if len(users) == 0 {
				return fmt.Errorf("%w: user %s of Cloud SQL instance %s; `polyctl gcp sql user create %s %s` creates it", platform.ErrNotFound, sqlUserLabel(name, o.host), l.label(), l.name(), name)
			}
			hosts := make([]string, 0, len(users))
			for _, u := range users {
				hosts = append(hosts, u.Host)
			}
			u, err := app.OneOf(rt, &app.AmbiguousError{What: "user " + name + " of Cloud SQL instance " + l.name(), Candidates: hosts, Hint: "pass --host <host>"}, users,
				func(u *sqladmin.User) string { return sqlUserLabel(u.Name, u.Host) })
			if err != nil {
				return err
			}
			label := sqlUserLabel(u.Name, u.Host)
			if u.Type != "" && u.Type != sqlBuiltIn {
				return fmt.Errorf("user %s of Cloud SQL instance %s has no password: it is of the type %s", label, l.label(), u.Type)
			}
			password, err := o.readPassword(ctx, rt)
			if err != nil {
				return err
			}
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "sql-user/" + l.name() + "/" + label, Action: platform.Updated, ID: label, Desc: "new password", Apply: func(ctx context.Context) (platform.Change, error) {
				call := l.c.sql.Users.Update(l.c.project, l.name(), &sqladmin.User{Name: u.Name, Host: u.Host, Password: password}).Name(u.Name)
				if u.Host != "" {
					call = call.Host(u.Host)
				}
				l.c.asProject(call)
				op, err := call.Context(ctx).Do()
				_, err = l.c.finishSQLOp(ctx, op, err, "sql-user/"+label, "updated", true, sqlWaitTimeout)
				return platform.Change{}, app.HidePassword(l.startFirst(err), password)
			}})
			return askAndEnsure(ctx, rt, "gcp.sql.user.set-password", l.target(), &plan,
				fmt.Sprintf("Give user %s of Cloud SQL instance %s a new password?", label, l.label()), "the password was not changed")
		},
	}
	o.addFlags(cmd, "host of the MySQL user, when the instance has it for several")
	return cmd
}
