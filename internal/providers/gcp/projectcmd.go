package gcp

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/cloudresourcemanager/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// ---------------------------------------------------------------- project

func newProjectCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "project",
		Short: "Choose the default project and the projects polyctl works on",
		Long: help(docProjects,
			`Choose which Google Cloud projects of your account polyctl works on.`,
			`An account works on every project its credentials see, even one created
later. You disable the projects you do not use: a disabled project is
left out of every sync, list and lookup. One enabled project is the
default project, where new resources are created.`,
			`Start here:
  polyctl gcp project list      list the projects; * marks the default
  polyctl gcp project use <id>  make a project the default
  polyctl gcp project enable    choose the enabled projects from a list`,
			`--project <id> on a gcp dns or gcp compute command still reaches a
disabled project, for that one call.`),
	}
	cmd.AddCommand(newProjectListCmd(rt), newProjectCurrentCmd(rt), newProjectUseCmd(rt),
		newProjectEnableCmd(rt, "enable", false), newProjectDisableCmd(rt, "disable", false),
		// The names these two had while the account held a selection.
		newProjectEnableCmd(rt, "add", true), newProjectDisableCmd(rt, "remove", true))
	return cmd
}

type projectRow struct {
	ProjectID string `json:"project_id" yaml:"project_id"`
	Name      string `json:"name" yaml:"name"`
	Number    int64  `json:"project_number" yaml:"project_number"`
	State     string `json:"state" yaml:"state"`
	Enabled   bool   `json:"enabled" yaml:"enabled"`
	// Selected is Enabled under the name it had in polyctl 0.4.0.
	// Deprecated: read Enabled.
	Selected bool `json:"selected" yaml:"selected"`
	Default  bool `json:"default" yaml:"default"`
	// hidden marks a project the credentials do not list.
	hidden bool
}

// projectRows lists the active projects visible to the credentials, each
// enabled unless it is disabled. The default project and the disabled
// projects the list does not show (no permission to list them, or deleted
// since) are appended without name and state. Credentials that cannot
// list projects are an error: the account works on its default project
// alone.
func projectRows(ctx context.Context, c *client) ([]projectRow, error) {
	projects, canList, err := c.visibleProjects(ctx)
	if err != nil {
		return nil, err
	}
	def, disabled := c.cov.def, c.cov.disabled
	if !canList {
		return nil, fmt.Errorf("%w: the credentials of %s cannot list projects (%v); the account works on its default project %s alone",
			platform.ErrUnauthorized, c.accountLabel(), c.cov.cannotList, def)
	}
	rows := make([]projectRow, 0, len(projects))
	seen := map[string]bool{}
	add := func(r projectRow) {
		r.Default = r.ProjectID == def
		r.Enabled = r.Default || !slices.Contains(disabled, r.ProjectID)
		r.Selected = r.Enabled
		seen[r.ProjectID] = true
		rows = append(rows, r)
	}
	for _, p := range projects {
		add(projectRow{ProjectID: p.ProjectId, Name: p.Name, Number: p.ProjectNumber, State: p.LifecycleState})
	}
	rest := append([]string{def}, disabled...)
	sort.Strings(rest[1:])
	for _, p := range rest {
		if !seen[p] {
			add(projectRow{ProjectID: p, hidden: true})
		}
	}
	return rows, nil
}

func newProjectListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the projects your credentials see",
		Long: help(docProjects,
			`List the projects your credentials see. The ENABLED column says whether
polyctl works on a project, and * marks the default project.`,
			`A project is enabled unless you disabled it. The command needs the
network.`),
		Example: `  polyctl gcp project list

  # as JSON, for a script
  polyctl gcp project list -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			rows, err := projectRows(cmd.Context(), c)
			if err != nil {
				return err
			}
			enabled := 0
			for _, r := range rows {
				if r.Enabled {
					enabled++
				} else if r.hidden {
					rt.Infof("note: disabled project %s is not visible to the credentials (to forget it: polyctl gcp project enable %s)", r.ProjectID, r.ProjectID)
				}
			}
			rt.Infof("%s via gcp/%s, %d enabled, %d disabled", output.Count(len(rows), "project", "projects"), prof.Name, enabled, len(rows)-enabled)
			return rt.Render(rows, func() output.Grid { return projectGrid(rows) })
		},
	}
}

// projectGrid is the table of project list: * marks the default project.
func projectGrid(rows []projectRow) output.Grid {
	g := output.Grid{Headers: []string{"PROJECT_ID", "NAME", "NUMBER", "STATE", "ENABLED"}, Empty: "no projects",
		Optional: []string{"NAME", "NUMBER", "STATE"}}
	for _, r := range rows {
		marker, enabled, number := "", "no", ""
		if r.Default {
			marker = " *"
		}
		if r.Enabled {
			enabled = "yes"
		}
		if r.Number != 0 {
			number = fmt.Sprint(r.Number)
		}
		g.Rows = append(g.Rows, []string{r.ProjectID + marker, r.Name, number, r.State, enabled})
	}
	return g
}

type currentProject struct {
	Profile string `json:"profile" yaml:"profile"`
	// Project is the default project; Disabled the projects kept out of
	// every sync. The enabled projects are not stored: project list reads
	// them.
	Project  string   `json:"project" yaml:"project"`
	Disabled []string `json:"disabled_projects" yaml:"disabled_projects"`
	Method   string   `json:"method" yaml:"method"`
	Account  string   `json:"account,omitempty" yaml:"account,omitempty"`
}

// currentOf reads the projects of a profile's gcp account from the config.
func currentOf(rt *app.Runtime, profile string) (currentProject, error) {
	cfg, err := rt.Config()
	if err != nil {
		return currentProject{}, err
	}
	p, err := cfg.Account(profile, platform.GCP)
	if err != nil {
		return currentProject{}, err
	}
	account := p.Metadata["email"]
	if account == "" {
		account = p.Metadata["client_email"]
	}
	disabled := disabledProjects(p.Metadata)
	sort.Strings(disabled)
	if disabled == nil {
		disabled = []string{}
	}
	return currentProject{Profile: profile, Project: strings.TrimSpace(p.Metadata[metaProject]), Disabled: disabled, Method: p.Metadata["method"], Account: account}, nil
}

func renderCurrent(rt *app.Runtime, cur currentProject) error {
	return rt.Render(cur, func() output.Grid {
		return output.KV("profile", cur.Profile, "project", cur.Project, "disabled", strings.Join(cur.Disabled, ", "), "method", cur.Method, "account", cur.Account)
	})
}

func newProjectCurrentCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "current",
		Short: "Show the default project and the disabled projects",
		Long: help(docProjects,
			`Show the default project and the disabled projects of your GCP account.`,
			`This reads the local configuration only, so it works with --offline too.
The enabled projects are all the others your credentials see: "project
list" shows them.`),
		Example: `  polyctl gcp project current

  # as JSON, for a script
  polyctl gcp project current -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			cur, err := currentOf(rt, name)
			if err != nil {
				return err
			}
			return renderCurrent(rt, cur)
		},
	}
}

// projectArgs checks the project ids given to use, enable or disable.
func projectArgs(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		a = strings.TrimSpace(a)
		if err := checkProjectID(a); err != nil {
			return nil, app.UsageErrf("%v", err)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// projectBook is what the coverage helpers of app need to know about the
// projects of a profile's gcp account.
type projectBook struct {
	rt      *app.Runtime
	profile string
}

func (b projectBook) Target() platform.Target {
	return platform.Target{Platform: platform.GCP, Profile: b.profile}
}
func (projectBook) Noun() string    { return "project" }
func (b projectBook) Label() string { return "gcp/" + b.profile }
func (b projectBook) KeepOne() string {
	return "an account needs one (to drop the account: polyctl auth logout gcp --profile " + b.profile + ")"
}

// Save stores the default project and the disabled projects in the
// metadata of the account.
func (b projectBook) Save(_ context.Context, def string, disabled []string) error {
	cfg, err := b.rt.ReloadConfig()
	if err != nil {
		return err
	}
	a, err := cfg.Account(b.profile, platform.GCP)
	if err != nil {
		return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	if a.Metadata == nil {
		a.Metadata = map[string]string{}
	}
	setProjects(a.Metadata, def, disabled)
	if err := cfg.Save(); err != nil {
		return err
	}
	_, err = b.rt.ReloadConfig()
	return err
}

func (b projectBook) Render(context.Context) error {
	cur, err := currentOf(b.rt, b.profile)
	if err != nil {
		return err
	}
	return renderCurrent(b.rt, cur)
}

// Resolve takes a project id (--default).
func (projectBook) Resolve(_ context.Context, ref string) (string, error) {
	if err := checkProjectID(ref); err != nil {
		return "", app.UsageErrf("--default: %v", err)
	}
	return ref, nil
}

// Option is a project in a pick: its id, and its name when the list gave
// it.
func (projectBook) Option(_ context.Context, id, detail, mark string) prompt.Option {
	return app.PlaceOption(id, detail, mark)
}

// coverageOf is the coverage of the account as cur says it.
func coverageOf(cur currentProject) app.Coverage {
	return app.Coverage{Default: cur.Project, Disabled: cur.Disabled}
}

// finishProjects is the common end of use, enable and disable
// (app.FinishCoverage).
func finishProjects(ctx context.Context, rt *app.Runtime, profile string, cur currentProject, def string, disabled []string) error {
	return app.FinishCoverage(ctx, rt, projectBook{rt, profile}, coverageOf(cur), def, disabled)
}

// newDefaultProject tells the default project of an account whose
// disabled projects become disabled (app.NewCoverageDefault).
func newDefaultProject(ctx context.Context, rt *app.Runtime, profile string, cur currentProject, disabled, rest []string, newDefault string) (string, error) {
	return app.NewCoverageDefault(ctx, rt, projectBook{rt, profile}, coverageOf(cur), disabled, rest, !rt.Flags.Offline, newDefault)
}

// pickProjects is enable without arguments on a terminal
// (app.PickCoverage), over every project the credentials see and the
// disabled ones they do not.
func pickProjects(ctx context.Context, rt *app.Runtime, profile string, cur currentProject, newDefault string) error {
	rows, err := visibleRows(ctx, rt, profile)
	if err != nil {
		return err
	}
	items := make([]app.CoverageItem, 0, len(rows))
	for _, r := range rows {
		items = append(items, app.CoverageItem{ID: r.ProjectID, Detail: r.Name, Enabled: r.Enabled, Default: r.Default, Hidden: r.hidden})
	}
	return app.PickCoverage(ctx, rt, projectBook{rt, profile}, coverageOf(cur), items, true, newDefault, "<project-id>")
}

// visibleRows reads the project rows of the profile's account for a
// command that needs the live list (a pick, a check of the ids given).
func visibleRows(ctx context.Context, rt *app.Runtime, profile string) ([]projectRow, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	c, err := openAccount(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	return projectRows(ctx, c)
}

// projectOptions are project rows as the options of a pick, labelled with
// the id, the name and what the account says about the project.
func projectOptions(rows []projectRow) []prompt.Option {
	var opts []prompt.Option
	for _, r := range rows {
		mark := ""
		switch {
		case r.Default:
			mark = "default"
		case !r.Enabled:
			mark = "disabled"
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(r.ProjectID, r.Name, mark), Value: r.ProjectID})
	}
	return opts
}

func newProjectUseCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "use <project-id>",
		Short: "Make a project the default project",
		Long: help(docProjects,
			`Make <project-id> the default project of your GCP account: new resources
are created there, and a command works on it when nothing names a project.`,
			`polyctl checks that your credentials reach the project. A disabled
project that becomes the default is enabled again.`,
			`On a terminal, leave <project-id> out to choose the project from a list.`),
		Example: `  polyctl gcp project use acme-prod

  # on a terminal: choose from the projects your credentials see
  polyctl gcp project use`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			ids, err := projectArgs(args)
			if err != nil {
				return err
			}
			cur, err := currentOf(rt, profile)
			if err != nil {
				return err
			}
			var id string
			if len(ids) > 0 {
				id = ids[0]
			} else {
				rows, err := visibleRows(ctx, rt, profile)
				if err != nil {
					return err
				}
				if id, err = rt.Choose(app.Choice{Title: "Default project", Options: projectOptions(rows), Default: cur.Project, Arg: "<project-id>", What: "project visible to gcp/" + profile}); err != nil {
					return err
				}
			}
			if id == cur.Project {
				rt.Infof("project %s is already the default project of gcp/%s", id, profile)
				return renderCurrent(rt, cur)
			}
			if rt.Flags.Offline {
				rt.Infof("note: --offline: access to %s was not checked", id)
			} else {
				c, err := openAccount(ctx, rt, profile)
				if err != nil {
					return err
				}
				if err := c.inProject(id).checkAccess(ctx); err != nil {
					return err
				}
			}
			var disabled []string
			for _, p := range cur.Disabled {
				if p != id {
					disabled = append(disabled, p)
				}
			}
			if len(disabled) != len(cur.Disabled) {
				rt.Infof("project %s was disabled and is enabled again", id)
			}
			return finishProjects(ctx, rt, profile, currentProject{Profile: profile, Project: cur.Project, Disabled: disabled}, id, disabled)
		},
	}
	app.MarkNoDryRun(cmd)
	return cmd
}

// hideHelp leaves a hidden command, a former name of another one, its
// one-line Short and nothing else: docs/platforms/gcp.md says what the
// former names do.
func hideHelp(cmd *cobra.Command) {
	if cmd.Hidden {
		cmd.Long, cmd.Example = "", ""
	}
}

// newProjectEnableCmd builds enable, and add, the name it had in polyctl
// 0.4.0, kept hidden for the scripts written then.
func newProjectEnableCmd(rt *app.Runtime, name string, hidden bool) *cobra.Command {
	var newDefault string
	cmd := &cobra.Command{
		Use:    name + " [<project-id>...]",
		Hidden: hidden,
		Short:  "Choose the enabled projects, or enable the ones you name",
		Long: help(docProjects,
			`Choose which projects of your GCP account are enabled, or enable the ones
you name. polyctl syncs, lists and searches the enabled projects only.`,
			`With <project-id>..., the projects named are enabled and the others stay
as they are. "project disable <project-id>..." is the opposite.`,
			`On a terminal:
  Without <project-id>, every project your credentials see is listed,
  the enabled ones ticked. What is ticked when you confirm is enabled;
  the rest is disabled. If you untick the default project, you are
  asked for the new default, unless --default <id> names it.`,
			`In scripts:
  At least one <project-id> is required (exit code 2 without one).`,
			`Only the local configuration changes. --dry-run shows what would change.`),
		Example: `  # on a terminal: tick the projects to work on
  polyctl gcp project enable

  # take one project back
  polyctl gcp project enable acme-lab

  # show what would change, and change nothing
  polyctl gcp project enable acme-lab acme-old --dry-run`,
		Args: app.RangeArgsOrInteractive(rt, 1, 100, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			ids, err := projectArgs(args)
			if err != nil {
				return err
			}
			cur, err := currentOf(rt, profile)
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				return pickProjects(ctx, rt, profile, cur, newDefault)
			}
			var on, unknown []string
			for _, id := range ids {
				switch {
				case slices.Contains(cur.Disabled, id):
					on = append(on, id)
				case id != cur.Project:
					unknown = append(unknown, id)
				}
			}
			// Only an id that is not disabled needs the list: is it enabled
			// already, or not a project of the account at all?
			if len(unknown) > 0 {
				if rt.Flags.Offline {
					rt.Infof("note: --offline: whether the credentials see %s was not checked", strings.Join(unknown, ", "))
				} else {
					c, err := openAccount(ctx, rt, profile)
					if err != nil {
						return err
					}
					visible, _, err := c.visibleProjects(ctx)
					if err != nil {
						return err
					}
					for _, id := range unknown {
						if !slices.ContainsFunc(visible, func(p *cloudresourcemanager.Project) bool { return p.ProjectId == id }) {
							return fmt.Errorf("%w: project %s is not visible to the credentials of gcp/%s: nothing to enable (name it with --project, or make it the default: polyctl gcp project use %s)", platform.ErrNotFound, id, profile, id)
						}
					}
				}
			}
			if len(on) == 0 {
				return app.NothingToDof("%s: already enabled for gcp/%s", strings.Join(ids, ", "), profile)
			}
			var disabled []string
			for _, p := range cur.Disabled {
				if !slices.Contains(on, p) {
					disabled = append(disabled, p)
				}
			}
			return finishProjects(ctx, rt, profile, cur, cur.Project, disabled)
		},
	}
	cmd.Flags().StringVar(&newDefault, "default", "", "new default project, when you untick the default project in the list")
	hideHelp(cmd)
	return cmd
}

// disableArgs are the arguments of disable: one project at least, on a
// terminal too, since the list in which the enabled projects are ticked
// belongs to enable. remove, the hidden name disable had in polyctl 0.4.0,
// asked which projects to remove when none was named on a terminal: it
// still asks, with the list of enable.
func disableArgs(rt *app.Runtime, name string) cobra.PositionalArgs {
	missing := func(*cobra.Command, []string) error {
		return app.UsageErrf(`name the projects to disable, or choose from the list with "polyctl gcp project enable"`)
	}
	if name == "remove" {
		return app.RangeArgsOrInteractive(rt, 1, 100, missing)
	}
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return missing(cmd, args)
		}
		return cobra.RangeArgs(1, 100)(cmd, args)
	}
}

// newProjectDisableCmd builds disable, and remove, the name it had in
// polyctl 0.4.0, kept hidden for the scripts written then.
func newProjectDisableCmd(rt *app.Runtime, name string, hidden bool) *cobra.Command {
	var newDefault string
	cmd := &cobra.Command{
		Use:    name + " <project-id>...",
		Hidden: hidden,
		Short:  "Disable the projects you do not use",
		Long: help(docProjects,
			`Disable the projects named: polyctl stops syncing, listing and searching
them. Nothing changes in Google Cloud, and "project enable" takes them
back.`,
			`What it changes:
  - The local configuration, and what the inventory cached of the
    projects, which is dropped. Stored instance passwords stay.
  - Disabling the default project needs a new one: --default <id> names
    an enabled project. On a terminal it is asked for; in scripts it is
    a usage error (exit code 2) without it.`,
			`At least one <project-id> is required, on a terminal too. To choose from
a list instead, run "project enable" without arguments.`,
			`No confirmation is asked. --dry-run shows what would change.`),
		Example: `  polyctl gcp project disable acme-lab acme-old

  # disabling the default project names its successor
  polyctl gcp project disable acme-prod --default acme-dns

  # show what would change, and change nothing
  polyctl gcp project disable acme-lab --dry-run`,
		Args: disableArgs(rt, name),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			ids, err := projectArgs(args)
			if err != nil {
				return err
			}
			cur, err := currentOf(rt, profile)
			if err != nil {
				return err
			}
			// Only remove gets here without a project (see disableArgs).
			if len(ids) == 0 {
				return pickProjects(ctx, rt, profile, cur, newDefault)
			}
			// enabled are the projects that are enabled now, when the
			// credentials can tell (listed): the candidates of a new
			// default.
			var enabled []string
			listed := false
			switch {
			case rt.Flags.Offline:
				rt.Infof("note: --offline: whether the credentials see %s was not checked", strings.Join(ids, ", "))
			default:
				c, err := openAccount(ctx, rt, profile)
				if err != nil {
					return err
				}
				var visible []*cloudresourcemanager.Project
				if visible, listed, err = c.visibleProjects(ctx); err != nil {
					return err
				}
				if enabled, err = c.enabledProjects(ctx); err != nil {
					return err
				}
				if !listed {
					rt.Infof("note: the credentials of gcp/%s cannot list projects: whether they see %s was not checked", profile, strings.Join(ids, ", "))
				}
				for _, id := range ids {
					known := id == cur.Project || slices.Contains(cur.Disabled, id) ||
						slices.ContainsFunc(visible, func(p *cloudresourcemanager.Project) bool { return p.ProjectId == id })
					if listed && !known {
						return fmt.Errorf("%w: project %s is not visible to the credentials of gcp/%s", platform.ErrNotFound, id, profile)
					}
				}
			}
			disabled := append([]string(nil), cur.Disabled...)
			var off []string
			for _, id := range ids {
				if !slices.Contains(disabled, id) {
					off = append(off, id)
					disabled = append(disabled, id)
				}
			}
			if len(off) == 0 {
				if strings.TrimSpace(newDefault) != "" {
					// Nothing is disabled by this call, so nothing is
					// written, the default included: say so.
					rt.Infof("note: --default %s was not applied: nothing was disabled (to set the default: polyctl gcp project use %s)", strings.TrimSpace(newDefault), strings.TrimSpace(newDefault))
				}
				return app.NothingToDof("%s: already disabled for gcp/%s", strings.Join(ids, ", "), profile)
			}
			// rest are the projects that stay enabled, as far as the
			// credentials tell.
			var rest []string
			for _, p := range enabled {
				if !slices.Contains(disabled, p) {
					rest = append(rest, p)
				}
			}
			sort.Strings(rest)
			def, err := newDefaultProject(ctx, rt, profile, cur, disabled, rest, newDefault)
			if err != nil {
				return err
			}
			return finishProjects(ctx, rt, profile, cur, def, disabled)
		},
	}
	cmd.Flags().StringVar(&newDefault, "default", "", "enabled project that becomes the default; needed when you disable the default project")
	if cmd.Hidden {
		// remove, unlike disable, opens the list of enable on a terminal.
		cmd.Use = name + " [<project-id>...]"
	}
	hideHelp(cmd)
	return cmd
}
