package cli

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newSyncCmd(rt *app.Runtime) *cobra.Command {
	var platforms, types []string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Fetch your resources from the platforms into the local inventory",
		Long: `Fetch the resources of your accounts from the platforms and store them
in the local inventory, where the other commands look up a domain, an
address or a resource by its name.

Every account of every profile is synced, with every resource type its
platform has; --profile, --platform and --type narrow that. What is
fetched replaces what the inventory held of that account and type.

` + resourceTypesHelp + `

No account to sync, or none that matches, is not an error.

Details: docs/configuration.md#caching`,
		Example: `  polyctl sync

  # only the domains and zones of one profile
  polyctl sync --profile acme --type domain,zone

  # only two platforms
  polyctl sync --platform cf,aws`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			want := map[platform.ID]bool{}
			for _, p := range platforms {
				id, err := platform.Parse(p)
				if err != nil {
					return usageErr("%v", err)
				}
				want[id] = true
			}
			var rts []platform.ResourceType
			for _, t := range types {
				rt, err := platform.ParseResourceType(t)
				if err != nil {
					return usageErr("%v", err)
				}
				rts = append(rts, rt)
			}
			refs, err := rt.Accounts()
			if err != nil {
				return err
			}
			var reports []app.SyncReport
			var firstErr error
			matched := 0
			for _, ref := range refs {
				if len(want) > 0 && !want[ref.Platform] {
					continue
				}
				matched++
				reps, err := rt.SyncAccount(cmd.Context(), ref, rts)
				reports = append(reports, reps...)
				if err != nil {
					rt.Infof("warning: %s: %v", ref.Label(), err)
					if firstErr == nil {
						firstErr = err
					}
				}
			}
			if len(reports) == 0 && firstErr == nil {
				// Nothing to sync is not a failure. The empty result is
				// still printed, so `-o json` gives a list to parse.
				if err := renderSyncReports(rt, []app.SyncReport{}, nil); err != nil {
					return err
				}
				if matched == 0 {
					return noSyncAccount(rt.Flags.Profile, platforms)
				}
				return nothingToDo("no selected account supports the requested resource types")
			}
			return renderSyncReports(rt, reports, firstErr)
		},
	}
	cmd.Flags().StringSliceVar(&platforms, "platform", nil, "only sync these platforms (comma-separated)")
	app.FlagValue(cmd.Flags(), "platform", "platforms")
	cmd.Flags().StringSliceVar(&types, "type", nil, "only sync these resource types (comma-separated)")
	app.FlagValue(cmd.Flags(), "type", "types")
	_ = cmd.RegisterFlagCompletionFunc("platform", completePlatformList)
	_ = cmd.RegisterFlagCompletionFunc("type", completeResourceTypes)
	return cmd
}

// resourceTypesHelp is the section of sync and inventory list about the
// values of their --type.
var resourceTypesHelp = app.HelpWrap("Resource types (--type):\n  ", "  ", platform.ResourceTypeNames())

// completeResourceTypes completes the --type filter of sync and inventory
// list.
var completeResourceTypes = completeList(platform.ResourceTypeNames)

// noSyncAccount is the note for a `sync` whose selection names no account,
// or that has no account at all: nothing was synced, which is not a failure.
func noSyncAccount(profile string, platforms []string) error {
	on := ""
	if len(platforms) > 0 {
		on = " on " + strings.Join(platforms, ", ")
	}
	switch {
	case profile != "":
		return nothingToDo("profile %q has no account%s (see `polyctl auth list`)", profile, on)
	case on != "":
		return nothingToDo("no account%s is configured (see `polyctl auth list`)", on)
	}
	return nothingToDo("%s", app.NoAccounts)
}

// renderSyncReports prints the reports and returns firstErr, or an error
// when any report failed, so a partially failed sync never exits 0.
func renderSyncReports(rt *app.Runtime, reports []app.SyncReport, firstErr error) error {
	err := rt.RenderTitled(setsTitle(len(reports), "synced"), reports, func() output.Grid {
		g := output.Grid{Headers: []string{"PLATFORM", "PROFILE", "TYPE", "COUNT", "STATUS"}, Context: accountContext}
		for _, r := range reports {
			st := "ok"
			if r.Error != "" {
				st = "FAILED: " + r.Error
			} else if r.Duration > 0 {
				st = "ok (" + r.Duration.Round(10e6).String() + ")"
			}
			g.Rows = append(g.Rows, []string{string(r.Platform), r.Profile, string(r.Type), fmt.Sprint(r.Count), st})
		}
		return g
	})
	if err != nil {
		return err
	}
	var failed []string
	for _, r := range reports {
		if r.Error != "" {
			failed = append(failed, fmt.Sprintf("%s/%s %s", r.Platform, r.Profile, r.Type))
		}
	}
	if firstErr == nil && len(failed) > 0 {
		firstErr = fmt.Errorf("%s of %d failed to sync: %s", output.Count(len(failed), "resource set", "resource sets"), len(reports), strings.Join(failed, ", "))
	}
	return firstErr
}

// accountContext are the context columns of a table with one row per
// account, or per resource of an account.
var accountContext = []string{output.HeaderPlatform, output.HeaderProfile}

// setsTitle is the title of a table of resource sets (the resources of one
// type of one account): "3 resource sets synced". A table without rows has
// no title: its header or its Empty text says it.
func setsTitle(n int, what string) string {
	if n == 0 {
		return ""
	}
	return output.Count(n, "resource set", "resource sets") + " " + what
}

// emptyInventory is what a table of the inventory without rows says: why,
// or that no account is configured that could fill it.
func emptyInventory(rt *app.Runtime, why string) string {
	if !rt.HasAccount() {
		return app.NoAccounts
	}
	return why
}

func newInventoryCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "Inspect the local inventory of your resources",
		Long: `Inspect the local inventory: the copy of your domains, zones, records
and cloud resources that polyctl keeps in a database on this machine.
"polyctl sync" fills it, and commands that read fetch what is missing
or too old.

Details: docs/configuration.md#caching`,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "stats",
		Short: "Show how many resources the inventory holds, and how fresh",
		Long: `Show, for each account and resource type, how many resources the local
inventory holds, when they were fetched and when they expire.

Details: docs/configuration.md#caching`,
		Example: `  polyctl inventory stats`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := rt.DB()
			if err != nil {
				return err
			}
			stats, err := db.Stats(cmd.Context())
			if err != nil {
				return err
			}
			return rt.RenderTitled(setsTitle(len(stats), "in the inventory"), stats, func() output.Grid {
				g := output.Grid{Headers: []string{"PLATFORM", "PROFILE", "TYPE", "COUNT", "SYNCED", "EXPIRES"}, Context: accountContext,
					Empty: emptyInventory(rt, "inventory is empty; run `polyctl sync`")}
				for _, s := range stats {
					g.Rows = append(g.Rows, []string{string(s.Platform), s.Profile, string(s.Type), fmt.Sprint(s.Count), s.SyncedAt.Format("2006-01-02 15:04"), s.ExpiresAt.Format("2006-01-02 15:04")})
				}
				return g
			})
		},
	})
	var types, platforms []string
	var name string
	list := &cobra.Command{
		Use:   "list",
		Short: "List the resources in the local inventory",
		Long: `List the resources the local inventory holds, as they were last
fetched: nothing is read from the platforms. --profile, --platform,
--type and --name narrow the list.

ACCOUNT and REGION/ZONE say where a resource is, and DETAIL is what else
is known of it: the type and value of a DNS record, the state and
addresses of an instance, the day a domain or certificate expires. -o
json has the whole stored data.

` + resourceTypesHelp + `

Details: docs/configuration.md#caching`,
		Example: `  polyctl inventory list

  # the instances and load balancers of two platforms
  polyctl inventory list --platform aws,gcp --type instance,load_balancer

  # when each registered domain expires
  polyctl inventory list --type domain

  # every resource with this name
  polyctl inventory list --name web-1`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			db, err := rt.DB()
			if err != nil {
				return err
			}
			// Validate both lists before reading anything.
			wantType := map[platform.ResourceType]bool{}
			for _, s := range types {
				t, err := platform.ParseResourceType(s)
				if err != nil {
					return usageErr("%v", err)
				}
				wantType[t] = true
			}
			wantPlatform := map[platform.ID]bool{}
			for _, s := range platforms {
				id, err := platform.Parse(s)
				if err != nil {
					return usageErr("%v", err)
				}
				wantPlatform[id] = true
			}
			all, err := db.List(cmd.Context(), inventory.Query{Profile: rt.Flags.Profile, Name: name})
			if err != nil {
				return err
			}
			rows := make([]inventory.Resource, 0, len(all))
			for _, r := range all {
				if (len(wantType) == 0 || wantType[r.Type]) && (len(wantPlatform) == 0 || wantPlatform[r.Platform]) {
					rows = append(rows, r)
				}
			}
			title := ""
			if len(rows) > 0 {
				title = output.Count(len(rows), "resource", "resources") + " in the inventory"
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"PLATFORM", "PROFILE", "ACCOUNT", "TYPE", "NAME", "REGION/ZONE", "DETAIL", "ID", "UPDATED"}, Empty: emptyInventory(rt, "no cached resources"),
					Context: append([]string{"TYPE", "ACCOUNT"}, accountContext...), Optional: []string{"ACCOUNT", "NAME", "REGION/ZONE", "DETAIL"}, Wide: []string{"UPDATED"}}
				facts := rt.ResourceFacts(rows)
				for i, r := range rows {
					g.Rows = append(g.Rows, []string{string(r.Platform), r.Profile, cmp.Or(facts[i].Account, "-"), string(r.Type), r.Name, cmp.Or(facts[i].Where, "-"), facts[i].Detail, r.ID, r.UpdatedAt.Format("2006-01-02 15:04")})
				}
				return g
			})
		},
	}
	list.Flags().StringSliceVar(&platforms, "platform", nil, "only list these platforms (comma-separated)")
	app.FlagValue(list.Flags(), "platform", "platforms")
	list.Flags().StringSliceVar(&types, "type", nil, "only list these resource types (comma-separated)")
	app.FlagValue(list.Flags(), "type", "types")
	list.Flags().StringVar(&name, "name", "", "only list resources with exactly this name")
	_ = list.RegisterFlagCompletionFunc("platform", completePlatformList)
	_ = list.RegisterFlagCompletionFunc("type", completeResourceTypes)
	cmd.AddCommand(list)
	cmd.AddCommand(&cobra.Command{
		Use:   "path",
		Short: "Print the path of the inventory database",
		Long: `Print the path of the inventory database, an SQLite file. The table
output is the bare path, for a shell substitution; -o json and -o yaml
print {"path": "..."}.

Details: docs/configuration.md#files`,
		Example: `  polyctl inventory path

  # look into the database
  sqlite3 "$(polyctl inventory path)" .tables`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := rt.InventoryPath()
			if err != nil {
				return err
			}
			if rt.Format() == output.Table {
				fmt.Fprintln(rt.Stdout, path)
				return nil
			}
			return rt.Render(inventoryPath{Path: path}, nil)
		},
	})
	return cmd
}

// inventoryPath is the json/yaml output of `inventory path`.
type inventoryPath struct {
	Path string `json:"path" yaml:"path"`
}
