package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

func newFindCmd(rt *app.Runtime) *cobra.Command {
	var platforms []string
	var detail bool
	cmd := &cobra.Command{
		Use:   "find <ip|dns-name|name|id>",
		Short: "Find the cloud resources that hold an IP address or a name",
		Long: `Find the instances, load balancers, public IP addresses and database
endpoints that hold an IP address or a DNS name, or that have a name or
an id, in every account of every profile. --profile and --platform
narrow it.

A query that is not an address is compared, without case, with the DNS
names, the names and the ids of the resources. A resource name that
only contains the query is a partial match, listed after the exact
ones; the MATCH column says which. A DNS name or an id matches whole.

find reads the local inventory only. It never fetches by itself, even
when the inventory is old or holds no match: --refresh fetches those
resources from the selected accounts first.

Several matches are normal, and all are listed: the same private
address exists in many networks, the same name in many accounts. No
match is an empty result with a note, and exit code 0.

Details: docs/commands.md#finding-resources-by-ip-dns-name-or-resource-name`,
		Example: `  polyctl find 203.0.113.10

  # an instance by its name or a part of it (or by its id)
  polyctl find web-1

  # a private address on two platforms, with the subnet of each match
  polyctl find 10.0.1.100 --platform gcp,aws --detail

  # the endpoint of a database, as JSON
  polyctl find mydb.abc123.ap-east-1.rds.amazonaws.com -o json

  # a name with spaces, after fetching the resources from the platforms
  polyctl find "prod api" --refresh`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline && detail {
				return usageErr("--detail and --offline are mutually exclusive: --detail looks the subnets up on the platforms")
			}
			if len(args) == 0 {
				// An address or a name cannot be listed: asked, and checked
				// as it is typed.
				v, err := rt.AskInput("<ip|dns-name|name|id>", "IP address, DNS name, resource name or id to find", "", func(s string) error {
					_, err := platform.ParseFindQuery(strings.TrimSpace(s))
					if err != nil {
						return errors.New(strings.TrimPrefix(err.Error(), platform.ErrInvalidInput.Error()+": "))
					}
					return nil
				})
				if err != nil {
					return err
				}
				args = []string{v}
			}
			q, err := platform.ParseFindQuery(args[0])
			if err != nil {
				return usageErr("%v", strings.TrimPrefix(err.Error(), platform.ErrInvalidInput.Error()+": "))
			}
			want := map[platform.ID]bool{}
			for _, p := range platforms {
				id, err := platform.Parse(p)
				if err != nil {
					return usageErr("%v", err)
				}
				want[id] = true
			}
			res, err := rt.Find(cmd.Context(), app.FindRequest{Query: q, Platforms: want, Refresh: rt.Flags.Refresh, Detail: detail})
			if err != nil {
				return err
			}
			wide := detail || rt.Flags.Verbose
			if err := rt.Render(res, func() output.Grid { return findGrid(res, q.Kind != platform.FindIP, detail, wide) }); err != nil {
				return err
			}
			return findOutcome(cmd.Context(), rt, res, len(want) > 0 || rt.Flags.Profile != "")
		},
	}
	cmd.Flags().StringSliceVar(&platforms, "platform", nil, "only search these platforms (comma-separated)")
	app.FlagValue(cmd.Flags(), "platform", "platforms")
	cmd.Flags().BoolVar(&detail, "detail", false, "look up the subnet of each matched instance on its platform (uses the network)")
	_ = cmd.RegisterFlagCompletionFunc("platform", completePlatformList)
	return cmd
}

// findMatchCell is the MATCH cell of a match: the field that matched, the
// name that matched when the NAME cell does not show it, and that a name
// matched in part.
func findMatchCell(m platform.FindMatch) string {
	cell := m.MatchedField
	if m.MatchedName != "" {
		cell += " " + m.MatchedName
	}
	if m.Match == platform.MatchPartial {
		cell += " (partial)"
	}
	return cell
}

// findGrid is the table of find: one row per match, with what matched for
// a query that is not an address (named), and the console link (and the
// subnet details of --detail) when wide.
func findGrid(res *app.FindResult, named, detail, wide bool) output.Grid {
	if len(res.Matches) == 0 {
		return output.Grid{} // findOutcome says why there is none
	}
	g := output.Grid{
		Headers:  []string{"PLATFORM", "PROFILE", "ACCOUNT", "TYPE", "NAME", "REGION/ZONE", "INTERNAL", "EXTERNAL", "STATE", "NETWORK"},
		Optional: []string{"ACCOUNT", "INTERNAL", "EXTERNAL", "STATE", "NETWORK", "SUBNET", "CIDR", "GATEWAY", "URL"},
	}
	if named {
		g.Headers = append(g.Headers[:5:5], append([]string{"MATCH"}, g.Headers[5:]...)...)
	}
	if detail {
		g.Headers = append(g.Headers, "SUBNET", "CIDR", "GATEWAY")
	}
	if wide {
		g.Headers = append(g.Headers, "URL")
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	for _, m := range res.Matches {
		where := m.Zone
		if where == "" {
			where = m.Region
		}
		name := m.Name
		if name == "" {
			name = m.ID
		}
		// The project is the account of a Google Cloud resource: two
		// projects of one login may each have a web-1.
		account := m.Account
		if account == "" {
			account = m.Project
		}
		row := []string{string(m.Platform), m.Profile, account, string(m.Type), name}
		if named {
			row = append(row, findMatchCell(m))
		}
		row = append(row, dash(where),
			dash(strings.Join(m.InternalIPs, ",")), dash(strings.Join(m.ExternalIPs, ",")), dash(m.State), dash(m.Network))
		if detail {
			var subnet, cidr, gw string
			if d := m.Detail; d != nil {
				subnet, cidr, gw = d.Subnet, d.SubnetCIDR, d.SubnetGateway
			}
			row = append(row, dash(subnet), dash(cidr), dash(gw))
		}
		if wide {
			row = append(row, dash(m.URL))
		}
		g.Rows = append(g.Rows, row)
	}
	return g
}

// findSyncTypes is the --type list of the sync that find suggests.
func findSyncTypes() string {
	names := make([]string, 0, len(app.FindTypes))
	for _, t := range app.FindTypes {
		names = append(names, string(t))
	}
	return strings.Join(names, ",")
}

// findOutcome writes the status line of a find to stderr and returns its
// exit status: nil with matches, an app.None without (the empty result is
// printed already). It is a failure when the search could not cover what it
// should: --profile / --platform (selected) leave no account to search,
// nothing was ever synced, or --refresh could not sync an account.
func findOutcome(ctx context.Context, rt *app.Runtime, res *app.FindResult, selected bool) error {
	now := time.Now()
	synced := "never synced"
	if res.SyncedAt != nil {
		synced = "synced " + app.Ago(*res.SyncedAt, now)
	}
	rt.StaleTold()
	if len(res.Matches) > 0 {
		src := "local inventory, "
		if !res.Cached {
			src = "after --refresh, "
		}
		rt.Infof("matched %s (%s%s)", output.Count(len(res.Matches), "resource", "resources"), src, synced)
		if len(res.Stale) > 0 && res.Cached {
			rt.Infof("out of date in the local inventory: %s; rerun with --refresh to sync first", searched(res.Stale))
		}
		if len(res.Unsynced) > 0 {
			rt.Infof("never synced, and so not searched: %s; rerun with --refresh to search it too", searched(res.Unsynced))
		}
		return nil
	}
	switch {
	case len(res.Accounts)+len(res.Unsynced) == 0:
		if err := rt.NeedAccount(); err != nil {
			return err
		}
		if selected {
			return platform.Unanswered(fmt.Errorf("%w: no account selected by --profile / --platform can hold what find searches: %s", platform.ErrNotFound, app.FindKinds))
		}
		// Logins with zones or domains alone: that is an answer, too.
		s := fmt.Sprintf("no resource found for %s: find searches %s, and these accounts hold none: %s", res.Query, app.FindKinds, searched(res.Others))
		if res.Kind == platform.FindIP {
			s += "\nThe DNS records that may point to it are not searched."
		}
		return &app.None{Err: errors.New(s + findInZone(ctx, rt, res))}
	case res.AllFailed:
		return fmt.Errorf("no resource found for %s: every selected account failed to sync (%s above)", res.Query, output.Count(len(res.Errors), "error", "errors"))
	case len(res.Errors) > 0:
		return fmt.Errorf("no resource found for %s, but not every account could be asked (%s above)", res.Query, output.Count(len(res.Errors), "error", "errors"))
	case res.NeverSynced:
		return fmt.Errorf("%w: no resource found for %s: the inventory has never been synced (%s); run: polyctl sync (or: polyctl find %s --refresh)",
			inventory.ErrNeverSynced, res.Query, output.Count(len(res.Unsynced), "account", "accounts"), shellquote.Arg(res.Query))
	case !res.Cached:
		return &app.None{Err: fmt.Errorf("no resource found for %s (searched %s, %s)%s%s", res.Query, searched(res.Accounts), synced, notSearched(res), findInZone(ctx, rt, res))}
	}
	return &app.None{Err: errors.New(findNotFound(res, synced) + findInZone(ctx, rt, res))}
}

// searched names the accounts a find looked into, the first ones of many.
func searched(accounts []string) string {
	const most = 6
	if n := len(accounts); n > most {
		return strings.Join(accounts[:most-1], ", ") + fmt.Sprintf(" and %d more", n-most+1)
	}
	return strings.Join(accounts, ", ")
}

// notSearched says, on lines of their own, what a find without a match did
// not look into: what was never synced, and, for an address, the DNS
// records that may point to it.
func notSearched(res *app.FindResult) string {
	s := ""
	if len(res.Unsynced) > 0 {
		s += "\nNever synced, and so not searched: " + searched(res.Unsynced)
	}
	if res.Kind == platform.FindIP {
		s += "\nOnly " + app.FindKinds + " are searched, not the DNS records that may point to it."
	}
	return s
}

// findInZone points a query that is a name in a DNS zone of an account to
// the command that reads its records: find looks through resources, and what
// was meant may be the record. "" for any other query.
func findInZone(ctx context.Context, rt *app.Runtime, res *app.FindResult) string {
	if res.Kind != platform.FindDNS {
		return ""
	}
	zone := rt.IndexedZone(ctx, res.Query)
	if zone == "" {
		return ""
	}
	list := "polyctl dns list " + zone
	if name := platform.RelativeName(platform.NormalizeDomain(res.Query), zone); name != "@" {
		list += " " + shellquote.Arg(name)
	}
	return fmt.Sprintf("\n%s is a name in the DNS zone %s. To see its records:\n  %s", res.Query, zone, list)
}

// findNotFound is the message of a find without matches in the inventory,
// with the commands that sync it.
func findNotFound(res *app.FindResult, synced string) string {
	return fmt.Sprintf("no resource found for %s in the local inventory (searched %s, last %s).%s\n"+
		"To sync from the platforms and search again:\n"+
		"  polyctl find %s --refresh\n"+
		"  polyctl sync --type %s      # sync only, no search",
		res.Query, searched(res.Accounts), synced, notSearched(res), shellquote.Arg(res.Query), findSyncTypes())
}
