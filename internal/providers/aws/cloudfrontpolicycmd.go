package aws

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func cfPolicyCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "List CloudFront cache and origin request policies",
		Long: help(docCloudFront,
			`List the policies a cache behavior of CloudFront refers to. A cache
policy says what the cache key holds and how long an object stays
cached, an origin request policy what CloudFront sends to the origin.`),
	}
	cmd.AddCommand(cfPolicyListCmd(rt))
	return cmd
}

// cfPolicyRow is a policy of `cloudfront policy list`.
type cfPolicyRow struct {
	ID      string `json:"id" yaml:"id"`
	Profile string `json:"profile" yaml:"profile"`
	Name    string `json:"name" yaml:"name"`
	Type    string `json:"type" yaml:"type"`
	Managed bool   `json:"managed" yaml:"managed"`
	Comment string `json:"comment" yaml:"comment"`
	// The TTLs are in seconds, of a cache policy only.
	MinTTL     *int64 `json:"min_ttl,omitempty" yaml:"min_ttl,omitempty"`
	DefaultTTL *int64 `json:"default_ttl,omitempty" yaml:"default_ttl,omitempty"`
	MaxTTL     *int64 `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
	// Account is the account of a custom policy, when known.
	Account string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
}

func cfPolicyGrid(ps []cfPolicy) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "OWNER", "ID", "COMMENT"}, Empty: "no CloudFront policies", Context: []string{"TYPE"}, Optional: []string{"COMMENT"}}
	for _, p := range ps {
		owner := "custom"
		if p.Managed {
			owner = "managed"
		}
		g.Rows = append(g.Rows, []string{p.Name, p.Type, owner, p.ID, dashIfEmpty(p.Comment)})
	}
	return g
}

// listedPolicies lists the policies of kind ("" for both) of the accounts
// in the scope of the client, custom ones first. A managed policy is the
// same in every account: it is listed once, as of no account.
func listedPolicies(ctx context.Context, c *client, kind string) ([]cfPolicy, error) {
	all, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]cfPolicy, error) { return ac.policies(ctx, kind) })
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	out := []cfPolicy{}
	for _, p := range all {
		if p.Managed {
			if seen[p.ID] {
				continue
			}
			seen[p.ID] = true
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b cfPolicy) int {
		if a.Managed != b.Managed {
			if b.Managed {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(a.Type, b.Type), strings.Compare(a.Name, b.Name), strings.Compare(a.Account, b.Account))
	})
	return out, nil
}

func cfPolicyListCmd(rt *app.Runtime) *cobra.Command {
	var typ string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the cache and origin request policies",
		Long: help(docCloudFront,
			`List the cache policies and the origin request policies: the custom ones
of your accounts, then those AWS manages (Managed-...), which every
account has. The list is read from AWS every time.`),
		Example: `  polyctl aws cloudfront policy list

  # the cache policies, with their TTLs in seconds, as JSON
  polyctl aws cloudfront policy list --type cache -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if typ != "" && typ != cfCachePolicy && typ != cfOriginRequestPolicy {
				return app.UsageErrf("--type %q: expected %s or %s", typ, cfCachePolicy, cfOriginRequestPolicy)
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, prof, err := openClient(ctx, rt)
			if err != nil {
				return err
			}
			ps, err := listedPolicies(ctx, c, typ)
			if err != nil {
				return err
			}
			where := listAt(ctx, rt, prof.Name, "")
			title := app.ListTitle(output.Count(len(ps), "CloudFront policy", "CloudFront policies"), where, false)
			if len(ps) == 0 {
				rt.Infof("no CloudFront policies %s", where.Via())
				title = ""
			}
			out := make([]cfPolicyRow, len(ps))
			accounts := make([]string, len(ps))
			for i, p := range ps {
				accounts[i] = p.Account
				out[i] = cfPolicyRow{ID: p.ID, Profile: prof.Name, Name: p.Name, Type: p.Type, Managed: p.Managed, Comment: p.Comment,
					MinTTL: p.MinTTL, DefaultTTL: p.DefaultTTL, MaxTTL: p.MaxTTL, Account: p.Account}
			}
			return rt.RenderTitled(title, out, func() output.Grid {
				g := viewOf(ctx, rt, prof.Name, "").withAccounts(cfPolicyGrid(ps), accounts)
				// A managed policy is of no account.
				if slices.Contains(g.Headers, headerAccount) {
					for i, p := range ps {
						if p.Managed {
							g.Rows[i][0] = "-"
						}
					}
				}
				return g
			})
		}),
	}
	cmd.Flags().StringVar(&typ, "type", "", "only the policies of this type: "+cfCachePolicy+"|"+cfOriginRequestPolicy)
	return cmd
}
