package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func cfInvalidationCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "invalidation",
		Short: "List and show the invalidations of a distribution",
		Long: help(docCloudFront,
			`List and show the invalidations of a CloudFront distribution. An
invalidation removes paths from the edge caches before they expire; it
is InProgress until every edge location has done so, then Completed.`,
			distRefHelp),
	}
	cmd.AddCommand(cfInvalidationListCmd(rt), cfInvalidationGetCmd(rt))
	return cmd
}

// cfInvalidationRow is an invalidation of `cloudfront invalidation list`.
type cfInvalidationRow struct {
	ID           string     `json:"id" yaml:"id"`
	Profile      string     `json:"profile" yaml:"profile"`
	Distribution string     `json:"distribution_id" yaml:"distribution_id"`
	Status       string     `json:"status" yaml:"status"`
	CreatedAt    *time.Time `json:"created_at" yaml:"created_at"`
	Account      string     `json:"account_id,omitempty" yaml:"account_id,omitempty"`
}

// cfInvalidationDetail is the output of `cloudfront invalidation get`.
type cfInvalidationDetail struct {
	cfInvalidationRow `yaml:",inline"`
	Paths             []string `json:"paths" yaml:"paths"`
	CallerReference   string   `json:"caller_reference" yaml:"caller_reference"`
}

func invalidationRowOf(l *locatedDist, id, status *string, created *time.Time) cfInvalidationRow {
	return cfInvalidationRow{ID: awssdk.ToString(id), Profile: l.profile, Distribution: l.d.ID, Status: awssdk.ToString(status), CreatedAt: timePtr(created), Account: l.d.Account}
}

func invalidationDetailOf(l *locatedDist, i *cftypes.Invalidation) cfInvalidationDetail {
	d := cfInvalidationDetail{cfInvalidationRow: invalidationRowOf(l, i.Id, i.Status, i.CreateTime), Paths: []string{}}
	if b := i.InvalidationBatch; b != nil {
		d.CallerReference = awssdk.ToString(b.CallerReference)
		if b.Paths != nil {
			d.Paths = append(d.Paths, b.Paths.Items...)
		}
	}
	return d
}

func cfInvalidationGrid(rows []cfInvalidationRow) output.Grid {
	g := output.Grid{Headers: []string{"ID", "STATUS", "CREATED"}, Empty: "no invalidations"}
	for _, r := range rows {
		g.Rows = append(g.Rows, []string{r.ID, r.Status, timeStr(r.CreatedAt)})
	}
	return g
}

func cfInvalidationDetailGrid(d cfInvalidationDetail) output.Grid {
	g := output.Grid{Rows: [][]string{
		{"ID", d.ID},
		{"DISTRIBUTION", d.Distribution},
		{"PROFILE", d.Profile},
		{"STATUS", d.Status},
		{"CREATED", timeStr(d.CreatedAt)},
		{"CALLER REFERENCE", dashIfEmpty(d.CallerReference)},
		{"PATHS"},
	}}
	for _, p := range d.Paths {
		g.Rows = append(g.Rows, []string{"  " + p})
	}
	return g
}

// ---------------------------------------------------------------- list

func cfInvalidationListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list <name>",
		Short: "List the invalidations of a distribution",
		Long: help(docCloudFront,
			`List the invalidations of a CloudFront distribution, the newest first.
The list is read from AWS every time.`,
			distArgHelp),
		Example: `  polyctl aws cloudfront invalidation list www.example.com

  # the ids of those still running
  polyctl aws cloudfront invalidation list www.example.com -o json |
    jq -r '.[] | select(.status == "InProgress").id'`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeDist(rt),
		RunE: app.ListRunEUnless(rt, platform.AWS, func() bool { return true }, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := invalidationDist(ctx, rt, args)
			if err != nil {
				return err
			}
			// The rows are those of the distribution's profile.
			rt.SettleProfile(platform.AWS, l.profile)
			all, err := l.c.listInvalidations(ctx, l.d.ID)
			if err != nil {
				return err
			}
			rows := make([]cfInvalidationRow, len(all))
			for i, s := range all {
				rows[i] = invalidationRowOf(l, s.Id, s.Status, s.CreateTime)
			}
			title := ""
			if len(rows) == 0 {
				rt.Infof("no invalidations of %s via %s", l.d.name(), l.where())
			} else {
				title = output.Count(len(rows), "invalidation", "invalidations") + " of " + l.d.name() + " via " + l.where()
			}
			return rt.RenderTitled(title, rows, func() output.Grid { return cfInvalidationGrid(rows) })
		}),
	}
}

// invalidationDist is the distribution <name> of an invalidation command,
// read live.
func invalidationDist(ctx context.Context, rt *app.Runtime, args []string) (*locatedDist, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	name, profile, err := distArg(ctx, rt, args, distWhat, nil)
	if err != nil {
		return nil, err
	}
	return resolveDist(ctx, rt, name, profile)
}

// ----------------------------------------------------------------- get

func cfInvalidationGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <name> <invalidation-id>",
		Short: "Show one invalidation with its paths",
		Long: help(docCloudFront,
			`Show an invalidation of a CloudFront distribution: its status and its
paths. It is read from AWS every time.`,
			distRefHelp,
			`On a terminal, leave out the id, or both arguments, to choose from
lists.`),
		Example:           `  polyctl aws cloudfront invalidation get www.example.com I2J0I21PCUYOIK`,
		Args:              app.ArgsOrInteractive(rt, 2, nil),
		ValidArgsFunction: completeDist(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := invalidationDist(ctx, rt, args)
			if err != nil {
				return err
			}
			id := strings.TrimSpace(app.Arg(args, 1))
			switch {
			case len(args) > 1 && id == "":
				return app.UsageErrf("the invalidation id is empty")
			case id == "":
				if id, err = pickInvalidation(ctx, rt, l); err != nil {
					return err
				}
			}
			i, err := l.c.getInvalidation(ctx, l.d.ID, id)
			if err != nil {
				return fmt.Errorf("invalidation %s of %s: %w", id, l.d.name(), err)
			}
			d := invalidationDetailOf(l, i)
			return rt.Render(d, func() output.Grid { return cfInvalidationDetailGrid(d) })
		},
	}
}

// pickInvalidation asks for one of the invalidations of the distribution.
func pickInvalidation(ctx context.Context, rt *app.Runtime, l *locatedDist) (string, error) {
	all, err := l.c.listInvalidations(ctx, l.d.ID)
	if err != nil {
		return "", err
	}
	id := func(s cftypes.InvalidationSummary) string { return awssdk.ToString(s.Id) }
	s, err := app.PickOfBy(rt, app.Choice{Title: "Invalidation of " + l.d.name(), Arg: "<invalidation-id>", What: "invalidation of " + l.d.name()}, all, id,
		func(s cftypes.InvalidationSummary) string {
			return prompt.Cells(timeStr(timePtr(s.CreateTime)), awssdk.ToString(s.Status), id(s))
		})
	return id(s), err
}
