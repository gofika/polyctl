package cloudflare

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func newZoneDeleteCmd(rt *app.Runtime) *cobra.Command {
	var downgrade bool
	cmd := &cobra.Command{
		Use:   "delete <zone>",
		Short: "Delete a zone and all of its DNS records",
		Long: help("zones", `Delete <zone>, a zone name or a zone id, with all of its DNS records.
This cannot be undone.`,
			`On a terminal:
  The zone is shown with its plan, its status and the number of its
  DNS records, and you confirm the deletion. Leave <zone> out to
  choose the zone from a list.`,
			`In scripts:
  --yes is required (exit code 2 without it).`,
			`An Enterprise zone must be moved to the Free plan before it can be
deleted. polyctl does that only with --downgrade-enterprise, which
changes the billing of the zone; without it the command stops.`),
		Example: `  polyctl cloudflare zone delete example.com

  # in a script: no question
  polyctl cloudflare zone delete example.com --yes

  # show what would be deleted, and delete nothing
  polyctl cloudflare zone delete example.com --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if !rt.DryRun() && len(args) > 0 {
				if err := rt.CanConfirm("delete zone " + args[0]); err != nil {
					return err
				}
			}
			s, err := resolveLiveZone(ctx, rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			name, id, plan := s.name(), s.z.ID, s.plan()
			records, err := s.c.api.countRecords(ctx, id)
			if err != nil {
				return s.gone(ctx, rt, err)
			}
			count := fmt.Sprint(records)
			if records < 0 {
				count = "unknown"
			}
			enterprise := plan == planEnterprise
			if enterprise && !downgrade {
				return fmt.Errorf("zone %s is on the enterprise plan, which has to be moved to Free before the zone can be deleted: downgrade it to Free in the dashboard and run 'zone delete' again, or pass --downgrade-enterprise to let polyctl do it (this changes the zone's billing)", name)
			}
			res := "zone/" + name
			var changes []platform.Change
			if enterprise {
				changes = append(changes, platform.Change{Resource: res + "/subscription", Action: platform.Updated, Detail: "enterprise -> free"})
			}
			changes = append(changes, platform.Change{Resource: res, Action: platform.Deleted, ID: id, Detail: fmt.Sprintf("plan=%s records=%s", plan, count)})
			if done, err := rt.WouldWrite(s.target(), changes...); done || err != nil {
				return err
			}
			rt.Infof("zone %s (id=%s, plan=%s, status=%s, %s DNS records) via cloudflare/%s", name, id, plan, s.z.Status, count, s.profile)
			rt.Infof("This cannot be undone! The zone and all of its DNS records will be deleted.")
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete zone %s (id=%s, plan=%s, status=%s, %s DNS records)?", name, id, plan, s.z.Status, count), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; zone %s was not deleted", platform.ErrNothingToDo, name)
			}
			var done []platform.Change
			if enterprise {
				if err := s.c.api.downgradeToFree(ctx, id); err != nil {
					if errors.Is(err, platform.ErrUnauthorized) {
						if s.c.api.oauth != nil {
							return fmt.Errorf("zone %s is on the enterprise plan; the browser login of cloudflare/%s may not downgrade it (polyctl knows no scope that covers the plan of a zone). Downgrade the zone to Free in the dashboard, or use an API token with the billing permission (polyctl auth login cloudflare --profile %s --set method=token), then rerun 'zone delete': %w", name, s.profile, s.profile, err)
						}
						return fmt.Errorf("zone %s is on the enterprise plan; this token has no billing permission to downgrade it. Downgrade the zone to Free in the dashboard, then rerun 'zone delete': %w", name, err)
					}
					return s.gone(ctx, rt, err)
				}
				done = append(done, platform.Change{Resource: res + "/subscription", Action: platform.Updated, Detail: "enterprise -> free"})
			}
			if err := s.c.api.deleteZone(ctx, id); err != nil {
				if zoneGone(err) {
					dropZone(ctx, rt, s.profile, id)
					return fmt.Errorf("%w: zone %s (id %s) is already deleted (removed from the local inventory)", platform.ErrNotFound, name, id)
				}
				if s.c.api.oauth != nil && errors.Is(err, platform.ErrUnauthorized) {
					err = refusedBrowserLogin(err, s.profile, "the deletion of zone "+name, "Zone:Edit")
				}
				if enterprise {
					return fmt.Errorf("zone %s was downgraded to Free but could not be deleted; run 'zone delete' again: %w", name, err)
				}
				return err
			}
			dropZone(ctx, rt, s.profile, id)
			done = append(done, platform.Change{Resource: res, Action: platform.Deleted, ID: id, Detail: "id=" + id})
			rt.Infof("zone %s deleted via cloudflare/%s", name, s.profile)
			return rt.RenderReport(platform.Report{Target: s.target(), Changes: done})
		},
	}
	cmd.Flags().BoolVar(&downgrade, "downgrade-enterprise", false, "move an Enterprise zone to the Free plan first, which changes its billing")
	return cmd
}
