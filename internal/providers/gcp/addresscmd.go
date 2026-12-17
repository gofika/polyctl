package gcp

import (
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

func newAddressCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "address",
		Short: "Make the temporary IPs of an instance static",
		Long: help(docAddressPromote,
			`Manage the IP addresses of instances: promote makes the temporary IPs
an instance uses static, so that they stay when it stops.`),
	}
	cmd.AddCommand(addressPromoteCmd(rt))
	return cmd
}

func addressPromoteCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "promote <name|id>",
		Short: "Reserve the temporary IPs of an instance as static addresses",
		Long: help(docAddressPromote,
			`Reserve the temporary (ephemeral) external and internal IP of an
instance as static addresses that keep the IPs, named as create names
them: <name>-external-ip and <name>-internal-ip. The instance keeps
running; an IP that is static already is reported unchanged.`,
			`A static IP stays with the instance when it stops, and is kept after
the instance is deleted, until "instance delete --release-ips" or the
console releases it.`,
			instanceArgHelp),
		Example: `  polyctl gcp compute address promote app-prod

  # show what would be reserved, reserve nothing
  polyctl gcp compute address promote app-prod --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			l, err := metadataInstance(ctx, rt, args, zone)
			if err != nil {
				return err
			}
			steps, err := promoteSteps(ctx, rt, l, false, true, nil)
			if err != nil {
				return err
			}
			if len(steps) == 0 {
				return app.NothingToDof("instance %s has no IP to make static", l.label())
			}
			var plan platform.Plan
			for _, s := range steps {
				plan.Add(s)
			}
			return rt.Ensure(ctx, "gcp.compute.address.promote", l.c.at(l.region()), &plan)
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}
