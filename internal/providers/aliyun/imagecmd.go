package aliyun

import (
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
)

// newImageCmd is `aliyun ecs image`: latest.
func newImageCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{Use: "image", Short: "Find the public images of ECS",
		Long: help(docImages,
			`Find the public images that ECS instances are created from.`)}
	cmd.AddCommand(imageLatestCmd(rt))
	return cmd
}

func imageLatestCmd(rt *app.Runtime) *cobra.Command {
	var osName, arch, region string
	cmd := &cobra.Command{
		Use:   "latest",
		Short: "Print the id of the latest public image of a system",
		Long: help(docImages,
			`Print the id of the latest public image of a system in a region: the
image "instance create" and "instance ensure" use by default.`,
			`Systems (--os):
  alibaba-cloud-linux  the standard LTS release
  windows              Windows Server Datacenter, Chinese edition;
                       x86_64 only`,
			`For another system, such as Ubuntu or Debian, pass its image id to
--image of "instance create".`,
			`The output is the id alone, to use in $(...); -o json adds the name,
system, architecture and creation time. An image id is valid in its
region only. No matching image is exit code 4.`),
		Example: `  polyctl aliyun ecs image latest

  # the arm64 image of another region, with its details
  polyctl aliyun ecs image latest --arch arm64 --region cn-hongkong -o json

  # Windows Server
  polyctl aliyun ecs image latest --os windows`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkImageOS(osName, arch); err != nil {
				return err
			}
			ctx := cmd.Context()
			// The public images are the same in every account.
			return withAnyAccount(ctx, rt, region, func(s *ecsScope) error {
				im, err := s.c.latestImage(ctx, s.region, osName, arch)
				if err != nil {
					return err
				}
				rt.Infof("%s (%s, created %s) in region %s", im.ImageID, im.OSName, im.CreationTime, s.region)
				return rt.Render(im, func() output.Grid { return output.Grid{Rows: [][]string{{im.ImageID}}} })
			})
		},
	}
	cmd.Flags().StringVar(&osName, "os", osAlibabaCloudLinux, "system of the image: "+listedOSes)
	cmd.Flags().StringVar(&arch, "arch", archX86, "architecture: "+archX86+"|"+archARM)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}
