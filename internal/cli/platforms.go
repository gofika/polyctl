package cli

import (
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/providers/aliyun"
	"github.com/gofika/polyctl/internal/providers/aws"
	"github.com/gofika/polyctl/internal/providers/cf"
	"github.com/gofika/polyctl/internal/providers/gcp"
	"github.com/gofika/polyctl/internal/providers/godaddy"
	"github.com/gofika/polyctl/internal/providers/namecom"
	"github.com/gofika/polyctl/internal/providers/spaceship"
)

// platformCommands mounts each platform's native command tree.
func platformCommands(rt *app.Runtime) []*cobra.Command {
	cmds := []*cobra.Command{
		cf.Command(rt),
		namecom.Command(rt),
		godaddy.Command(rt),
		spaceship.Command(rt),
		aws.Command(rt),
		gcp.Command(rt),
		aliyun.Command(rt),
	}
	for _, c := range cmds {
		c.GroupID = "platforms"
		if id, err := platform.Parse(c.Name()); err == nil {
			app.CompletePlatformArgs(rt, id, c)
		}
	}
	return cmds
}
