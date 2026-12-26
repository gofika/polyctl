package gcp

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// redisSecretsHelp says what the Redis commands never print.
const redisSecretsHelp = `Only the configuration and the state are shown, never the AUTH string.`

func newRedisCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "redis",
		Short: "Show the Redis instances of Memorystore",
		Long: help(docRedis,
			`Show the managed Redis servers of your projects: the instances of
Memorystore for Redis and the clusters of Memorystore for Redis Cluster.`,
			`Start here:
  polyctl gcp redis instance list            list them
  polyctl gcp redis instance get <instance>  show one`,
			`Lists and lookups cover every enabled project of your account in which
the Memorystore for Redis API is enabled.`),
	}
	instance := &cobra.Command{
		Use:   "instance",
		Short: "List and show the Redis instances and clusters",
		Long: help(docRedis,
			`List and show Redis instances and clusters: where each one is, its
address, whether a replica takes over when the primary fails, and
whether the data is written to disk.`,
			redisSecretsHelp),
	}
	instance.AddCommand(redisListCmd(rt), redisGetCmd(rt))
	cmd.AddCommand(instance)
	addProjectFlag(rt, cmd)
	return cmd
}

func redisListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the Redis instances and clusters of the enabled projects",
		Long: help(docRedis,
			`List the Redis instances and clusters of every enabled project, with
their private address, high availability and persistence.`,
			redisSecretsHelp,
			readLiveHelp),
		Example: `  polyctl gcp redis instance list

  # those of one region, as JSON
  polyctl gcp redis instance list --region asia-east2 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			type projectRedis struct {
				project     string
				rows        []redisView
				unreachable []string
			}
			perProject, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]projectRedis, error) {
				rows, unreachable, err := pc.listRedis(ctx, region)
				if err != nil {
					return nil, err
				}
				return []projectRedis{{project: pc.project, rows: rows, unreachable: unreachable}}, nil
			})
			if err != nil {
				return err
			}
			rows := []redisView{}
			for _, p := range perProject {
				warnUnread(rt, c.inProject(p.project).at(""), p.unreachable)
				for _, v := range p.rows {
					v.Profile = profile
					rows = append(rows, v)
				}
			}
			sort.Slice(rows, func(i, j int) bool { return redisLess(rows[i], rows[j]) })
			title, said := c.listTitle(ctx, output.CountOrNo(len(rows), "Redis instance", "Redis instances", "Redis instances"), profile)
			if region != "" {
				title += ", region " + region
				said = append(said, headerRegion)
			}
			return rt.RenderTitled(title, rows, func() output.Grid { return redisGrid(rows, said) })
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", "list those of this region only")
	return cmd
}

// redisGrid is the table of redis instance list.
func redisGrid(rows []redisView, said []string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", headerProject, headerRegion, "KIND", "VERSION", "STATE", "PRIVATE_IP", "HA", "PERSISTENCE", "MEMORY"},
		Empty: "no Redis instances", Context: []string{headerProject, headerRegion}, Said: said, Optional: []string{"VERSION"}}
	for _, v := range rows {
		g.Rows = append(g.Rows, []string{v.Name, v.Project, v.Region, v.Kind, dash(v.Version), v.State, dash(strings.Join(v.PrivateIPs, ",")),
			v.haCell(), v.Persistence.cell(), memoryGB(v.MemoryGB)})
	}
	return g
}

// memoryGB writes a memory size: "5GB", "6.5GB".
func memoryGB(gb float64) string { return strconv.FormatFloat(gb, 'f', -1, 64) + "GB" }

func redisGetCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "get <instance>",
		Short: "Show a Redis instance or cluster",
		Long: help(docRedis,
			`Show a Redis instance or cluster: its place, version, size and address,
its replicas, and how its data is written to disk.`,
			`<instance> is its name; polyctl finds its account, project and region
itself. On a terminal, leave it out to choose from a list.`,
			redisSecretsHelp,
			readLiveHelp),
		Example: `  polyctl gcp redis instance get cache-1

  # as JSON
  polyctl gcp redis instance get cache-1 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			l, err := redisArg(cmd.Context(), rt, args, region)
			if err != nil {
				return err
			}
			rt.Infof("Redis %s %s %s", l.view.Kind, l.view.Name, l.target().Via())
			return rt.Render(l.view, func() output.Grid { return redisDetailGrid(l.view) })
		},
	}
	cmd.Flags().StringVar(&region, "region", "", "region of the instance; without it every region is searched")
	return cmd
}

// redisDetailGrid is the view of redis instance get.
func redisDetailGrid(v redisView) output.Grid {
	address := orNone(strings.Join(v.PrivateIPs, ", "))
	if v.Port > 0 {
		address += ", port " + strconv.FormatInt(v.Port, 10)
	}
	ha := "no: a single node"
	if v.Kind == redisCluster {
		ha = "no: shards without a replica"
	}
	if v.HighAvailability {
		ha = "yes: " + output.Count(int(v.Replicas), "replica", "replicas")
		if v.Kind == redisCluster {
			ha += " for each shard"
		}
		if v.inOneZone() {
			ha += ", all in zone " + v.Zone + ": the cluster stops when that zone fails"
		}
	}
	kv := []string{"name", v.Name, "kind", v.Kind, "project", v.Project, "region", v.Region}
	if v.Kind == redisInstance {
		kv = append(kv, "zone", v.Zone)
		if len(v.Zones) > 1 {
			kv = append(kv, "zones", strings.Join(v.Zones, ", "))
		}
		kv = append(kv, "version", v.Version, "tier", v.Tier)
	} else {
		kv = append(kv, "zones", dash(strings.Join(v.Zones, ", ")), "node type", v.Tier, "shards", strconv.FormatInt(v.Shards, 10))
	}
	kv = append(kv, "state", v.State, "private ip", address)
	if v.ReadIP != "" {
		kv = append(kv, "read ip", v.ReadIP)
	}
	if len(v.DataIPs) > 0 {
		kv = append(kv, "data endpoint", strings.Join(v.DataIPs, ", ")+" (for the cluster to send clients to, not to connect to)")
	}
	kv = append(kv, "network", dash(v.Network), "memory", memoryGB(v.MemoryGB), "high availability", ha, "persistence", v.Persistence.said())
	if b := v.Backup; b != nil {
		said := "off"
		if b.Enabled {
			said = "on: daily"
			if b.StartTime != "" {
				said += " at " + b.StartTime + " UTC"
			}
			if b.RetentionDays > 0 {
				said += ", kept " + output.Count(b.RetentionDays, "day", "days")
			}
		}
		kv = append(kv, "automated backups", said)
	}
	if v.DeletionProtection != nil {
		kv = append(kv, "deletion protection", switchWord(*v.DeletionProtection))
	}
	return output.KV(append(kv, "client login", switchWord(v.AuthEnabled), "tls", switchWord(v.TLS), "created", v.CreateTime)...)
}
