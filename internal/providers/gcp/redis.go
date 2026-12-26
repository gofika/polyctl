package gcp

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/api/redis/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The Redis servers of Memorystore: instances (Memorystore for Redis) and
// clusters (Memorystore for Redis Cluster), which one API serves. polyctl
// shows them, and changes none. It never reads their AUTH string.

// The kinds of a Redis server of Memorystore, and the values of the API.
const (
	redisInstance = "instance"
	redisCluster  = "cluster"

	redisStandardHA = "STANDARD_HA"
	redisOneZone    = "SINGLE_ZONE"
	redisPersistOff = "DISABLED"
	redisPersistRDB = "RDB"
	redisPersistAOF = "AOF"

	// redisFsyncDefault is how a cluster syncs its log unless told otherwise.
	redisFsyncDefault = "EVERYSEC"

	redisTLSInstance = "SERVER_AUTHENTICATION"
	redisTLSCluster  = "TRANSIT_ENCRYPTION_MODE_SERVER_AUTHENTICATION"
)

// redisPersistence says how a Redis server writes its data to disk.
type redisPersistence struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// Mode is RDB (a snapshot every EveryHours hours, the next one at
	// NextSnapshotTime) or AOF (every write is logged; clusters only), ""
	// when persistence is off.
	Mode             string `json:"mode" yaml:"mode"`
	EveryHours       int    `json:"every_hours" yaml:"every_hours"`
	NextSnapshotTime string `json:"next_snapshot_time,omitempty" yaml:"next_snapshot_time,omitempty"`
	// Fsync is how often the log of AOF is synced to the disk: EVERYSEC,
	// ALWAYS or NO (as the kernel does it).
	Fsync string `json:"fsync,omitempty" yaml:"fsync,omitempty"`
}

// redisBackup is the automated backup of a cluster.
type redisBackup struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// StartTime is the hour of the daily backup (UTC, HH:MM).
	StartTime     string `json:"start_time" yaml:"start_time"`
	RetentionDays int    `json:"retention_days" yaml:"retention_days"`
}

// redisView is the output shape of a Redis server of Memorystore.
type redisView struct {
	Name    string `json:"name" yaml:"name"`
	Profile string `json:"profile" yaml:"profile"`
	Project string `json:"project" yaml:"project"`
	Region  string `json:"region" yaml:"region"`
	// Zone is where the primary of an instance runs, or every node of a
	// cluster in one zone; "" for a cluster spread over several.
	Zone string `json:"zone" yaml:"zone"`
	// Zones are the zones the nodes run in, as far as the API names them.
	Zones []string `json:"zones" yaml:"zones"`
	// Kind is instance or cluster.
	Kind    string `json:"kind" yaml:"kind"`
	Version string `json:"version" yaml:"version"`
	Tier    string `json:"tier" yaml:"tier"`
	State   string `json:"state" yaml:"state"`
	// PrivateIPs are the addresses clients connect to, at Port: the
	// discovery endpoint of a cluster. DataIPs are its data endpoints, which
	// clients are sent to and do not connect to by themselves. ReadIP is
	// the address of the replicas of an instance that serves reads there.
	PrivateIPs []string `json:"private_ips" yaml:"private_ips"`
	DataIPs    []string `json:"data_ips,omitempty" yaml:"data_ips,omitempty"`
	Port       int64    `json:"port" yaml:"port"`
	ReadIP     string   `json:"read_ip,omitempty" yaml:"read_ip,omitempty"`
	Network    string   `json:"network" yaml:"network"`
	MemoryGB   float64  `json:"memory_gb" yaml:"memory_gb"`
	// Shards is 0 for an instance. Replicas counts those of the instance,
	// or of each shard of the cluster.
	Shards   int64 `json:"shards" yaml:"shards"`
	Replicas int64 `json:"replicas" yaml:"replicas"`
	// HighAvailability says a replica takes over when the primary fails. In
	// a cluster in one zone (Zone) that is no help when the zone fails.
	HighAvailability bool             `json:"high_availability" yaml:"high_availability"`
	Persistence      redisPersistence `json:"persistence" yaml:"persistence"`
	// Backup and DeletionProtection exist for clusters only: null for an
	// instance.
	Backup             *redisBackup `json:"backup" yaml:"backup"`
	DeletionProtection *bool        `json:"deletion_protection" yaml:"deletion_protection"`
	// AuthEnabled says clients log in: with the AUTH string (instance), or
	// with IAM or a token (cluster).
	AuthEnabled bool              `json:"auth_enabled" yaml:"auth_enabled"`
	TLS         bool              `json:"tls" yaml:"tls"`
	Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
	CreateTime  string            `json:"create_time,omitempty" yaml:"create_time,omitempty"`
}

// redisParts splits the resource name of an instance or a cluster,
// projects/<p>/locations/<region>/instances/<name>.
func redisParts(resource string) (region, name string) {
	parts := strings.Split(resource, "/")
	if len(parts) != 6 {
		return "", ""
	}
	return parts[3], parts[5]
}

// redisHours is a snapshot period of the API in hours, 0 when it is not
// set.
func redisHours(period string) int {
	return map[string]int{"ONE_HOUR": 1, "SIX_HOURS": 6, "TWELVE_HOURS": 12, "TWENTY_FOUR_HOURS": 24}[period]
}

// zonesOf are the zones named, each once and sorted.
func zonesOf(names ...string) []string {
	out := []string{}
	for _, z := range names {
		if z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	sort.Strings(out)
	return out
}

// redisFromInstance flattens a Memorystore for Redis instance; Profile and
// Project are the caller's.
func redisFromInstance(in *redis.Instance) redisView {
	v := redisView{Kind: redisInstance, Zone: in.CurrentLocationId, Version: in.RedisVersion, Tier: in.Tier, State: in.State, PrivateIPs: []string{},
		Port: in.Port, ReadIP: in.ReadEndpoint, Network: lastSegment(in.AuthorizedNetwork), MemoryGB: float64(in.MemorySizeGb), Replicas: in.ReplicaCount,
		HighAvailability: in.Tier == redisStandardHA, AuthEnabled: in.AuthEnabled, TLS: in.TransitEncryptionMode == redisTLSInstance,
		Labels: in.Labels, CreateTime: in.CreateTime}
	v.Region, v.Name = redisParts(in.Name)
	if v.Zone == "" {
		v.Zone = in.LocationId
	}
	v.Zones = zonesOf(v.Zone, in.LocationId, in.AlternativeLocationId)
	for _, n := range in.Nodes {
		if n != nil {
			v.Zones = zonesOf(append(v.Zones, n.Zone)...)
		}
	}
	if in.Host != "" {
		v.PrivateIPs = append(v.PrivateIPs, in.Host)
	}
	if p := in.PersistenceConfig; p != nil && p.PersistenceMode == redisPersistRDB {
		v.Persistence = redisPersistence{Enabled: true, Mode: redisPersistRDB, EveryHours: redisHours(p.RdbSnapshotPeriod), NextSnapshotTime: p.RdbNextSnapshotTime}
	}
	return v
}

// redisFromCluster flattens a Memorystore for Redis Cluster; Profile and
// Project are the caller's.
func redisFromCluster(in *redis.Cluster) redisView {
	protected := in.DeletionProtectionEnabled
	v := redisView{Kind: redisCluster, Tier: in.NodeType, State: in.State, PrivateIPs: []string{}, MemoryGB: in.PreciseSizeGb, Shards: in.ShardCount,
		Replicas: in.ReplicaCount, HighAvailability: in.ReplicaCount > 0, DeletionProtection: &protected, Backup: &redisBackup{},
		AuthEnabled: in.AuthorizationMode == "AUTH_MODE_IAM_AUTH" || in.AuthorizationMode == "AUTH_MODE_TOKEN_AUTH", TLS: in.TransitEncryptionMode == redisTLSCluster, Labels: in.Labels, CreateTime: in.CreateTime}
	v.Region, v.Name = redisParts(in.Name)
	if v.MemoryGB == 0 {
		v.MemoryGB = float64(in.SizeGb)
	}
	v.Zones = []string{}
	if z := in.ZoneDistributionConfig; z != nil {
		if z.Mode == redisOneZone {
			v.Zone = z.Zone
		}
		if v.Zones = zonesOf(z.ActiveZones...); len(v.Zones) == 0 {
			v.Zones = zonesOf(append([]string{v.Zone}, z.Zones...)...)
		}
	}
	for _, e := range in.DiscoveryEndpoints {
		if e == nil {
			continue
		}
		if e.Address != "" && !slices.Contains(v.PrivateIPs, e.Address) {
			v.PrivateIPs = append(v.PrivateIPs, e.Address)
		}
		if v.Port == 0 {
			v.Port = e.Port
		}
		if v.Network == "" && e.PscConfig != nil {
			v.Network = lastSegment(e.PscConfig.Network)
		}
	}
	for _, e := range in.PscConnections {
		if e == nil {
			continue
		}
		if e.Address != "" && !slices.Contains(v.PrivateIPs, e.Address) && !slices.Contains(v.DataIPs, e.Address) {
			v.DataIPs = append(v.DataIPs, e.Address)
		}
		if v.Network == "" {
			v.Network = lastSegment(e.Network)
		}
	}
	if p := in.PersistenceConfig; p != nil && p.Mode != "" && p.Mode != redisPersistOff && p.Mode != "PERSISTENCE_MODE_UNSPECIFIED" {
		v.Persistence = redisPersistence{Enabled: true, Mode: p.Mode}
		if p.RdbConfig != nil && p.Mode == redisPersistRDB {
			v.Persistence.EveryHours = redisHours(p.RdbConfig.RdbSnapshotPeriod)
		}
		if p.Mode == redisPersistAOF {
			v.Persistence.Fsync = redisFsyncDefault
			if a := p.AofConfig; a != nil && a.AppendFsync != "" && a.AppendFsync != "APPEND_FSYNC_UNSPECIFIED" {
				v.Persistence.Fsync = a.AppendFsync
			}
		}
	}
	if b := in.AutomatedBackupConfig; b != nil && b.AutomatedBackupMode == "ENABLED" {
		v.Backup.Enabled = true
		if d, err := time.ParseDuration(b.Retention); err == nil {
			v.Backup.RetentionDays = int(d.Hours() / 24)
		}
		if s := b.FixedFrequencySchedule; s != nil && s.StartTime != nil {
			v.Backup.StartTime = fmt.Sprintf("%02d:%02d", s.StartTime.Hours, s.StartTime.Minutes)
		}
	}
	return v
}

// haCell says high availability in a cell: "yes", "no", "one zone" for a
// cluster whose replicas share the zone of their primaries.
func (v redisView) haCell() string {
	if v.HighAvailability && v.inOneZone() {
		return "one zone"
	}
	return yesNo(v.HighAvailability)
}

// inOneZone says every node of a cluster runs in one zone.
func (v redisView) inOneZone() bool { return v.Kind == redisCluster && v.Zone != "" }

// cell says persistence in a cell: "RDB every 6h", "AOF", "off".
func (p redisPersistence) cell() string {
	switch {
	case !p.Enabled:
		return "off"
	case p.EveryHours > 0:
		return p.Mode + " every " + strconv.Itoa(p.EveryHours) + "h"
	}
	return p.Mode
}

// said says persistence in a detail view.
func (p redisPersistence) said() string {
	switch {
	case !p.Enabled:
		return "off"
	case p.Mode == redisPersistAOF:
		synced := map[string]string{redisFsyncDefault: "every second", "ALWAYS": "with every write", "NO": "when the system does, about every 30 seconds"}[p.Fsync]
		if synced == "" {
			return "AOF: every write is logged"
		}
		return "AOF: every write is logged, and the log synced " + synced
	}
	s := p.Mode
	if p.EveryHours > 0 {
		s += ": a snapshot every " + output.Count(p.EveryHours, "hour", "hours")
	}
	if p.NextSnapshotTime != "" {
		s += ", the next one at " + p.NextSnapshotTime
	}
	return s
}

// ------------------------------------------------------------ read

// redisErr maps an error of the Memorystore for Redis API.
func (c *client) redisErr(err error) error { return c.managedErr(apiMemorystore, err) }

// listRedis lists the Redis instances and clusters of the project, in
// region or in every region. unreachable names what could not be read:
// regions, and the clusters as a whole when the login may read the
// instances only.
func (c *client) listRedis(ctx context.Context, region string) (rows []redisView, unreachable []string, err error) {
	if region == "" {
		region = "-"
	}
	parent := "projects/" + c.project + "/locations/" + region
	add := func(v redisView) {
		// A region that cannot be read is an entry named "-".
		if v.Name == "-" || v.Name == "" {
			if v.Region != "" && !slices.Contains(unreachable, v.Region) {
				unreachable = append(unreachable, v.Region)
			}
			return
		}
		v.Project = c.project
		rows = append(rows, v)
	}
	missed := func(regions []string) {
		for _, r := range regions {
			if r = lastSegment(r); !slices.Contains(unreachable, r) {
				unreachable = append(unreachable, r)
			}
		}
	}
	instances := c.redis.Projects.Locations.Instances.List(parent)
	c.asProject(instances)
	if err := instances.Pages(ctx, func(l *redis.ListInstancesResponse) error {
		for _, in := range l.Instances {
			add(redisFromInstance(in))
		}
		missed(l.Unreachable)
		return nil
	}); err != nil {
		return nil, nil, c.redisErr(err)
	}
	clusters := c.redis.Projects.Locations.Clusters.List(parent)
	c.asProject(clusters)
	if err := clusters.Pages(ctx, func(l *redis.ListClustersResponse) error {
		for _, in := range l.Clusters {
			add(redisFromCluster(in))
		}
		missed(l.Unreachable)
		return nil
	}); err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		unreachable = append(unreachable, "clusters ("+c.redisErr(err).Error()+")")
	}
	return rows, unreachable, nil
}

// ------------------------------------------------------------ lookup

// locatedRedis is a Redis server found for a command, with the client of
// the project that holds it.
type locatedRedis struct {
	c       *client
	profile string
	view    redisView
}

func (l *locatedRedis) target() platform.Target { return l.c.at(l.view.Region) }

// redisLabel is the label of a Redis server in a list to choose from:
// "cache-1  instance  READY  us-central1  10.0.0.8  project p1  gcp/lab".
func redisLabel(l locatedRedis) string {
	v := l.view
	return prompt.Cells(v.Name, v.Kind, v.State, v.Region, dash(strings.Join(v.PrivateIPs, ",")), "project "+l.c.project, "gcp/"+l.profile)
}

// redisNameRE is the name of a Redis instance or cluster.
var redisNameRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// redisNamed finds the Redis servers called name (every one for "") in
// every enabled project of every selected GCP account, in region or in
// every region. searched names the scopes read. A scope that cannot be
// read, or a region or the clusters of one, is a warning; when none of the
// others holds the server, the lookup cannot tell where it is.
func redisNamed(ctx context.Context, rt *app.Runtime, name, region string) ([]locatedRedis, []string, error) {
	var gaps unreached
	hits, searched, missed, err := walkScopes(ctx, rt, "Redis instances", func(ctx context.Context, c *client, sc scope) ([]locatedRedis, error) {
		rows, unreachable, err := c.listRedis(ctx, region)
		if err != nil {
			return nil, err
		}
		warnUnread(rt, sc, unreachable)
		gaps.keep(sc, unreachable)
		var out []locatedRedis
		for _, v := range rows {
			if name == "" || v.Name == name {
				v.Profile = sc.profile
				out = append(out, locatedRedis{c: c, profile: sc.profile, view: v})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool { return redisLess(hits[i].view, hits[j].view) })
	if missed == nil {
		missed = gaps.err()
	}
	if len(hits) == 0 && missed != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every Redis instance: %w", missed)
		}
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where Redis instance %q is: %w", name, missed))
	}
	return hits, searched, nil
}

// redisLess orders Redis servers by account, project, region and name.
func redisLess(a, b redisView) bool {
	return slices.Compare([]string{a.Profile, a.Project, a.Region, a.Name, a.Kind}, []string{b.Profile, b.Project, b.Region, b.Name, b.Kind}) < 0
}

// redisArg finds the Redis server of a command: <instance> by its name,
// or, without it on a terminal, a pick of all of them.
func redisArg(ctx context.Context, rt *app.Runtime, args []string, region string) (*locatedRedis, error) {
	name := ""
	if len(args) > 0 {
		if name = strings.TrimSpace(args[0]); !redisNameRE.MatchString(name) {
			return nil, app.UsageErrf("<instance> %q is not the name of a Redis instance: a lower-case letter first, then lower-case letters, digits and hyphens, at most 63 characters, not ending with a hyphen", name)
		}
	} else if !rt.Interactive() {
		return nil, app.UsageErrf("<instance> is required")
	}
	hits, searched, err := redisNamed(ctx, rt, name, region)
	if err != nil {
		return nil, err
	}
	if name == "" {
		h, err := app.PickOf(rt, app.Choice{Title: "Redis instance", Arg: "<instance>", What: "Redis instance"}, hits, redisLabel)
		return &h, err
	}
	switch len(hits) {
	case 0:
		where := strings.Join(searched, "; ")
		if region != "" {
			where += ", region " + region
		}
		return nil, fmt.Errorf("%w: Redis instance %q in %s", platform.ErrNotFound, name, where)
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, where: h.view.Region, detail: h.view.Kind})
	}
	h, err := app.OneOf(rt, ambiguous("Redis instance", name, cands, "--region <region>", ""), hits, redisLabel)
	return &h, err
}
