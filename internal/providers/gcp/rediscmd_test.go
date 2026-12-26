package gcp

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/api/redis/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt/prompttest"
)

// redisHarness is a harness with two instances and a cluster in project
// proj: cache-1, a single node without persistence, sessions, highly
// available with snapshots every 6 hours, and shards, a cluster.
func redisHarness(t *testing.T, flags app.Flags) *gcpHarness {
	t.Helper()
	h := newGCPHarness(t, flags, nil)
	h.gce.addRedis("proj", "us-central1", &redis.Instance{Name: "cache-1", Tier: "BASIC", State: "READY", RedisVersion: "REDIS_7_2", MemorySizeGb: 5,
		Host: "10.0.0.8", Port: 6379, CurrentLocationId: "us-central1-a", AuthorizedNetwork: "projects/proj/global/networks/default",
		PersistenceConfig: &redis.PersistenceConfig{PersistenceMode: "DISABLED"}})
	h.gce.addRedis("proj", "europe-west1", &redis.Instance{Name: "sessions", Tier: "STANDARD_HA", State: "READY", RedisVersion: "REDIS_7_0", MemorySizeGb: 10,
		Host: "10.0.0.12", Port: 6378, ReadEndpoint: "10.0.0.13", ReplicaCount: 2, CurrentLocationId: "europe-west1-b", LocationId: "europe-west1-c", AlternativeLocationId: "europe-west1-b",
		Nodes: []*redis.NodeInfo{{Id: "node-0", Zone: "europe-west1-b"}, {Id: "node-1", Zone: "europe-west1-c"}, {Id: "node-2", Zone: "europe-west1-d"}}, AuthEnabled: true,
		TransitEncryptionMode: "SERVER_AUTHENTICATION",
		PersistenceConfig:     &redis.PersistenceConfig{PersistenceMode: "RDB", RdbSnapshotPeriod: "SIX_HOURS", RdbNextSnapshotTime: "2026-01-01T06:00:00Z"}})
	h.gce.addRedisCluster("proj", "us-central1", &redis.Cluster{Name: "shards", State: "ACTIVE", NodeType: "REDIS_HIGHMEM_MEDIUM", ShardCount: 3, ReplicaCount: 1,
		ZoneDistributionConfig: &redis.ZoneDistributionConfig{Mode: "MULTI_ZONE", ActiveZones: []string{"us-central1-f", "us-central1-a", "us-central1-b"}},
		PreciseSizeGb:          39, DeletionProtectionEnabled: true, AuthorizationMode: "AUTH_MODE_DISABLED",
		DiscoveryEndpoints:    []*redis.DiscoveryEndpoint{{Address: "10.0.0.20", Port: 6379, PscConfig: &redis.PscConfig{Network: "projects/proj/global/networks/default"}}},
		PscConnections:        []*redis.PscConnection{{Address: "10.0.0.20"}, {Address: "10.0.0.21"}},
		PersistenceConfig:     &redis.ClusterPersistenceConfig{Mode: "AOF", AofConfig: &redis.AOFConfig{AppendFsync: "EVERYSEC"}},
		AutomatedBackupConfig: &redis.AutomatedBackupConfig{AutomatedBackupMode: "ENABLED", Retention: "1209600s", FixedFrequencySchedule: &redis.FixedFrequencySchedule{StartTime: &redis.TimeOfDay{Hours: 3}}}})
	return h
}

func TestRedisInstanceList(t *testing.T) {
	h := redisHarness(t, app.Flags{})
	if err := h.run("redis", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []redisView
	h.jsonOut(&rows)
	if len(rows) != 3 || rows[0].Name != "sessions" || rows[1].Name != "cache-1" || rows[2].Name != "shards" {
		t.Fatalf("rows = %+v", rows)
	}
	ha, single, cluster := rows[0], rows[1], rows[2]
	if single.Kind != redisInstance || single.HighAvailability || single.Persistence.Enabled || !slices.Equal(single.PrivateIPs, []string{"10.0.0.8"}) ||
		single.Region != "us-central1" || single.Zone != "us-central1-a" || single.Network != "default" || single.Backup != nil || single.DeletionProtection != nil ||
		single.Project != "proj" || single.Profile != "lab" {
		t.Errorf("cache-1 = %+v", single)
	}
	if !ha.HighAvailability || ha.Replicas != 2 || ha.ReadIP != "10.0.0.13" || !ha.AuthEnabled || !ha.TLS ||
		ha.Persistence != (redisPersistence{Enabled: true, Mode: "RDB", EveryHours: 6, NextSnapshotTime: "2026-01-01T06:00:00Z"}) {
		t.Errorf("sessions = %+v", ha)
	}
	if cluster.Kind != redisCluster || !cluster.HighAvailability || cluster.Shards != 3 || !slices.Equal(cluster.PrivateIPs, []string{"10.0.0.20"}) || !slices.Equal(cluster.DataIPs, []string{"10.0.0.21"}) ||
		cluster.Persistence.Mode != "AOF" || cluster.Port != 6379 || cluster.MemoryGB != 39 || cluster.AuthEnabled || cluster.DeletionProtection == nil || !*cluster.DeletionProtection ||
		cluster.Backup == nil || *cluster.Backup != (redisBackup{Enabled: true, StartTime: "03:00", RetentionDays: 14}) {
		t.Errorf("shards = %+v", cluster)
	}
	if !strings.Contains(h.stderr.String(), "3 Redis instances via gcp/lab, project proj") {
		t.Errorf("title: %s", h.stderr.String())
	}
	if err := h.run("redis", "instance", "list", "--region", "europe-west1"); err != nil {
		t.Fatal(err)
	}
	rows = nil
	h.jsonOut(&rows)
	if len(rows) != 1 || rows[0].Name != "sessions" {
		t.Errorf("one region = %+v", rows)
	}
	// Only lists are read: never the AUTH string.
	for _, call := range h.gce.calls {
		if strings.Contains(call, "authString") {
			t.Errorf("call %s", call)
		}
	}
}

func TestRedisInstanceListTable(t *testing.T) {
	h := redisHarness(t, app.Flags{Output: "table"})
	if err := h.run("redis", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PRIVATE_IP", "10.0.0.20 ", "RDB every 6h", "AOF", "off", "39GB"} {
		if !strings.Contains(h.stdout.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, h.stdout.String())
		}
	}
	h2 := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	if err := h2.run("redis", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if got := h2.stdout.String() + h2.stderr.String(); strings.Count(got, "no Redis instances") != 1 {
		t.Errorf("empty list: %q", got)
	}
}

// A login that may read the instances only still gets them, with a
// warning; a region that could not be read is named.
func TestRedisInstanceListPartly(t *testing.T) {
	h := redisHarness(t, app.Flags{})
	h.gce.mu.Lock()
	h.gce.state().noClusters = true
	h.gce.mu.Unlock()
	h.gce.addRedis("proj", "asia-east2", &redis.Instance{Name: "-"})
	if err := h.run("redis", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	var rows []redisView
	h.jsonOut(&rows)
	if len(rows) != 2 {
		t.Errorf("rows = %+v", rows)
	}
	if s := h.stderr.String(); !strings.Contains(s, "could not be read: asia-east2, clusters (") {
		t.Errorf("stderr = %s", s)
	}
	// One that is found is shown; one that is not may be a cluster, or in
	// that region: this is no "there is none".
	if err := h.run("redis", "instance", "get", "cache-1"); err != nil {
		t.Errorf("get cache-1 = %v", err)
	}
	if err := h.run("redis", "instance", "get", "shards"); !errors.Is(err, platform.ErrUnanswered) || !strings.Contains(err.Error(), "cannot tell where Redis instance \"shards\" is: asia-east2, clusters (") {
		t.Errorf("get shards = %v", err)
	}
}

// The replicas of a cluster in one zone go with that zone: its high
// availability is not told as that of a cluster in several.
func TestRedisClusterInOneZone(t *testing.T) {
	h := newGCPHarness(t, app.Flags{Output: "table"}, nil)
	h.gce.addRedisCluster("proj", "us-central1", &redis.Cluster{Name: "shards", State: "ACTIVE", ShardCount: 3, ReplicaCount: 1,
		ZoneDistributionConfig: &redis.ZoneDistributionConfig{Mode: "SINGLE_ZONE", Zone: "us-central1-a"}})
	if err := h.run("redis", "instance", "list"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stdout.String(), "one zone") {
		t.Errorf("list: %s", h.stdout.String())
	}
	h.stdout.Reset()
	if err := h.run("redis", "instance", "get", "shards"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.stdout.String(), "yes: 1 replica for each shard, all in zone us-central1-a: the cluster stops when that zone fails") {
		t.Errorf("get: %s", h.stdout.String())
	}
	j := newGCPHarness(t, app.Flags{}, nil)
	j.gce.addRedisCluster("proj", "us-central1", &redis.Cluster{Name: "shards", ShardCount: 1,
		ZoneDistributionConfig: &redis.ZoneDistributionConfig{Mode: "SINGLE_ZONE", Zone: "us-central1-a"}})
	if err := j.run("redis", "instance", "get", "shards"); err != nil {
		t.Fatal(err)
	}
	var v redisView
	j.jsonOut(&v)
	if v.Zone != "us-central1-a" || !slices.Equal(v.Zones, []string{"us-central1-a"}) || v.HighAvailability {
		t.Errorf("shards = %+v", v)
	}
}

func TestRedisInstanceGet(t *testing.T) {
	h := redisHarness(t, app.Flags{Output: "table"})
	for name, wants := range map[string][]string{
		"cache-1":  {"no: a single node", "10.0.0.8, port 6379", "REDIS_7_2", "BASIC", "us-central1-a"},
		"sessions": {"yes: 2 replicas", "europe-west1-b, europe-west1-c, europe-west1-d", "RDB: a snapshot every 6 hours, the next one at 2026-01-01T06:00:00Z", "10.0.0.13"},
		"shards":   {"yes: 1 replica for each shard", "us-central1-a, us-central1-b, us-central1-f", "AOF: every write is logged, and the log synced every second", "10.0.0.21 (for the cluster", "on: daily at 03:00 UTC, kept 14 days", "REDIS_HIGHMEM_MEDIUM"},
	} {
		if err := h.run("redis", "instance", "get", name); err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(h.stdout.String(), want) {
				t.Errorf("get %s lacks %q:\n%s", name, want, h.stdout.String())
			}
		}
	}
	if err := h.run("redis", "instance", "get", "Bad_Name"); exitClass(err) != "usage" {
		t.Errorf("bad name = %v", err)
	}
	if err := h.run("redis", "instance", "get", "nope"); exitClass(err) != "notfound" || !strings.Contains(err.Error(), `Redis instance "nope" in`) {
		t.Errorf("missing instance = %v", err)
	}
}

// One name in two regions is ambiguous, and --region tells them apart; a
// terminal offers every instance without <instance>.
func TestRedisInstanceGetSeveral(t *testing.T) {
	h := redisHarness(t, app.Flags{})
	h.gce.addRedis("proj", "asia-east2", &redis.Instance{Name: "cache-1", Tier: "BASIC", State: "READY", Host: "10.0.0.30", Port: 6379})
	if err := h.run("redis", "instance", "get", "cache-1"); exitClass(err) != "ambiguous" || !strings.Contains(err.Error(), "--region <region>") {
		t.Errorf("two regions = %v", err)
	}
	var v redisView
	if err := h.run("redis", "instance", "get", "cache-1", "--region", "asia-east2"); err != nil {
		t.Fatal(err)
	}
	if h.jsonOut(&v); v.Region != "asia-east2" {
		t.Errorf("get = %+v", v)
	}
	h.rt.Flags.NonInteractive = false
	p := h.answer(prompttest.Label("shards"))
	if err := h.run("redis", "instance", "get"); err != nil {
		t.Fatal(err)
	}
	p.Done()
	if len(p.Asked[0].Options) != 4 {
		t.Errorf("options = %s", prompttest.Labels(p.Asked[0].Options))
	}
}
