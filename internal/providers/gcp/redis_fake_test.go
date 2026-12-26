package gcp

import (
	"net/http"
	"strings"

	"google.golang.org/api/redis/v1"
)

// addRedis puts a Memorystore for Redis instance into the fake: its name
// is that of the instance, in us-central1 unless region says otherwise.
func (f *fakeCompute) addRedis(project, region string, in *redis.Instance) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in.Name = "projects/" + project + "/locations/" + region + "/instances/" + in.Name
	m := f.state()
	m.redisInstances[project] = append(m.redisInstances[project], in)
}

// addRedisCluster puts a Memorystore for Redis Cluster into the fake.
func (f *fakeCompute) addRedisCluster(project, region string, in *redis.Cluster) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in.Name = "projects/" + project + "/locations/" + region + "/clusters/" + in.Name
	m := f.state()
	m.redisClusters[project] = append(m.redisClusters[project], in)
}

// handleRedis serves the instances and clusters of a location ("-" for
// every one).
func (f *fakeCompute) handleRedis(w http.ResponseWriter, project, location, kind string) {
	m := f.state()
	in := func(name string) bool { return location == "-" || strings.Contains(name, "/locations/"+location+"/") }
	switch kind {
	case "instances":
		out := &redis.ListInstancesResponse{}
		for _, x := range m.redisInstances[project] {
			if in(x.Name) {
				out.Instances = append(out.Instances, x)
			}
		}
		writeJSONStatus(w, 200, out)
	case "clusters":
		if m.noClusters {
			apiError(w, fakeErr{403, "forbidden", "Permission 'redis.clusters.list' denied"})
			return
		}
		out := &redis.ListClustersResponse{}
		for _, x := range m.redisClusters[project] {
			if in(x.Name) {
				out.Clusters = append(out.Clusters, x)
			}
		}
		writeJSONStatus(w, 200, out)
	}
}
