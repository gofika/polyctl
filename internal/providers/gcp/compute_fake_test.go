package gcp

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory/inventorytest"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

const apiBase = "https://www.googleapis.com/compute/v1/"

// fakeErr is an error the fake answers at submission.
type fakeErr struct {
	code    int
	reason  string
	message string
}

// fakeCompute emulates the slice of the Compute Engine REST API the
// instance commands use, for one or more projects, in memory.
type fakeCompute struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	instances map[string]*compute.Instance // project/zone/name
	addresses map[string]*compute.Address  // project/region/name
	disks     map[string]*compute.Disk     // project/zone/name
	snapshots map[string]*compute.Snapshot // project/name
	// schedules are the resource policies, project/region/name; patches
	// the bodies of the PATCH requests that changed one; storagePolicy is
	// the storage location policy of the snapshot settings ("" when they
	// cannot be read).
	schedules     map[string]*compute.ResourcePolicy
	patches       []map[string]any
	storagePolicy string
	images        map[string][]*compute.Image // image project
	machineTypes  map[string]bool             // zone/type
	// machineArch is the Architecture the fake reports for a machine type
	// name (none by default, as the API leaves it out for some types).
	machineArch map[string]string
	// machineDeprecated is the Deprecated state of a machine type name.
	machineDeprecated map[string]string
	// zones and regions are listed by Zones.List and Regions.List.
	zones       []*compute.Zone
	regions     []*compute.Region
	networks    map[string]*compute.Network // project/name
	subnets     map[string][]*compute.Subnetwork
	projectMeta map[string]*compute.Metadata
	firewalls   map[string]*compute.Firewall // project/name
	// policies are the firewall policies getEffectiveFirewalls returns for
	// an instance (project/name). Its VPC firewall rules are every rule of
	// the network of the interface: the real API leaves out the ones that
	// do not apply, which polyctl filters out again.
	policies map[string][]*compute.InstancesGetEffectiveFirewallsResponseEffectiveFirewallPolicy
	// firewallRace, when set, runs (under the lock) before the next
	// firewall insert checks for an existing rule: another run's insert.
	firewallRace func()
	// forwardingRules are listed by the aggregated list, per project, as
	// given (global rules have no region).
	forwardingRules map[string][]*compute.ForwardingRule
	// busy maps the operation of a firewall write that was not waited for
	// yet to the rule it writes (writes to a busy rule are not ready).
	busy  map[string]string
	ops   map[string]*compute.Operation
	calls []string
	// fail answers an error to requests whose "METHOD path" contains the key.
	fail map[string]fakeErr
	// opFail makes the operation of an action ("insert", "stop", ...) fail.
	opFail map[string]compute.OperationErrorErrors
	// opFailOnce makes the next operation of an action fail, once.
	opFailOnce map[string]compute.OperationErrorErrors
	// staleFingerprints makes the next n Update calls see a stale fingerprint.
	staleFingerprints int
	// staleTags makes the next n SetTags calls see tags changed meanwhile.
	staleTags int
	// staleNICs makes the next n updateNetworkInterface calls see the
	// fingerprint of the interface changed meanwhile.
	staleNICs int
	// unassignLag keeps an address an interface gave up IN_USE by the
	// instance for that many more reads of it, as the status of an
	// address follows a while after the change; lagging holds them.
	unassignLag int
	lagging     map[string]*lagged
	// updates records the query of every instance Update.
	updates []string
	// shieldedBodies are the bodies of updateShieldedInstanceConfig, as
	// sent; learnt names the instances of each
	// setShieldedInstanceIntegrityPolicy, with the console reads of the
	// instance so far ("app-prod@3").
	shieldedBodies, learnt []string
	// stuck leaves instances in the status they reach after an action
	// ("stop" -> STOPPING) so waits time out.
	stuck map[string]string
	// late delays the effect of the next request of an action
	// (setMetadata), as an operation runs on after the command that made
	// it was interrupted: it takes effect when its operation is waited
	// for, or after lateAfter more requests. The func runs as the request
	// comes in, to interrupt the command then.
	late    map[string]func()
	effects []*lateEffect
	// onRequest runs with each request, under the lock, to change the fake
	// as a run goes on; afterRequest once the request is answered.
	onRequest, afterRequest func(f *fakeCompute, method, path string)
	seq                     int
	// lbState holds the load balancer resources (sslcert_fake_test.go).
	lbState *lbFake
	// lbParts holds the other load balancer components (lb_fake_test.go).
	lbParts *lbParts
	// agent emulates the Windows guest agent (winlogin_test.go).
	agent *fakeAgent
	// console holds the serial ports other than the agent's, by instance
	// self link and port ("<link>#1").
	console map[string]*fakeConsole
	// unreachable is a scope ("zones/x", "regions/x") every aggregated list
	// cannot reach. With returnPartialSuccess=true the list names it in
	// unreachables; without, or with unreachableWarning, the scope's entry
	// carries warning UNREACHABLE instead. Its resources are left out.
	unreachable        string
	unreachableWarning bool
	// visible are the projects Resource Manager lists (none: the account
	// works on its default project alone); listFail answers the list
	// with that status instead.
	visible  []string
	listFail int
	// managed holds the Cloud SQL and Memorystore resources
	// (managed_fake_test.go).
	managed *managedFake
}

func newFakeCompute(t *testing.T) *fakeCompute {
	f := &fakeCompute{t: t,
		instances: map[string]*compute.Instance{}, addresses: map[string]*compute.Address{}, disks: map[string]*compute.Disk{},
		snapshots: map[string]*compute.Snapshot{}, schedules: map[string]*compute.ResourcePolicy{}, storagePolicy: "NEAREST_MULTI_REGION", images: map[string][]*compute.Image{}, machineTypes: map[string]bool{}, machineArch: map[string]string{}, machineDeprecated: map[string]string{}, networks: map[string]*compute.Network{},
		subnets: map[string][]*compute.Subnetwork{}, projectMeta: map[string]*compute.Metadata{}, ops: map[string]*compute.Operation{},
		firewalls: map[string]*compute.Firewall{}, busy: map[string]string{},
		fail: map[string]fakeErr{}, opFail: map[string]compute.OperationErrorErrors{}, opFailOnce: map[string]compute.OperationErrorErrors{}, stuck: map[string]string{}, late: map[string]func(){},
		lagging: map[string]*lagged{}, agent: newFakeAgent()}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	// Like most projects, the fake one holds an SSH key in its metadata,
	// which a Linux instance created without a key of its own accepts.
	projectKey := "ops:" + testPublicKey(t, "ops")
	f.projectMeta["proj"] = &compute.Metadata{Items: []*compute.MetadataItems{{Key: "ssh-keys", Value: &projectKey}}}
	for _, z := range []string{"us-central1-a", "us-central1-b", "europe-west1-b"} {
		for _, p := range e2Presets {
			f.machineTypes[z+"/"+p.Name] = true
		}
	}
	f.zones = []*compute.Zone{
		{Name: "europe-west1-b", Region: apiBase + "projects/proj/regions/europe-west1", Status: "UP"},
		{Name: "us-central1-a", Region: apiBase + "projects/proj/regions/us-central1", Status: "UP"},
		{Name: "us-central1-b", Region: apiBase + "projects/proj/regions/us-central1", Status: "UP"},
		{Name: "us-central1-f", Region: apiBase + "projects/proj/regions/us-central1", Status: "DOWN"},
		{Name: "us-east2-a", Region: apiBase + "projects/proj/regions/us-east2", Status: "UP", Deprecated: &compute.DeprecationStatus{State: "DEPRECATED"}},
	}
	f.regions = []*compute.Region{
		{Name: "europe-west1", Status: "UP"},
		{Name: "us-central1", Status: "UP"},
		{Name: "us-east2", Status: "UP", Deprecated: &compute.DeprecationStatus{State: "DEPRECATED"}},
	}
	f.networks["proj/default"] = &compute.Network{Name: "default", AutoCreateSubnetworks: true}
	f.subnets["proj/us-central1"] = []*compute.Subnetwork{{Name: "default", Network: apiBase + "projects/proj/global/networks/default", IpCidrRange: "10.128.0.0/20"}}
	f.images["debian-cloud"] = []*compute.Image{
		{Name: "debian-12-bookworm-v20261117", Architecture: "X86_64", DiskSizeGb: 10, CreationTimestamp: "2026-11-17T00:00:00.000-08:00"},
		{Name: "debian-13-trixie-v20261116", Architecture: "X86_64", DiskSizeGb: 10, CreationTimestamp: "2026-11-16T00:00:00.000-08:00"},
		{Name: "debian-13-trixie-arm64-v20261116", Architecture: "ARM64", DiskSizeGb: 10, CreationTimestamp: "2026-11-16T00:00:00.000-08:00"},
	}
	f.images["ubuntu-os-cloud"] = []*compute.Image{
		{Name: "ubuntu-2404-noble-amd64-v20261101", Architecture: "X86_64", DiskSizeGb: 10, CreationTimestamp: "2026-11-01T00:00:00.000-08:00"},
		{Name: "ubuntu-2604-resolute-amd64-v20261107", Architecture: "X86_64", DiskSizeGb: 10, CreationTimestamp: "2026-11-07T00:00:00.000-08:00"},
		{Name: "ubuntu-2610-interim-amd64-v20261110", Architecture: "X86_64", DiskSizeGb: 10, CreationTimestamp: "2026-11-10T00:00:00.000-08:00"},
	}
	f.images["windows-cloud"] = []*compute.Image{
		{Name: "windows-server-2025-dc-v20261101", Architecture: "X86_64", DiskSizeGb: 50, CreationTimestamp: "2026-11-01T00:00:00.000-08:00"},
	}
	return f
}

func (f *fakeCompute) options() []option.ClientOption {
	return []option.ClientOption{option.WithEndpoint(f.srv.URL + "/")}
}

func (f *fakeCompute) next() int { f.seq++; return f.seq }

// writes lists the write requests made so far ("POST .../instances").
func (f *fakeCompute) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		patch := strings.HasPrefix(c, "PATCH ") && (strings.Contains(c, "/instances/") || strings.Contains(c, "/resourcePolicies/"))
		if (strings.HasPrefix(c, "POST ") || strings.HasPrefix(c, "DELETE ") || strings.HasPrefix(c, "PUT ") || patch) && !strings.Contains(c, "/wait") && !strings.Contains(c, "/token") {
			method, path, _ := strings.Cut(c, " ")
			path, _, _ = strings.Cut(path, "?")
			parts := strings.Split(strings.Trim(path, "/"), "/")
			tail := path
			for i, p := range parts {
				if p == "instances" || p == "addresses" || p == "disks" || p == "snapshots" || p == "resourcePolicies" {
					tail = strings.Join(parts[i:], "/")
					break
				}
			}
			out = append(out, method+" "+tail)
		}
	}
	return out
}

func (f *fakeCompute) instance(zone, name string) *compute.Instance {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.instances["proj/"+zone+"/"+name]
}

func (f *fakeCompute) address(region, name string) *compute.Address {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := "proj/" + region + "/" + name
	if a := f.addresses[key]; a != nil {
		return f.addressOut(key, a)
	}
	return nil
}

// addressOut is an address as the API returns it: with its status and
// users, and with the region, self link and id of its key
// (project/region/name, "global" for a global one) when the test gave
// none.
func (f *fakeCompute) addressOut(key string, a *compute.Address) *compute.Address {
	cp := *a
	project, rest, _ := strings.Cut(key, "/")
	region, name, _ := strings.Cut(rest, "/")
	f.addressStatus(project, &cp)
	if lg := f.lagging[key]; lg != nil && lg.left > 0 {
		lg.left--
		cp.Status, cp.Users = addrInUse, lg.users
	}
	scope := "projects/" + project + "/global"
	if region != "global" {
		scope = "projects/" + project + "/regions/" + region
		if cp.Region == "" {
			cp.Region = apiBase + scope
		}
	}
	if cp.SelfLink == "" {
		cp.SelfLink = apiBase + scope + "/addresses/" + name
	}
	if cp.Id == 0 {
		h := fnv.New32a()
		h.Write([]byte(key))
		cp.Id = uint64(h.Sum32())
	}
	return &cp
}

// addInstance puts a running instance with a boot disk into the fake.
func (f *fakeCompute) addInstance(project, zone, name, internal, external string) *compute.Instance {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := uint64(1000 + f.next())
	region := regionOf(zone)
	boot := name + "-boot"
	f.disks[project+"/"+zone+"/"+boot] = &compute.Disk{Name: boot, SizeGb: 10, Type: apiBase + "projects/" + project + "/zones/" + zone + "/diskTypes/pd-balanced"}
	in := &compute.Instance{Name: name, Id: id, Status: statusRunning, Fingerprint: "fp-1",
		Zone:        apiBase + "projects/" + project + "/zones/" + zone,
		SelfLink:    apiBase + "projects/" + project + "/zones/" + zone + "/instances/" + name,
		MachineType: apiBase + "projects/" + project + "/zones/" + zone + "/machineTypes/e2-small",
		NetworkInterfaces: []*compute.NetworkInterface{{Network: apiBase + "projects/" + project + "/global/networks/default",
			Subnetwork: apiBase + "projects/" + project + "/regions/" + region + "/subnetworks/default", NetworkIP: internal,
			AccessConfigs: []*compute.AccessConfig{{Name: "External NAT", Type: "ONE_TO_ONE_NAT", NatIP: external}}}},
		Disks: []*compute.AttachedDisk{{Boot: true, AutoDelete: true, Type: "PERSISTENT", DiskSizeGb: 10, DeviceName: "persistent-disk-0",
			Mode: "READ_WRITE", Source: apiBase + "projects/" + project + "/zones/" + zone + "/disks/" + boot}},
		Tags:              &compute.Tags{Items: []string{"web"}},
		CreationTimestamp: "2026-11-17T10:00:00.000-08:00",
	}
	f.instances[project+"/"+zone+"/"+name] = in
	return in
}

// addAddress reserves an address in the fake.
func (f *fakeCompute) addAddress(region string, a *compute.Address) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a.Subnetwork != "" && !strings.HasPrefix(a.Subnetwork, "https://") {
		a.Subnetwork = apiBase + "projects/proj/regions/" + region + "/subnetworks/" + a.Subnetwork
	}
	f.addresses["proj/"+region+"/"+a.Name] = a
}

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, e fakeErr) {
	body := map[string]any{"code": e.code, "message": e.message}
	if e.reason != "" {
		body["errors"] = []map[string]any{{"reason": e.reason, "message": e.message, "domain": "global"}}
	}
	writeJSONStatus(w, e.code, map[string]any{"error": body})
}

func notFound(w http.ResponseWriter, what string) {
	apiError(w, fakeErr{404, "notFound", "The resource '" + what + "' was not found"})
}

// lateAfter is the number of requests after which a late effect happens
// by itself.
const lateAfter = 3

// lateEffect is the effect of a request that comes later (fakeCompute.late).
type lateEffect struct {
	op    string
	left  int
	apply func()
}

// tickLate counts a request: the late effects whose time has come happen.
func (f *fakeCompute) tickLate() {
	kept := f.effects[:0]
	for _, e := range f.effects {
		if e.left--; e.left <= 0 {
			e.apply()
			continue
		}
		kept = append(kept, e)
	}
	f.effects = kept
}

// finishLate makes the late effect of an operation that is waited for
// happen now.
func (f *fakeCompute) finishLate(op string) {
	f.effects = slices.DeleteFunc(f.effects, func(e *lateEffect) bool {
		if e.op == op {
			e.apply()
			return true
		}
		return false
	})
}

// op records a finished-later operation of an action.
func (f *fakeCompute) op(action, target string) *compute.Operation {
	op := &compute.Operation{Name: fmt.Sprintf("op-%d", f.next()), OperationType: action, Status: "RUNNING", TargetLink: target}
	if e, ok := f.opFail[action]; ok {
		ee := e
		op.Error = &compute.OperationError{Errors: []*compute.OperationErrorErrors{&ee}}
	}
	if e, ok := f.opFailOnce[action]; ok {
		delete(f.opFailOnce, action)
		op.Error = &compute.OperationError{Errors: []*compute.OperationErrorErrors{&e}}
	}
	f.ops[op.Name] = op
	return op
}

// addressStatus fills in the status and users of an address from the
// instances that use its IP.
func (f *fakeCompute) addressStatus(project string, a *compute.Address) {
	a.Status, a.Users = addrReserved, nil
	for key, in := range f.instances {
		if !strings.HasPrefix(key, project+"/") {
			continue
		}
		for _, nic := range in.NetworkInterfaces {
			internal := addressType(a) == addrInternal
			used := internal && (nic.NetworkIP == a.Address || nic.Ipv6Address != "" && sameIP(nic.Ipv6Address, a.Address))
			for _, ac := range append(slices.Clone(nic.AccessConfigs), nic.Ipv6AccessConfigs...) {
				if !internal && (ac.NatIP != "" && ac.NatIP == a.Address || ac.ExternalIpv6 != "" && sameIP(ac.ExternalIpv6, a.Address)) {
					used = true
				}
			}
			if used {
				a.Status, a.Users = addrInUse, []string{in.SelfLink}
			}
		}
	}
}

func (f *fakeCompute) staticExternal(project, ip string) bool {
	for key, a := range f.addresses {
		if strings.HasPrefix(key, project+"/") && a.Address == ip && addressType(a) == addrExternal {
			return true
		}
	}
	return false
}

func (f *fakeCompute) internalInUse(project, ip, except string) bool {
	for key, in := range f.instances {
		if strings.HasPrefix(key, project+"/") && in.Name != except {
			for _, nic := range in.NetworkInterfaces {
				if nic.NetworkIP == ip {
					return true
				}
			}
		}
	}
	return false
}

func (f *fakeCompute) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(r.URL.Path, "/aggregated/") {
		f.serve(w, r)
		return
	}
	partial := r.URL.Query().Get("returnPartialSuccess") == "true"
	if !partial {
		f.t.Errorf("%s %s: aggregated list without returnPartialSuccess=true", r.Method, r.URL.Path)
	}
	rec := httptest.NewRecorder()
	f.serve(rec, r)
	if f.unreachable == "" || rec.Code != http.StatusOK {
		copyRecorded(w, rec)
		return
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		f.t.Fatalf("aggregated list body: %v", err)
	}
	items, _ := body["items"].(map[string]any)
	if items == nil {
		items = map[string]any{}
	}
	if partial && !f.unreachableWarning {
		delete(items, f.unreachable)
		body["unreachables"] = []string{f.unreachable}
	} else {
		items[f.unreachable] = map[string]any{"warning": map[string]any{"code": "UNREACHABLE", "message": "The resource '" + f.unreachable + "' is not reachable."}}
	}
	body["items"] = items
	writeJSONStatus(w, http.StatusOK, body)
}

func copyRecorded(w http.ResponseWriter, rec *httptest.ResponseRecorder) {
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// serve answers a request; handle holds the lock.
func (f *fakeCompute) serve(w http.ResponseWriter, r *http.Request) {
	call := r.Method + " " + r.URL.RequestURI()
	f.calls = append(f.calls, call)
	f.tickLate()
	if f.onRequest != nil {
		f.onRequest(f, r.Method, r.URL.Path)
	}
	if f.afterRequest != nil {
		defer f.afterRequest(f, r.Method, r.URL.Path)
	}
	path := r.URL.Path
	if path == "/token" {
		writeJSONStatus(w, 200, map[string]any{"access_token": "sa-token", "token_type": "Bearer", "expires_in": 3600})
		return
	}
	for key, e := range f.fail {
		if strings.Contains(r.Method+" "+path, key) {
			apiError(w, e)
			return
		}
	}
	if path == "/v1/projects" {
		if f.listFail != 0 {
			apiError(w, fakeErr{f.listFail, "forced", "forced failure of the project list"})
			return
		}
		out := []map[string]any{}
		for i, p := range f.visible {
			out = append(out, map[string]any{"projectId": p, "name": "Project " + p, "projectNumber": fmt.Sprint(100 + i), "lifecycleState": "ACTIVE"})
		}
		writeJSONStatus(w, 200, map[string]any{"projects": out})
		return
	}
	if path == "/v1/flags" {
		f.handleSQLFlags(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(path, "/v1/projects/"); ok {
		f.handleManaged(w, r, strings.Split(strings.Trim(rest, "/"), "/"))
		return
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "projects" {
		http.NotFound(w, r)
		return
	}
	project := parts[1]
	rest := parts[2:]
	if f.handleLB(w, r, project, rest) {
		return
	}
	switch {
	case len(rest) == 0:
		writeJSONStatus(w, 200, &compute.Project{Name: project, CommonInstanceMetadata: f.projectMeta[project],
			DefaultServiceAccount: "123-compute@developer.gserviceaccount.com"})
	case len(rest) >= 2 && rest[0] == "global" && rest[1] == "images":
		f.handleImages(w, project, rest[2:], r.URL.Query().Get("pageToken"))
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "instances":
		items := map[string]compute.InstancesScopedList{}
		for key, in := range f.instances {
			if strings.HasPrefix(key, project+"/") {
				z := "zones/" + lastSegment(in.Zone)
				l := items[z]
				l.Instances = append(l.Instances, in)
				items[z] = l
			}
		}
		writeJSONStatus(w, 200, &compute.InstanceAggregatedList{Items: items})
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "forwardingRules":
		items := map[string]compute.ForwardingRulesScopedList{}
		for _, fr := range f.forwardingRules[project] {
			scope := "global"
			if fr.Region != "" {
				scope = "regions/" + lastSegment(fr.Region)
			}
			l := items[scope]
			l.ForwardingRules = append(l.ForwardingRules, fr)
			items[scope] = l
		}
		items["regions/asia-east2"] = compute.ForwardingRulesScopedList{Warning: &compute.ForwardingRulesScopedListWarning{Code: "NO_RESULTS_ON_PAGE"}}
		writeJSONStatus(w, 200, &compute.ForwardingRuleAggregatedList{Items: items})
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "addresses":
		items := map[string]compute.AddressesScopedList{}
		for key, a := range f.addresses {
			p, region, _ := strings.Cut(key, "/")
			region, _, _ = strings.Cut(region, "/")
			if p != project {
				continue
			}
			scope := "regions/" + region
			if region == "global" {
				scope = "global"
			}
			l := items[scope]
			l.Addresses = append(l.Addresses, f.addressOut(key, a))
			items[scope] = l
		}
		writeJSONStatus(w, 200, &compute.AddressAggregatedList{Items: items})
	case len(rest) >= 2 && rest[0] == "global" && rest[1] == "firewalls":
		f.handleFirewalls(w, r, project, rest[2:])
	case len(rest) >= 3 && rest[0] == "global" && rest[1] == "operations":
		op := f.ops[rest[2]]
		if op == nil {
			notFound(w, "operations/"+rest[2])
			return
		}
		op.Status = "DONE"
		delete(f.busy, op.Name)
		writeJSONStatus(w, 200, op)
	case len(rest) == 2 && rest[0] == "global" && rest[1] == "networks":
		var keys []string
		for k := range f.networks {
			if strings.HasPrefix(k, project+"/") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var items []*compute.Network
		for _, k := range keys {
			items = append(items, f.networks[k])
		}
		writeJSONStatus(w, 200, &compute.NetworkList{Items: items})
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "subnetworks":
		items := map[string]compute.SubnetworksScopedList{}
		for key, list := range f.subnets {
			if p, region, ok := strings.Cut(key, "/"); ok && p == project {
				items["regions/"+region] = compute.SubnetworksScopedList{Subnetworks: list}
			}
		}
		writeJSONStatus(w, 200, &compute.SubnetworkAggregatedList{Items: items})
	case len(rest) == 3 && rest[0] == "global" && rest[1] == "networks":
		if n := f.networks[project+"/"+rest[2]]; n != nil {
			writeJSONStatus(w, 200, n)
			return
		}
		notFound(w, "networks/"+rest[2])
	case len(rest) == 3 && rest[0] == "zones" && rest[2] == "operations":
		// The latest first, as orderBy=creationTimestamp desc asks.
		var items []*compute.Operation
		for _, op := range f.ops {
			items = append(items, op)
		}
		seq := func(op *compute.Operation) int { n, _ := strconv.Atoi(strings.TrimPrefix(op.Name, "op-")); return n }
		sort.Slice(items, func(i, j int) bool { return seq(items[i]) > seq(items[j]) })
		writeJSONStatus(w, 200, &compute.OperationList{Items: items})
	case len(rest) >= 4 && rest[0] == "zones" && rest[2] == "operations" || len(rest) >= 4 && rest[0] == "regions" && rest[2] == "operations":
		op := f.ops[rest[3]]
		if op == nil {
			notFound(w, "operations/"+rest[3])
			return
		}
		f.finishLate(op.Name)
		op.Status = "DONE"
		writeJSONStatus(w, 200, op)
	case len(rest) == 1 && rest[0] == "zones":
		writeJSONStatus(w, 200, &compute.ZoneList{Items: f.zones})
	case len(rest) == 1 && rest[0] == "regions":
		writeJSONStatus(w, 200, &compute.RegionList{Items: f.regions})
	case len(rest) == 3 && rest[0] == "zones" && rest[2] == "machineTypes":
		var names []string
		for k := range f.machineTypes {
			if z, n, ok := strings.Cut(k, "/"); ok && z == rest[1] {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		var items []*compute.MachineType
		for _, n := range names {
			cores, mem := fakeMachineShape(n)
			mt := &compute.MachineType{Name: n, GuestCpus: int64(cores), MemoryMb: int64(mem), Architecture: f.machineArch[n],
				IsSharedCpu: n == "e2-micro" || n == "e2-small" || n == "e2-medium"}
			if st := f.machineDeprecated[n]; st != "" {
				mt.Deprecated = &compute.DeprecationStatus{State: st}
			}
			items = append(items, mt)
		}
		writeJSONStatus(w, 200, &compute.MachineTypeList{Items: items})
	case len(rest) == 4 && rest[0] == "zones" && rest[2] == "machineTypes":
		if f.machineTypes[rest[1]+"/"+rest[3]] {
			cores, mem := fakeMachineShape(rest[3])
			writeJSONStatus(w, 200, &compute.MachineType{Name: rest[3], GuestCpus: int64(cores), MemoryMb: int64(mem), Architecture: f.machineArch[rest[3]]})
			return
		}
		notFound(w, "machineTypes/"+rest[3])
	case len(rest) >= 3 && (rest[0] == "zones" || rest[0] == "regions") && rest[2] == "disks":
		f.handleDisks(w, r, project, rest[1], rest[3:])
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "disks":
		f.handleAggregatedDisks(w, project)
	case len(rest) >= 2 && rest[0] == "global" && rest[1] == "snapshots":
		f.handleSnapshots(w, r, project, rest[2:])
	case len(rest) >= 3 && rest[0] == "regions" && rest[2] == "resourcePolicies":
		f.handlePolicies(w, r, project, rest[1], rest[3:])
	case len(rest) == 2 && rest[0] == "aggregated" && rest[1] == "resourcePolicies":
		f.handleAggregatedPolicies(w, project)
	case len(rest) == 2 && rest[0] == "global" && rest[1] == "snapshotSettings":
		if f.storagePolicy == "" {
			apiError(w, fakeErr{403, "forbidden", "Required 'compute.snapshotSettings.get' permission"})
			return
		}
		writeJSONStatus(w, 200, &compute.SnapshotSettings{StorageLocation: &compute.SnapshotSettingsStorageLocationSettings{Policy: f.storagePolicy}})
	case len(rest) >= 3 && rest[0] == "zones" && rest[2] == "instances":
		f.handleInstances(w, r, project, rest[1], rest[3:])
	case len(rest) >= 3 && rest[0] == "regions" && rest[2] == "addresses":
		f.handleAddresses(w, r, project, rest[1], rest[3:])
	case len(rest) >= 2 && rest[0] == "global" && rest[1] == "addresses":
		f.handleAddresses(w, r, project, "global", rest[2:])
	case len(rest) >= 3 && rest[0] == "regions" && rest[2] == "subnetworks":
		list := f.subnets[project+"/"+rest[1]]
		if len(rest) == 4 {
			for _, s := range list {
				if s.Name == rest[3] {
					writeJSONStatus(w, 200, s)
					return
				}
			}
			notFound(w, "subnetworks/"+rest[3])
			return
		}
		writeJSONStatus(w, 200, &compute.SubnetworkList{Items: list})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeCompute) handleImages(w http.ResponseWriter, project string, rest []string, pageToken string) {
	list := f.images[project]
	switch {
	case len(rest) == 0:
		// Two pages, to exercise paging.
		half := (len(list) + 1) / 2
		if pageToken == "p2" {
			writeJSONStatus(w, 200, &compute.ImageList{Items: list[half:]})
			return
		}
		next := ""
		if half < len(list) {
			next = "p2"
		}
		writeJSONStatus(w, 200, &compute.ImageList{Items: list[:half], NextPageToken: next})
	case len(rest) == 1:
		for _, im := range list {
			if im.Name == rest[0] {
				writeJSONStatus(w, 200, im)
				return
			}
		}
		notFound(w, "images/"+rest[0])
	case len(rest) == 2 && rest[0] == "family":
		for _, im := range list {
			if strings.HasPrefix(im.Name, rest[1]) {
				writeJSONStatus(w, 200, im)
				return
			}
		}
		notFound(w, "images/family/"+rest[1])
	default:
		notFound(w, strings.Join(rest, "/"))
	}
}

func (f *fakeCompute) handleInstances(w http.ResponseWriter, r *http.Request, project, zone string, rest []string) {
	region := regionOf(zone)
	if len(rest) == 0 {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var in compute.Instance
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		key := project + "/" + zone + "/" + in.Name
		if f.instances[key] != nil {
			apiError(w, fakeErr{409, "alreadyExists", "The resource 'instances/" + in.Name + "' already exists"})
			return
		}
		mt := lastSegment(in.MachineType)
		if !f.hasMachineType(zone, mt) {
			apiError(w, fakeErr{400, "invalid", "Invalid value for field 'resource.machineType': Machine type with name '" + mt + "' does not exist in zone '" + zone + "'."})
			return
		}
		op := f.op("insert", apiBase+"projects/"+project+"/zones/"+zone+"/instances/"+in.Name)
		if op.Error != nil {
			writeJSONStatus(w, 200, op)
			return
		}
		nic := in.NetworkInterfaces[0]
		if nic.NetworkIP != "" && f.internalInUse(project, nic.NetworkIP, "") {
			op.Error = &compute.OperationError{Errors: []*compute.OperationErrorErrors{{Code: "IP_IN_USE_BY_ANOTHER_RESOURCE", Message: "IP '" + nic.NetworkIP + "' is already being used by another resource."}}}
			writeJSONStatus(w, 200, op)
			return
		}
		in.Id = uint64(5000 + f.next())
		in.Status = statusRunning
		in.Fingerprint = "fp-1"
		in.Zone = apiBase + "projects/" + project + "/zones/" + zone
		in.SelfLink = in.Zone + "/instances/" + in.Name
		in.MachineType = in.Zone + "/machineTypes/" + mt
		in.CreationTimestamp = time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
		nic.Network = apiBase + "projects/" + project + "/" + nic.Network
		if nic.Subnetwork == "" {
			nic.Subnetwork = "regions/" + region + "/subnetworks/default"
		}
		nic.Subnetwork = apiBase + "projects/" + project + "/" + nic.Subnetwork
		if nic.NetworkIP == "" {
			nic.NetworkIP = fmt.Sprintf("10.128.0.%d", f.next())
		}
		for _, ac := range nic.AccessConfigs {
			if ac.NatIP == "" {
				ac.NatIP = fmt.Sprintf("34.1.0.%d", f.next())
			}
		}
		for _, d := range in.Disks {
			p := d.InitializeParams
			if d.Boot {
				// Compute Engine copies the licenses and guest OS features
				// of the image onto the boot disk.
				if strings.Contains(p.SourceImage, "projects/windows-cloud/") {
					d.Licenses = []string{apiBase + "projects/windows-cloud/global/licenses/windows-server-2025-dc"}
				}
				for _, im := range f.images[strings.Split(strings.TrimPrefix(p.SourceImage, "projects/"), "/")[0]] {
					if strings.HasSuffix(p.SourceImage, "/"+im.Name) {
						d.GuestOsFeatures = im.GuestOsFeatures
					}
				}
			}
			d.Source = in.Zone + "/disks/" + p.DiskName
			d.DiskSizeGb = p.DiskSizeGb
			f.disks[project+"/"+zone+"/"+p.DiskName] = &compute.Disk{Name: p.DiskName, SizeGb: p.DiskSizeGb, SourceImage: p.SourceImage,
				Type: apiBase + "projects/" + project + "/" + p.DiskType}
			d.InitializeParams = nil
		}
		if in.Tags != nil {
			sort.Strings(in.Tags.Items)
		}
		if s := f.stuck["insert"]; s != "" {
			in.Status = s
		}
		f.instances[key] = &in
		writeJSONStatus(w, 200, op)
		return
	}
	key := project + "/" + zone + "/" + rest[0]
	in := f.instances[key]
	if in == nil {
		for _, cand := range f.instances {
			if strconv.FormatUint(cand.Id, 10) == rest[0] && lastSegment(cand.Zone) == zone {
				in = cand
			}
		}
	}
	if in == nil {
		notFound(w, "projects/"+project+"/zones/"+zone+"/instances/"+rest[0])
		return
	}
	if in.Tags == nil {
		in.Tags = &compute.Tags{}
	}
	if in.Tags.Fingerprint == "" {
		in.Tags.Fingerprint = "tags-1"
	}
	if len(rest) == 1 {
		switch r.Method {
		case http.MethodGet:
			writeJSONStatus(w, 200, in)
		case http.MethodDelete:
			op := f.op("delete", in.SelfLink)
			if op.Error == nil {
				delete(f.instances, project+"/"+zone+"/"+in.Name)
				for _, d := range in.Disks {
					if d.AutoDelete {
						delete(f.disks, project+"/"+zone+"/"+lastSegment(d.Source))
					}
				}
			}
			writeJSONStatus(w, 200, op)
		case http.MethodPut:
			var body compute.Instance
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				apiError(w, fakeErr{400, "invalid", err.Error()})
				return
			}
			f.updates = append(f.updates, r.URL.RawQuery)
			if f.staleFingerprints > 0 {
				f.staleFingerprints--
				in.Fingerprint += "x"
			}
			if body.Fingerprint != in.Fingerprint {
				apiError(w, fakeErr{400, "invalid", "Fingerprint mismatch, some instance properties may have changed. Please retry."})
				return
			}
			if a := r.URL.Query().Get("mostDisruptiveAllowedAction"); a == "NO_EFFECT" {
				apiError(w, fakeErr{400, "invalid", "Invalid value for field 'mostDisruptiveAllowedAction': 'NO_EFFECT'. 'canIpForward' changed. Insufficient allowed action to perform the update. Required action: REFRESH."})
				return
			}
			in.CanIpForward = body.CanIpForward
			in.Fingerprint = fmt.Sprintf("fp-%d", f.next())
			writeJSONStatus(w, 200, f.op("update", in.SelfLink))
		default:
			http.NotFound(w, r)
		}
		return
	}
	action := rest[1]
	switch action {
	case "setMetadata", "serialPort":
		if hook, ok := f.late[action]; ok {
			delete(f.late, action)
			before := in.Metadata
			rec := httptest.NewRecorder()
			f.handleAgent(rec, r, in, action)
			after := in.Metadata
			in.Metadata = before
			var op compute.Operation
			_ = json.Unmarshal(rec.Body.Bytes(), &op)
			f.effects = append(f.effects, &lateEffect{op: op.Name, left: lateAfter, apply: func() { in.Metadata = after }})
			copyRecorded(w, rec)
			if hook != nil {
				hook()
			}
			return
		}
		f.handleAgent(w, r, in, action)
	case "getEffectiveFirewalls":
		f.handleEffectiveFirewalls(w, r, project, in)
	case "updateShieldedInstanceConfig":
		// Compute Engine changes them on a stopped instance only, and
		// switches integrity monitoring off with the vTPM.
		raw, _ := io.ReadAll(r.Body)
		f.shieldedBodies = append(f.shieldedBodies, string(raw))
		var body compute.ShieldedInstanceConfig
		if err := json.Unmarshal(raw, &body); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		if !stopped(in.Status) {
			apiError(w, fakeErr{400, "resourceNotReady", "The instance must be stopped to update its Shielded VM config."})
			return
		}
		op := f.op("updateShieldedInstanceConfig", in.SelfLink)
		if op.Error == nil {
			in.ShieldedInstanceConfig = &compute.ShieldedInstanceConfig{EnableSecureBoot: body.EnableSecureBoot, EnableVtpm: body.EnableVtpm,
				EnableIntegrityMonitoring: body.EnableIntegrityMonitoring && body.EnableVtpm}
		}
		writeJSONStatus(w, 200, op)
	case "setShieldedInstanceIntegrityPolicy":
		var body compute.ShieldedInstanceIntegrityPolicy
		_ = json.NewDecoder(r.Body).Decode(&body)
		if in.Status != statusRunning {
			apiError(w, fakeErr{400, "resourceNotReady", "The resource '" + in.SelfLink + "' is not ready"})
			return
		}
		if !body.UpdateAutoLearnPolicy {
			apiError(w, fakeErr{400, "invalid", "updateAutoLearnPolicy must be true"})
			return
		}
		f.learnt = append(f.learnt, fmt.Sprintf("%s@%d", in.Name, f.consoleLocked(in, "1").reads))
		writeJSONStatus(w, 200, f.op("setShieldedInstanceIntegrityPolicy", in.SelfLink))
	case "attachDisk", "detachDisk", "setDiskAutoDelete":
		f.handleAttachment(w, r, project, zone, in, action)
	case "setDeletionProtection":
		op := f.op("setDeletionProtection", in.SelfLink)
		if op.Error == nil {
			in.DeletionProtection = r.URL.Query().Get("deletionProtection") == "true"
		}
		writeJSONStatus(w, 200, op)
	case "setTags":
		var body compute.Tags
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.staleTags > 0 {
			f.staleTags--
			in.Tags.Items = append(in.Tags.Items, "other")
			sort.Strings(in.Tags.Items)
			in.Tags.Fingerprint = fmt.Sprintf("tags-%d", f.next())
		}
		if body.Fingerprint != in.Tags.Fingerprint {
			apiError(w, fakeErr{412, "conditionNotMet", "Tags fingerprint either invalid or resource tags have changed"})
			return
		}
		items := append([]string(nil), body.Items...)
		sort.Strings(items)
		in.Tags = &compute.Tags{Items: items, Fingerprint: fmt.Sprintf("tags-%d", f.next())}
		writeJSONStatus(w, 200, f.op("setTags", in.SelfLink))
	case "stop":
		op := f.op("stop", in.SelfLink)
		if op.Error == nil {
			in.Status = statusTerminated
			if s := f.stuck["stop"]; s != "" {
				in.Status = s
			}
			for _, ac := range in.NetworkInterfaces[0].AccessConfigs {
				if !f.staticExternal(project, ac.NatIP) {
					ac.NatIP = ""
				}
			}
		}
		writeJSONStatus(w, 200, op)
	case "start":
		op := f.op("start", in.SelfLink)
		if op.Error == nil {
			in.Status = statusRunning
			for _, ac := range in.NetworkInterfaces[0].AccessConfigs {
				if ac.NatIP == "" {
					ac.NatIP = fmt.Sprintf("34.9.0.%d", f.next())
				}
			}
		}
		writeJSONStatus(w, 200, op)
	case "reset":
		if in.Status != statusRunning {
			apiError(w, fakeErr{400, "resourceNotReady", "The resource '" + in.SelfLink + "' is not ready"})
			return
		}
		writeJSONStatus(w, 200, f.op("reset", in.SelfLink))
	case "deleteAccessConfig", "addAccessConfig", "updateNetworkInterface":
		f.handleNIC(w, r, project, zone, in, action)
	case "setMachineType":
		var body compute.InstancesSetMachineTypeRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		mt := lastSegment(body.MachineType)
		if !f.hasMachineType(zone, mt) {
			apiError(w, fakeErr{400, "invalid", "Machine type with name '" + mt + "' does not exist in zone '" + zone + "'."})
			return
		}
		op := f.op("setMachineType", in.SelfLink)
		if in.Status == statusRunning {
			op.Error = &compute.OperationError{Errors: []*compute.OperationErrorErrors{{Code: "UNSUPPORTED_OPERATION", Message: "Instance is starting or running."}}}
		} else if op.Error == nil {
			in.MachineType = apiBase + "projects/" + project + "/zones/" + zone + "/machineTypes/" + mt
		}
		writeJSONStatus(w, 200, op)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeCompute) handleAddresses(w http.ResponseWriter, r *http.Request, project, region string, rest []string) {
	prefix := project + "/" + region + "/"
	if len(rest) == 0 {
		switch r.Method {
		case http.MethodGet:
			var items []*compute.Address
			var keys []string
			for k := range f.addresses {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				items = append(items, f.addressOut(k, f.addresses[k]))
			}
			writeJSONStatus(w, 200, &compute.AddressList{Items: items})
		case http.MethodPost:
			var a compute.Address
			if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
				apiError(w, fakeErr{400, "invalid", err.Error()})
				return
			}
			if f.addresses[prefix+a.Name] != nil {
				apiError(w, fakeErr{409, "alreadyExists", "The resource 'addresses/" + a.Name + "' already exists"})
				return
			}
			op := f.op("insertAddress", apiBase+"projects/"+project+"/regions/"+region+"/addresses/"+a.Name)
			if op.Error == nil {
				if a.Address == "" {
					if addressType(&a) == addrInternal {
						a.Address = fmt.Sprintf("10.128.1.%d", f.next())
					} else {
						a.Address = fmt.Sprintf("198.51.100.%d", f.next())
					}
				}
				if a.Subnetwork != "" && !strings.HasPrefix(a.Subnetwork, "https://") {
					a.Subnetwork = apiBase + strings.TrimPrefix(a.Subnetwork, "/")
				}
				f.addresses[prefix+a.Name] = &a
			}
			writeJSONStatus(w, 200, op)
		default:
			http.NotFound(w, r)
		}
		return
	}
	a := f.addresses[prefix+rest[0]]
	if a == nil {
		notFound(w, "addresses/"+rest[0])
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSONStatus(w, 200, f.addressOut(prefix+rest[0], a))
	case http.MethodDelete:
		// polyctl deletes only the addresses nothing uses (see address.go):
		// the documentation does not say that Compute Engine refuses the
		// others, so a delete of one in use fails the test.
		if out := f.addressOut(prefix+rest[0], a); out.Status == addrInUse {
			f.t.Errorf("DELETE of address %s, which %s uses", rest[0], strings.Join(out.Users, ", "))
		}
		delete(f.addresses, prefix+rest[0])
		writeJSONStatus(w, 200, f.op("deleteAddress", apiBase+"projects/"+project+"/regions/"+region+"/addresses/"+rest[0]))
	default:
		http.NotFound(w, r)
	}
}

// ------------------------------------------------------------ harness

// fakeClock advances instantly.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }
func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.now = c.now.Add(d)
	return nil
}

type gcpHarness struct {
	t      *testing.T
	rt     *app.Runtime
	gce    *fakeCompute
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	dir    string
}

// serviceAccountJSON is a throwaway key whose token_uri is the fake.
func serviceAccountJSON(t *testing.T, tokenURL string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	b, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "proj", "private_key": string(pemKey),
		"client_email": "sa@proj.iam.gserviceaccount.com", "client_id": "1234", "token_uri": tokenURL})
	return string(b)
}

// newGCPHarness is a runtime with the gcp profile "lab" (project proj) on
// the fake Compute Engine, a fake clock and defaults.gcp.
func newGCPHarness(t *testing.T, flags app.Flags, defaults map[string]any) *gcpHarness {
	t.Helper()
	t.Setenv(app.EnvNonInteractive, "")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	f := newFakeCompute(t)
	old := extraOptions
	extraOptions = f.options()
	clk := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	oldClock, oldDial := instanceClock, dialTCP
	instanceClock = clk
	t.Cleanup(func() { extraOptions, instanceClock, dialTCP = old, oldClock, oldDial })

	dir := inventorytest.TempDir(t)
	t.Setenv(config.EnvConfigDir, dir)
	t.Setenv("POLYCTL_CREDENTIAL_STORE", "file")
	t.Setenv("POLYCTL_INVENTORY_DB", "")
	t.Setenv("POLYCTL_OUTPUT", "")
	cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.CredentialStore = "file"
	cfg.Profiles = map[string]*config.Profile{"lab": {Platforms: map[platform.ID]*config.Account{
		platform.GCP: {Metadata: map[string]string{"method": methodServiceAccount, "project": "proj", "client_email": "sa@proj.iam.gserviceaccount.com"}},
	}}}
	if defaults != nil {
		cfg.Defaults = config.Defaults{string(platform.GCP): defaults}
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := creds.NewFile(dir).Set(creds.Key("lab", string(platform.GCP)), map[string]string{"service_account_json": serviceAccountJSON(t, f.srv.URL+"/token")}); err != nil {
		t.Fatal(err)
	}
	flags.ConfigDir = dir
	if flags.Output == "" {
		flags.Output = "json"
	}
	if !flags.NonInteractiveSet {
		flags.NonInteractive, flags.NonInteractiveSet = true, true
	}
	h := &gcpHarness{t: t, gce: f, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, dir: dir}
	// The notes about skipped projects go to the harness, and every test
	// starts as a new run that has told nothing yet.
	oldNotef := notef
	notef = func(format string, args ...any) { fmt.Fprintf(h.stderr, format+"\n", args...) }
	resetOffNotes()
	t.Cleanup(func() { notef = oldNotef })
	h.rt = app.New(flags, strings.NewReader(""), h.stdout, h.stderr)
	if err := h.rt.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// The cleanup closes this runtime, not the one h.rt names at the end.
	rt := h.rt
	t.Cleanup(func() { _ = rt.Close() })
	return h
}

// addProfile adds a second gcp account "prod" on project other.
func (h *gcpHarness) addProfile() {
	h.t.Helper()
	cfg, err := config.Load(filepath.Join(h.dir, "config.yaml"))
	if err != nil {
		h.t.Fatal(err)
	}
	cfg.Profiles["prod"] = &config.Profile{Platforms: map[platform.ID]*config.Account{
		platform.GCP: {Metadata: map[string]string{"method": methodServiceAccount, "project": "other", "client_email": "sa@other.iam.gserviceaccount.com"}},
	}}
	if err := cfg.Save(); err != nil {
		h.t.Fatal(err)
	}
	if err := creds.NewFile(h.dir).Set(creds.Key("prod", string(platform.GCP)), map[string]string{"service_account_json": serviceAccountJSON(h.t, h.gce.srv.URL+"/token")}); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.rt.ReloadConfig(); err != nil {
		h.t.Fatal(err)
	}
}

// run runs `polyctl gcp <args>`; --yes, a root flag, sets Flags.Yes for
// this run.
func (h *gcpHarness) run(args ...string) error {
	h.t.Helper()
	return h.runContext(context.Background(), args...)
}

// runContext is run under ctx: a test cancels it for a Ctrl-C.
func (h *gcpHarness) runContext(ctx context.Context, args ...string) error {
	h.t.Helper()
	h.rt.Flags.Yes = false
	var kept []string
	for _, a := range args {
		if a == "--yes" || a == "-y" {
			h.rt.Flags.Yes = true
			continue
		}
		kept = append(kept, a)
	}
	args = kept
	h.stdout.Reset()
	h.stderr.Reset()
	h.gce.mu.Lock()
	h.gce.calls = nil
	h.gce.mu.Unlock()
	cmd := Command(h.rt)
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	return cmd.ExecuteContext(ctx)
}

func (h *gcpHarness) jsonOut(v any) {
	h.t.Helper()
	if err := json.Unmarshal(h.stdout.Bytes(), v); err != nil {
		h.t.Fatalf("stdout is not JSON: %v\n%s", err, h.stdout.String())
	}
}

func (h *gcpHarness) report() platform.Report {
	h.t.Helper()
	var rep platform.Report
	h.jsonOut(&rep)
	return rep
}

// rows renders the changes of a report as "resource action detail" lines.
func rows(rep platform.Report) []string {
	var out []string
	for _, c := range rep.Changes {
		out = append(out, strings.TrimSpace(c.Resource+" "+string(c.Action)+" "+c.Detail))
	}
	return out
}

// scriptedPicker answers the arrow-key questions of the interactive flow.
type scriptedPicker struct {
	t       *testing.T
	answers []string
	titles  []string
}

func (p *scriptedPicker) next(title string) (string, error) {
	p.titles = append(p.titles, title)
	if len(p.answers) == 0 {
		p.t.Errorf("unexpected question %q", title)
		return "", prompt.ErrAborted
	}
	v := p.answers[0]
	p.answers = p.answers[1:]
	return v, nil
}
func (p *scriptedPicker) Select(title string, _ []prompt.Option, _ string) (string, error) {
	return p.next(title)
}
func (p *scriptedPicker) MultiSelect(title string, _ []prompt.Option) ([]string, error) {
	v, err := p.next(title)
	return []string{v}, err
}
func (p *scriptedPicker) Confirm(title string, _ bool) (bool, error) {
	v, err := p.next(title)
	return v == "yes", err
}
func (p *scriptedPicker) Input(title, _ string, _ func(string) error) (string, error) {
	return p.next(title)
}

// hasMachineType reports whether a zone takes a machine type: one it
// lists, or an E2 custom type where it lists E2 types.
func (f *fakeCompute) hasMachineType(zone, mt string) bool {
	if f.machineTypes[zone+"/"+mt] {
		return true
	}
	var c, m int
	if n, _ := fmt.Sscanf(mt, "e2-custom-%d-%d", &c, &m); n == 2 {
		return f.machineTypes[zone+"/"+e2ProbeType] && e2CustomFits(c, m)
	}
	return false
}

// fakeMachineShape is the vCPUs and MiB of a machine type the fake
// lists: an E2 preset's shape, else 2 vCPUs and 2 GiB.
func fakeMachineShape(mt string) (int, int) {
	for _, p := range e2Presets {
		if p.Name == mt {
			return p.Cores, p.MemMiB
		}
	}
	return 2, 2048
}

// lagged is an address an interface gave up that still reads IN_USE by
// the instance, for left more reads.
type lagged struct {
	users []string
	left  int
}

// nicIPs are the IPs an interface uses: internal and external, IPv4 and
// IPv6.
func nicIPs(ni *compute.NetworkInterface) []string {
	out := []string{ni.NetworkIP, ni.Ipv6Address}
	for _, ac := range append(slices.Clone(ni.AccessConfigs), ni.Ipv6AccessConfigs...) {
		out = append(out, ac.NatIP, ac.ExternalIpv6)
	}
	return slices.DeleteFunc(out, func(ip string) bool { return ip == "" })
}

// lag keeps the static addresses of the IPs an interface used before a
// change, and does not any more, IN_USE for unassignLag reads.
func (f *fakeCompute) lag(project string, in *compute.Instance, before []string, ni *compute.NetworkInterface) {
	if f.unassignLag == 0 {
		return
	}
	now := nicIPs(ni)
	for key, a := range f.addresses {
		if !strings.HasPrefix(key, project+"/") {
			continue
		}
		had := slices.ContainsFunc(before, func(ip string) bool { return sameIP(ip, a.Address) })
		has := slices.ContainsFunc(now, func(ip string) bool { return sameIP(ip, a.Address) })
		if had && !has {
			f.lagging[key] = &lagged{users: []string{in.SelfLink}, left: f.unassignLag}
		}
	}
}

// subnetOf returns the subnetwork of an interface, nil when the fake has
// none of that name.
func (f *fakeCompute) subnetOf(project string, ni *compute.NetworkInterface) *compute.Subnetwork {
	for _, sn := range f.subnets[project+"/"+subnetRegion(ni.Subnetwork)] {
		if sn.Name == lastSegment(ni.Subnetwork) {
			return sn
		}
	}
	return nil
}

// handleNIC answers the changes of a network interface, as Compute Engine
// does: deleteAccessConfig and addAccessConfig (the external IPv4; at most
// one, a static IP of the region that nothing uses, with its tier) and
// updateNetworkInterface (the stack type, with the fingerprint of the
// interface: 400 without it, 412 when it is out of date). Each change
// gives the interface a new fingerprint.
func (f *fakeCompute) handleNIC(w http.ResponseWriter, r *http.Request, project, zone string, in *compute.Instance, action string) {
	q := r.URL.Query()
	nic := q.Get("networkInterface")
	ni := interfaceOf(in, nic)
	if ni == nil {
		apiError(w, fakeErr{400, "invalid", "Invalid value for field 'networkInterface': '" + nic + "'."})
		return
	}
	before := nicIPs(ni)
	refresh := func() { ni.Fingerprint = fmt.Sprintf("nic-fp-%d", f.next()) }
	switch action {
	case "deleteAccessConfig":
		name := q.Get("accessConfig")
		i := slices.IndexFunc(ni.AccessConfigs, func(ac *compute.AccessConfig) bool { return ac.Name == name })
		if i < 0 {
			apiError(w, fakeErr{400, "invalid", "Invalid value for field 'accessConfig': '" + name + "'. The access config does not exist."})
			return
		}
		op := f.op(action, in.SelfLink)
		if op.Error == nil {
			ni.AccessConfigs = slices.Delete(ni.AccessConfigs, i, i+1)
			refresh()
			f.lag(project, in, before, ni)
		}
		writeJSONStatus(w, 200, op)
	case "addAccessConfig":
		var ac compute.AccessConfig
		if err := json.NewDecoder(r.Body).Decode(&ac); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		if natConfig(ni) != nil {
			apiError(w, fakeErr{400, "invalid", "At most one access config currently supported."})
			return
		}
		tier := cmp.Or(ac.NetworkTier, "PREMIUM")
		if ac.NatIP != "" {
			var a *compute.Address
			for key, cand := range f.addresses {
				if strings.HasPrefix(key, project+"/"+regionOf(zone)+"/") && sameIP(cand.Address, ac.NatIP) && addressType(cand) == addrExternal {
					st := *cand
					f.addressStatus(project, &st)
					a = &st
				}
			}
			switch {
			case a == nil:
				apiError(w, fakeErr{400, "invalid", "Invalid value for field 'resource.natIP': '" + ac.NatIP + "'. The IP is not a static address of region " + regionOf(zone) + "."})
				return
			case a.Status != addrReserved:
				apiError(w, fakeErr{400, "invalid", "IP address '" + ac.NatIP + "' is already being used by another resource."})
				return
			case cmp.Or(a.NetworkTier, "PREMIUM") != tier:
				apiError(w, fakeErr{400, "invalid", "Invalid value for field 'resource.networkTier': '" + tier + "'. It must match the network tier of the address."})
				return
			}
		}
		op := f.op(action, in.SelfLink)
		if op.Error == nil {
			out := &compute.AccessConfig{Type: cmp.Or(ac.Type, "ONE_TO_ONE_NAT"), Name: ac.Name, NatIP: ac.NatIP, NetworkTier: tier}
			if out.NatIP == "" && in.Status == statusRunning {
				out.NatIP = fmt.Sprintf("34.9.0.%d", f.next())
			}
			ni.AccessConfigs = append(ni.AccessConfigs, out)
			refresh()
		}
		writeJSONStatus(w, 200, op)
	case "updateNetworkInterface":
		var body compute.NetworkInterface
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			apiError(w, fakeErr{400, "invalid", err.Error()})
			return
		}
		if f.staleNICs > 0 {
			f.staleNICs--
			refresh()
		}
		switch {
		case body.Fingerprint == "":
			apiError(w, fakeErr{400, "invalid", "Required field 'fingerprint' not specified"})
			return
		case body.Fingerprint != ni.Fingerprint:
			apiError(w, fakeErr{412, "conditionNotMet", "Fingerprint of the network interface does not match. Please retry."})
			return
		case body.StackType != "" && stackTypeOf(ni) == stackIPv6Only:
			apiError(w, fakeErr{400, "invalid", "The stack type of an IPV6_ONLY network interface cannot be changed."})
			return
		}
		sn := f.subnetOf(project, ni)
		if body.StackType == stackIPv4IPv6 && (sn == nil || sn.StackType != stackIPv4IPv6) {
			apiError(w, fakeErr{400, "invalid", "Invalid value for field 'resource.stackType': 'IPV4_IPV6'. The subnetwork is not dual-stack."})
			return
		}
		op := f.op(action, in.SelfLink)
		if op.Error == nil && body.StackType != "" && body.StackType != stackTypeOf(ni) {
			switch body.StackType {
			case stackIPv4Only:
				ni.Ipv6AccessConfigs, ni.Ipv6Address, ni.Ipv6AccessType, ni.InternalIpv6PrefixLength = nil, "", "", 0
			case stackIPv4IPv6:
				if sn.Ipv6AccessType == "EXTERNAL" {
					ni.Ipv6AccessConfigs = []*compute.AccessConfig{{Name: "External IPv6", Type: "DIRECT_IPV6", NetworkTier: "PREMIUM",
						ExternalIpv6: fmt.Sprintf("2600:1900:4000:%x::", f.next()), ExternalIpv6PrefixLength: 96}}
				} else {
					ni.Ipv6Address, ni.InternalIpv6PrefixLength = fmt.Sprintf("fd20:0:0:%x::", f.next()), 96
				}
				ni.Ipv6AccessType = sn.Ipv6AccessType
			}
			ni.StackType = body.StackType
			refresh()
			f.lag(project, in, before, ni)
		}
		writeJSONStatus(w, 200, op)
	}
}
