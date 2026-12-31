package gcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/secrets"
)

// ------------------------------------------------------------ routing

// locatedInstance is an instance found for a command, with the client of
// the account that holds it. inst is read live.
type locatedInstance struct {
	c       *client
	profile string
	zone    string
	inst    *compute.Instance
}

func (l *locatedInstance) name() string     { return l.inst.Name }
func (l *locatedInstance) region() string   { return regionOf(l.zone) }
func (l *locatedInstance) resource() string { return "instance/" + l.inst.Name }

func (l *locatedInstance) target() platform.Target {
	return l.c.at(l.zone)
}

func (l *locatedInstance) label() string {
	return fmt.Sprintf("%s (%s)", l.inst.Name, l.target())
}

// gcpAccounts returns the GCP accounts selected by --profile.
func gcpAccounts(rt *app.Runtime) ([]config.AccountRef, error) {
	all, err := rt.Accounts()
	if err != nil {
		return nil, err
	}
	var out []config.AccountRef
	for _, a := range all {
		if a.Platform == platform.GCP {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		if _, err := rt.ProfileFor(platform.GCP); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: no GCP account selected", platform.ErrUnauthorized)
	}
	return out, nil
}

// openProfile opens the GCP client of a profile for a command: bound to
// the home project of the account, or, with --project, pinned to that
// one.
func openProfile(ctx context.Context, rt *app.Runtime, profile string) (*client, error) {
	c, err := openAccount(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	if pin := pinnedProject(rt); pin != "" {
		return c.pin(pin), nil
	}
	return c, nil
}

// openAccount opens the GCP client of a profile as the inventory sync
// uses it: bound to the home project, whatever --project says.
func openAccount(ctx context.Context, rt *app.Runtime, profile string) (*client, error) {
	c, _, err := rt.Open(ctx, profile, platform.GCP)
	if err != nil {
		return nil, err
	}
	gc, ok := c.(*client)
	if !ok {
		return nil, fmt.Errorf("unexpected client type %T for gcp", c)
	}
	if gc.progress == nil {
		gc.progress = rt.Progress()
	}
	return gc, nil
}

// instanceHit is an inventory row that matches the instance asked for.
// inst.Project is always set: rows stored without it are of the default
// project of the account.
type instanceHit struct {
	profile string
	inst    Instance
	// cached says the hit is a row of the inventory: its project is one
	// the syncs of the account cover.
	cached bool
}

// inventoryInstanceHits returns the cached instances (any status) that
// ref names: by id, else by name, or with byIP by an address it has.
// When none does (and always with --refresh), the instance sets of the
// accounts are synced once and the lookup repeated. A sync that fails is returned
// as syncErr: the instance may be in that account.
func inventoryInstanceHits(ctx context.Context, rt *app.Runtime, accounts []config.AccountRef, ref string, byIP bool) (hits []instanceHit, syncErr error, err error) {
	db, err := rt.DB()
	if err != nil {
		return nil, nil, err
	}
	lookup := func() ([]instanceHit, error) {
		var byID, other []instanceHit
		for _, a := range accounts {
			rows, err := db.List(ctx, inventory.Query{Platform: platform.GCP, Profile: a.Profile, Type: platform.ResInstance})
			if err != nil {
				return nil, err
			}
			def := homeProject(rt, a.Profile)
			for _, r := range rows {
				var in Instance
				if err := r.Decode(&in); err != nil {
					continue
				}
				if in.Project == "" {
					in.Project = def
				}
				// --project pins the instance: one of the same name in
				// another project is another machine.
				if !keepProject(rt, a.Profile, in.Project) {
					continue
				}
				h := instanceHit{profile: a.Profile, inst: in, cached: true}
				switch {
				case byIP:
					if in.hasIP(ref) {
						other = append(other, h)
					}
				case in.ID == ref:
					byID = append(byID, h)
				case in.Name == ref:
					other = append(other, h)
				}
			}
		}
		if len(byID) > 0 {
			return byID, nil
		}
		return other, nil
	}
	if !rt.Flags.Refresh {
		if hits, err = lookup(); err != nil || len(hits) > 0 || rt.Flags.Offline {
			return hits, nil, err
		}
	}
	// A miss syncs every account once: an instance created since the last
	// sync is not in a set that is still fresh. An account whose pinned
	// project is disabled has nothing to sync: that project is asked live
	// (liveInstanceHits).
	var stale []config.AccountRef
	for _, a := range accounts {
		if !pinDisabled(rt, a.Profile) {
			stale = append(stale, a)
		}
	}
	if len(stale) == 0 {
		return nil, nil, nil
	}
	rt.Infof("looking up instance %q: syncing the instances of %s...", ref, output.Count(len(stale), "account", "accounts"))
	for _, a := range stale {
		reps, err := rt.SyncAccount(ctx, a, []platform.ResourceType{platform.ResInstance})
		if err == nil {
			for _, r := range reps {
				if r.Err != nil {
					err = r.Err
					break
				}
			}
		}
		if err != nil {
			rt.Infof("warning: sync %s: %v", a.Label(), err)
			if syncErr == nil {
				syncErr = fmt.Errorf("sync %s: %w", a.Label(), err)
			}
		}
	}
	hits, err = lookup()
	return hits, syncErr, err
}

// resolveInstance finds the instance ref names without the user naming the
// account: the inventory of every selected GCP account is searched by id
// and by name (with allowIP, an IP address is looked up among the
// instances' addresses), in every status. --zone keeps
// only the matches in that zone (a name is unique only within a zone, so
// a match elsewhere is another machine), and finds an instance of that
// zone the inventory does not know yet; with no match in the zone it is
// not found (exit code 4), naming the zones that hold the name. --project
// keeps only the matches in that project, in the same way, and a project
// that is disabled, or that the syncs of its account do not cover, is
// asked live. Several matches (a
// name held in several zones, projects or accounts) are settled by
// chooseHit: the interactive flow asks which one, the non-interactive flow
// fails with exit code 5. The instance is then read live: the inventory may
// be stale.
func resolveInstance(ctx context.Context, rt *app.Runtime, ref, zone string, allowIP bool) (*locatedInstance, error) {
	if ref = strings.TrimSpace(ref); !allowIP || net.ParseIP(ref) == nil {
		return resolveInstanceBy(ctx, rt, ref, zone, false, "--zone <zone>")
	}
	return holderOf(ref, func() (*locatedInstance, error) {
		return resolveInstanceBy(ctx, rt, ref, zone, true, "--zone <zone>")
	})
}

// holderOf is the instance find finds for the address ip, once the instance
// read live still has it. The inventory may know the address of an instance
// that was deleted or gave it up since: the read corrects that row, so find
// then finds another instance, or syncs.
func holderOf(ip string, find func() (*locatedInstance, error)) (*locatedInstance, error) {
	for range 5 {
		l, err := find()
		if errors.Is(err, errStale) {
			continue
		}
		if err != nil || l == nil || l.c.instanceOf(l.inst).hasIP(ip) {
			return l, err
		}
	}
	return nil, fmt.Errorf("the local inventory names instances for %s that no longer have it: run `polyctl sync --platform gcp` and try again", ip)
}

// resolveInstanceBy is resolveInstance for a command whose flag for the
// zone of the instance is zoneFlag ("": it has none). byIP says that ref is
// an address, which the instance found may no longer have (holderOf).
func resolveInstanceBy(ctx context.Context, rt *app.Runtime, ref, zone string, byIP bool, zoneFlag string) (*locatedInstance, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, app.UsageErrf("the instance name, id or IP is empty")
	}
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	accounts, err := gcpAccounts(rt)
	if err != nil {
		return nil, err
	}
	hits, syncErr, err := inventoryInstanceHits(ctx, rt, accounts, ref, byIP)
	if err != nil {
		return nil, err
	}
	if len(hits) == 0 {
		// A pinned project that is disabled, or that the syncs do not
		// cover, is not in the inventory.
		live, err := liveInstanceHits(ctx, rt, accounts, ref, byIP)
		if err != nil {
			return nil, err
		}
		hits = live
	}
	// An explicit --zone pins the instance: names are unique only within
	// a zone, so a match in another zone is another machine.
	var elsewhere []string
	if zone != "" {
		var inZone []instanceHit
		for _, h := range hits {
			if h.inst.Zone == zone {
				inZone = append(inZone, h)
			} else if !slices.Contains(elsewhere, h.inst.Zone) {
				elsewhere = append(elsewhere, h.inst.Zone)
			}
		}
		hits = inZone
	}
	if len(hits) == 0 && zone != "" && !byIP {
		// Not cached yet: ask each project of each account in that zone.
		scopes, err := scopesOf(ctx, rt, accounts)
		if err != nil {
			return nil, err
		}
		var found []*locatedInstance
		m := misses{rt: rt, scopes: len(scopes)}
		for _, sc := range scopes {
			c, err := openScope(ctx, rt, sc)
			if err != nil {
				if err := m.add(sc, err); err != nil {
					return nil, err
				}
				continue
			}
			in, err := c.findInstance(ctx, zone, ref)
			if err != nil {
				if !c.pinned && isAPIDisabled(err) {
					c.noteOff(c.project, err)
					continue
				}
				if err := m.add(sc, err); err != nil {
					return nil, err
				}
				continue
			}
			if in != nil {
				found = append(found, &locatedInstance{c: c, profile: sc.profile, zone: zone, inst: in})
			}
		}
		flushScopes(scopes)
		if len(found) == 0 && m.first != nil {
			return nil, platform.Unanswered(fmt.Errorf("cannot tell where instance %q is in zone %s: %w", ref, zone, m.first))
		}
		if len(found) == 1 {
			storeInstance(ctx, rt, found[0].c, found[0].profile, found[0].inst)
			return found[0], nil
		}
		for _, f := range found {
			hits = append(hits, instanceHit{profile: f.profile, inst: f.c.instanceOf(f.inst)})
		}
	}
	what := "instance"
	if byIP {
		what = "instance with IP"
	}
	switch {
	case len(hits) == 0:
		if len(elsewhere) > 0 {
			sort.Strings(elsewhere)
			if len(elsewhere) == 1 {
				return nil, fmt.Errorf("%w: %s %q in zone %s (one is in zone %s; pass that --zone to use it)", platform.ErrNotFound, what, ref, zone, elsewhere[0])
			}
			return nil, fmt.Errorf("%w: %s %q in zone %s (it is in zones %s; pass one of them as --zone)", platform.ErrNotFound, what, ref, zone, strings.Join(elsewhere, ", "))
		}
		if syncErr != nil {
			return nil, platform.Unanswered(fmt.Errorf("cannot tell where %s %q is: %w", what, ref, syncErr))
		}
		if pin := pinnedProject(rt); pin != "" {
			return nil, fmt.Errorf("%w: %s %q in project %s of the selected GCP accounts", platform.ErrNotFound, what, ref, pin)
		}
		return nil, fmt.Errorf("%w: %s %q in the selected GCP accounts", platform.ErrNotFound, what, ref)
	case len(hits) > 1:
		h, err := chooseHit(rt, what, ref, hits, zoneFlag)
		if err != nil {
			return nil, err
		}
		hits = []instanceHit{h}
	}
	return openHit(ctx, rt, hits[0])
}

// errStale is a row of the inventory that turned out to be gone.
var errStale = errors.New("the local inventory was stale")

// openHit reads an instance that was looked up live, with the client of its
// account.
func openHit(ctx context.Context, rt *app.Runtime, h instanceHit) (*locatedInstance, error) {
	c, err := openScope(ctx, rt, scope{profile: h.profile, project: h.inst.Project})
	if err != nil {
		return nil, err
	}
	if h.cached {
		c.markHeld()
	}
	in, err := c.getInstance(ctx, h.inst.Zone, h.inst.Name)
	if absent(err) {
		dropInstance(ctx, rt, h.profile, h.inst.ID)
		return nil, fmt.Errorf("%w: instance %s in %s no longer exists (%w)", platform.ErrNotFound, h.inst.Name, c.at(h.inst.Zone), errStale)
	}
	if err != nil {
		return nil, err
	}
	storeInstance(ctx, rt, c, h.profile, in)
	return &locatedInstance{c: c, profile: h.profile, zone: h.inst.Zone, inst: in}, nil
}

// liveInstanceHits asks the pinned project of the accounts for the
// instance: every zone of it is listed once. It runs when the inventory
// knows no such instance: the project is disabled, the syncs do not cover
// it, or they skipped it because the Compute Engine API is not enabled in
// it, in which case its answer is the error of the command (exit code
// 3). Without --project there is nothing to ask.
func liveInstanceHits(ctx context.Context, rt *app.Runtime, accounts []config.AccountRef, ref string, byIP bool) ([]instanceHit, error) {
	var hits []instanceHit
	var asked []config.AccountRef
	for _, a := range accounts {
		if pinDisabled(rt, a.Profile) || pinUnheld(rt) {
			asked = append(asked, a)
		}
	}
	m := misses{rt: rt, scopes: len(asked)}
	for _, a := range asked {
		c, err := openProfile(ctx, rt, a.Profile)
		var res []platform.Resource
		if err == nil {
			res, err = c.syncInstances(ctx)
			if platform.AsRegionSyncError(err) != nil {
				err = nil
			}
		}
		if err != nil {
			if err := m.add(placeOf(a.Profile, pinnedProject(rt), ""), err); err != nil {
				return nil, err
			}
			continue
		}
		var byID, other []instanceHit
		for _, r := range res {
			in := r.Data.(Instance)
			h := instanceHit{profile: a.Profile, inst: in}
			switch {
			case byIP:
				if in.hasIP(ref) {
					other = append(other, h)
				}
			case in.ID == ref:
				byID = append(byID, h)
			case in.Name == ref:
				other = append(other, h)
			}
		}
		if len(byID) > 0 {
			other = byID
		}
		hits = append(hits, other...)
	}
	if len(hits) == 0 && m.first != nil {
		return nil, platform.Unanswered(fmt.Errorf("cannot tell where instance %q is: %w", ref, m.first))
	}
	return hits, nil
}

// chooseHit settles several matches (a name held in several zones,
// projects or accounts, an IP that several projects share): the
// interactive flow asks which one, with a pick that shows the project and
// the zone of each; the non-interactive flow fails with exit code 5,
// listing the candidates and the flags that choose one (--profile,
// --project, zoneFlag, whichever differ among them) or the instance id.
func chooseHit(rt *app.Runtime, what, ref string, hits []instanceHit, zoneFlag string) (instanceHit, error) {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].profile != hits[j].profile {
			return hits[i].profile < hits[j].profile
		}
		a, b := hits[i].inst, hits[j].inst
		return a.Project+"/"+a.Zone+"/"+a.Name < b.Project+"/"+b.Zone+"/"+b.Name
	})
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.inst.Project, where: h.inst.Zone, id: h.inst.ID, detail: h.inst.Status})
	}
	amb := ambiguous(what, ref, cands, zoneFlag, "the instance id")
	return app.OneOf(rt, amb, hits, func(h instanceHit) string { return instanceOptionLabel(h.inst, h.profile) })
}

// storeInstance writes an instance to the inventory.
//
// Nothing of a project the syncs do not cover is stored (--project may
// name one, a disabled project for instance): the next sync of the account
// would not refresh its rows.
func storeInstance(ctx context.Context, rt *app.Runtime, c *client, profile string, in *compute.Instance) {
	if in == nil || in.Id == 0 || !c.cacheable(ctx) {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	ttl := time.Duration(0)
	if cfg != nil {
		ttl = cfg.TTLFor(platform.ResInstance)
	}
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResInstance}, instanceResource(c.instanceOf(in)), ttl)
}

// dropInstance removes an instance from the inventory.
func dropInstance(ctx context.Context, rt *app.Runtime, profile, id string) {
	if db, err := rt.DB(); err == nil && id != "" {
		_ = db.Delete(ctx, inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResInstance}, platform.ResInstance, id)
	}
}

// reread reads the instance again and stores it; on failure the instance
// as known is kept.
func (l *locatedInstance) reread(ctx context.Context, rt *app.Runtime) {
	if in, err := l.c.getInstance(ctx, l.zone, l.inst.Name); err == nil {
		l.inst = in
	} else {
		rt.Verbosef("re-read instance %s: %v", l.inst.Name, err)
	}
	storeInstance(ctx, rt, l.c, l.profile, l.inst)
}

// ips returns the internal and external IP of an instance's first NIC.
func ips(in *compute.Instance) (internal, external string) {
	f := instanceFromAPI(in)
	return f.InternalIP, f.ExternalIP
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ---------------------------------------------------------------- get

// The kinds of an IP in the output of `instance get`.
const (
	ipStatic    = "static"
	ipEphemeral = "ephemeral"
)

// instanceDisk is a disk in the output of `instance get`.
type instanceDisk struct {
	Name       string `json:"name" yaml:"name"`
	Boot       bool   `json:"boot" yaml:"boot"`
	SizeGB     int64  `json:"size_gb" yaml:"size_gb"`
	Type       string `json:"type" yaml:"type"`
	AutoDelete bool   `json:"auto_delete" yaml:"auto_delete"`
}

// instanceNIC is a network interface in the output of `instance get`.
// An IP type is static (a reserved address, named in the address field)
// or ephemeral, "" when there is no IP or the addresses cannot be read.
// The IPv6 addresses are /96 ranges, written with their length
// ("2001:db8:a0:490:0:2::/96"); StackType is IPV4_ONLY, IPV4_IPV6 or
// IPV6_ONLY.
type instanceNIC struct {
	Name                string `json:"name" yaml:"name"`
	Network             string `json:"network" yaml:"network"`
	Subnetwork          string `json:"subnetwork" yaml:"subnetwork"`
	StackType           string `json:"stack_type" yaml:"stack_type"`
	InternalIP          string `json:"internal_ip" yaml:"internal_ip"`
	InternalIPType      string `json:"internal_ip_type" yaml:"internal_ip_type"`
	InternalIPAddress   string `json:"internal_ip_address" yaml:"internal_ip_address"`
	ExternalIP          string `json:"external_ip" yaml:"external_ip"`
	ExternalIPType      string `json:"external_ip_type" yaml:"external_ip_type"`
	ExternalIPAddress   string `json:"external_ip_address" yaml:"external_ip_address"`
	NetworkTier         string `json:"network_tier" yaml:"network_tier"`
	InternalIPv6        string `json:"internal_ipv6" yaml:"internal_ipv6"`
	InternalIPv6Type    string `json:"internal_ipv6_type" yaml:"internal_ipv6_type"`
	InternalIPv6Address string `json:"internal_ipv6_address" yaml:"internal_ipv6_address"`
	ExternalIPv6        string `json:"external_ipv6" yaml:"external_ipv6"`
	ExternalIPv6Type    string `json:"external_ipv6_type" yaml:"external_ipv6_type"`
	ExternalIPv6Address string `json:"external_ipv6_address" yaml:"external_ipv6_address"`
}

// stackIPv4Only is the stack type of an interface without IPv6, which the
// API reports for interfaces made before it had stack types.
const stackIPv4Only = "IPV4_ONLY"

// stackTypeOf is the stack type of an interface, IPV4_ONLY when the API
// leaves it out.
func stackTypeOf(ni *compute.NetworkInterface) string {
	if ni.StackType == "" {
		return stackIPv4Only
	}
	return ni.StackType
}

// nicIPv6 returns the internal and the external IPv6 range of an
// interface with their lengths, "" for one it does not have.
func nicIPv6(ni *compute.NetworkInterface) (internal, external string) {
	if ni.Ipv6Address != "" {
		internal = ipv6Prefix(ni.Ipv6Address, ni.InternalIpv6PrefixLength)
	}
	for _, acs := range [][]*compute.AccessConfig{ni.Ipv6AccessConfigs, ni.AccessConfigs} {
		for _, ac := range acs {
			if ac != nil && ac.ExternalIpv6 != "" && external == "" {
				external = ipv6Prefix(ac.ExternalIpv6, ac.ExternalIpv6PrefixLength)
			}
		}
	}
	return internal, external
}

// instanceDetail is the output of `instance get`. Its scalar fields, and
// lists and maps of them, are the fields of --field. The internal IPs and
// the stack type are those of the first network interface, the external
// IPs the first of any.
type instanceDetail struct {
	Name        string `json:"name" yaml:"name"`
	ID          string `json:"id" yaml:"id"`
	Zone        string `json:"zone" yaml:"zone"`
	Status      string `json:"status" yaml:"status"`
	MachineType string `json:"machine_type" yaml:"machine_type"`
	// System is the --os name of the system of the boot disk ("debian",
	// "windows"), "" when its licenses and image do not say; SourceImage,
	// Licenses and GuestOSFeatures are those of the boot disk.
	System              string            `json:"system" yaml:"system"`
	SourceImage         string            `json:"source_image" yaml:"source_image"`
	Licenses            []string          `json:"licenses" yaml:"licenses"`
	GuestOSFeatures     []string          `json:"guest_os_features" yaml:"guest_os_features"`
	InternalIP          string            `json:"internal_ip" yaml:"internal_ip"`
	InternalIPType      string            `json:"internal_ip_type" yaml:"internal_ip_type"`
	InternalIPAddress   string            `json:"internal_ip_address" yaml:"internal_ip_address"`
	ExternalIP          string            `json:"external_ip" yaml:"external_ip"`
	ExternalIPType      string            `json:"external_ip_type" yaml:"external_ip_type"`
	ExternalIPAddress   string            `json:"external_ip_address" yaml:"external_ip_address"`
	NetworkTier         string            `json:"network_tier" yaml:"network_tier"`
	StackType           string            `json:"stack_type" yaml:"stack_type"`
	InternalIPv6        string            `json:"internal_ipv6" yaml:"internal_ipv6"`
	InternalIPv6Type    string            `json:"internal_ipv6_type" yaml:"internal_ipv6_type"`
	InternalIPv6Address string            `json:"internal_ipv6_address" yaml:"internal_ipv6_address"`
	ExternalIPv6        string            `json:"external_ipv6" yaml:"external_ipv6"`
	ExternalIPv6Type    string            `json:"external_ipv6_type" yaml:"external_ipv6_type"`
	ExternalIPv6Address string            `json:"external_ipv6_address" yaml:"external_ipv6_address"`
	Network             string            `json:"network" yaml:"network"`
	Subnetwork          string            `json:"subnetwork" yaml:"subnetwork"`
	NetworkInterfaces   []instanceNIC     `json:"network_interfaces" yaml:"network_interfaces"`
	Tags                []string          `json:"tags" yaml:"tags"`
	ServiceAccount      string            `json:"service_account" yaml:"service_account"`
	Scopes              []string          `json:"scopes" yaml:"scopes"`
	SecureBoot          bool              `json:"secure_boot" yaml:"secure_boot"`
	VTPM                bool              `json:"vtpm" yaml:"vtpm"`
	IntegrityMonitor    bool              `json:"integrity_monitoring" yaml:"integrity_monitoring"`
	ProvisioningModel   string            `json:"provisioning_model" yaml:"provisioning_model"`
	Preemptible         bool              `json:"preemptible" yaml:"preemptible"`
	OnHostMaintenance   string            `json:"on_host_maintenance" yaml:"on_host_maintenance"`
	AutomaticRestart    bool              `json:"automatic_restart" yaml:"automatic_restart"`
	TerminationAction   string            `json:"termination_action" yaml:"termination_action"`
	CanIPForward        bool              `json:"can_ip_forward" yaml:"can_ip_forward"`
	DeletionProtection  bool              `json:"deletion_protection" yaml:"deletion_protection"`
	Labels              map[string]string `json:"labels" yaml:"labels"`
	MetadataKeys        []string          `json:"metadata_keys" yaml:"metadata_keys"`
	Disks               []instanceDisk    `json:"disks" yaml:"disks"`
	CreationTimestamp   string            `json:"creation_timestamp" yaml:"creation_timestamp"`
	Profile             string            `json:"profile" yaml:"profile"`
	Project             string            `json:"project" yaml:"project"`
}

// getFieldAliases are the names --field took before it took those of the
// json.
var getFieldAliases = map[string]string{"external-ip": "external_ip", "internal-ip": "internal_ip", "machine-type": "machine_type"}

// getField is the field of the json that --field name prints, "" when
// there is none.
func getField(name string) string {
	if n, ok := getFieldAliases[name]; ok {
		return n
	}
	if slices.Contains(output.FieldNames(instanceDetail{}), name) {
		return name
	}
	return ""
}

// scopePrefix starts the URL of every OAuth scope of Google APIs.
const scopePrefix = "https://www.googleapis.com/auth/"

// instanceDisks lists the attached disks, and returns the boot disk as
// read; their types are read from the disks themselves (an attached disk
// only says PERSISTENT).
func (l *locatedInstance) instanceDisks(ctx context.Context, warn func(string)) ([]instanceDisk, *compute.Disk) {
	out := []instanceDisk{}
	var boot *compute.Disk
	warned := false
	for _, ad := range l.inst.Disks {
		d := instanceDisk{Name: lastSegment(ad.Source), Boot: ad.Boot, SizeGB: ad.DiskSizeGb, AutoDelete: ad.AutoDelete}
		if d.Name != "" {
			if disk, err := l.attachedDisk(ctx, ad); err == nil {
				d.Type = lastSegment(disk.Type)
				if disk.SizeGb > 0 {
					d.SizeGB = disk.SizeGb
				}
				if ad.Boot {
					boot = disk
				}
			} else if !warned {
				warned = true
				warn(fmt.Sprintf("warning: cannot read the disks of %s: %v", l.inst.Name, err))
			}
		}
		out = append(out, d)
	}
	return out, boot
}

// attachedDisk reads a zonal disk of the instance's project that the
// instance holds.
func (l *locatedInstance) attachedDisk(ctx context.Context, ad *compute.AttachedDisk) (*compute.Disk, error) {
	zone := l.zone
	if parts := strings.Split(ad.Source, "/"); len(parts) >= 4 && parts[len(parts)-4] == "zones" {
		zone = parts[len(parts)-3]
	}
	return l.c.disk(ctx, zone, lastSegment(ad.Source))
}

// detailFrom shows the instance as it was read; disks are its disks as
// instanceDisks reads them (nil: not read). The kinds of its IPs are
// addressKinds', the image that of setBootDisk.
func detailFrom(l *locatedInstance, disks []instanceDisk) instanceDetail {
	in := l.inst
	f := instanceFromAPI(in)
	d := instanceDetail{Name: f.Name, ID: f.ID, Zone: f.Zone, Status: f.Status, MachineType: f.MachineType, InternalIP: f.InternalIP,
		ExternalIP: f.ExternalIP, Tags: []string{}, NetworkInterfaces: []instanceNIC{}, Scopes: []string{}, CanIPForward: in.CanIpForward,
		DeletionProtection: in.DeletionProtection, Labels: map[string]string{}, MetadataKeys: []string{}, Disks: disks,
		CreationTimestamp: f.CreationTimestamp, Profile: l.profile, Project: l.c.project}
	if in.Tags != nil && len(in.Tags.Items) > 0 {
		d.Tags = in.Tags.Items
	}
	for i, ni := range in.NetworkInterfaces {
		n := instanceNIC{Name: ni.Name, Network: lastSegment(ni.Network), Subnetwork: lastSegment(ni.Subnetwork), StackType: stackTypeOf(ni),
			InternalIP: ni.NetworkIP}
		for _, ac := range ni.AccessConfigs {
			if ac.NatIP != "" {
				n.ExternalIP, n.NetworkTier = ac.NatIP, tierOr(ac.NetworkTier)
				break
			}
		}
		n.InternalIPv6, n.ExternalIPv6 = nicIPv6(ni)
		if n.Name == "" {
			n.Name = fmt.Sprintf("nic%d", i)
		}
		if d.ExternalIPv6 == "" {
			d.ExternalIPv6 = n.ExternalIPv6
		}
		d.NetworkInterfaces = append(d.NetworkInterfaces, n)
	}
	if len(d.NetworkInterfaces) > 0 {
		first := d.NetworkInterfaces[0]
		d.Network, d.Subnetwork, d.StackType, d.InternalIPv6 = first.Network, first.Subnetwork, first.StackType, first.InternalIPv6
	}
	if d.ExternalIP != "" {
		d.NetworkTier = tierOr(accessTier(in, d.ExternalIP))
	}
	if b := bootDisk(in); b != nil {
		d.setBootDisk(&compute.Disk{Licenses: b.Licenses, GuestOsFeatures: b.GuestOsFeatures})
	} else {
		d.setBootDisk(&compute.Disk{})
	}
	if len(in.ServiceAccounts) > 0 && in.ServiceAccounts[0] != nil {
		d.ServiceAccount = in.ServiceAccounts[0].Email
		for _, s := range in.ServiceAccounts[0].Scopes {
			d.Scopes = append(d.Scopes, strings.TrimPrefix(s, scopePrefix))
		}
	}
	if s := in.ShieldedInstanceConfig; s != nil {
		d.SecureBoot, d.VTPM, d.IntegrityMonitor = s.EnableSecureBoot, s.EnableVtpm, s.EnableIntegrityMonitoring
	}
	d.ProvisioningModel, d.AutomaticRestart = "STANDARD", true
	if s := in.Scheduling; s != nil {
		if s.ProvisioningModel != "" {
			d.ProvisioningModel = s.ProvisioningModel
		}
		d.Preemptible, d.OnHostMaintenance, d.TerminationAction = s.Preemptible, s.OnHostMaintenance, s.InstanceTerminationAction
		if s.AutomaticRestart != nil {
			d.AutomaticRestart = *s.AutomaticRestart
		}
	}
	for k, v := range in.Labels {
		d.Labels[k] = v
	}
	if in.Metadata != nil {
		for _, it := range in.Metadata.Items {
			if it != nil {
				d.MetadataKeys = append(d.MetadataKeys, it.Key)
			}
		}
		sort.Strings(d.MetadataKeys)
	}
	if d.Disks == nil {
		d.Disks = []instanceDisk{}
	}
	return d
}

// setBootDisk takes the system, image, licenses and guest OS features from
// the boot disk, as disk get shows them.
func (d *instanceDetail) setBootDisk(disk *compute.Disk) {
	v := diskFromAPI(disk)
	d.System, d.SourceImage, d.Licenses, d.GuestOSFeatures = v.System, v.SourceImage, v.Licenses, v.GuestOSFeatures
}

// addressKinds says of each IP of d whether it is static, and the name of
// its address, from the addresses of the instance's region.
func (l *locatedInstance) addressKinds(ctx context.Context, d *instanceDetail) error {
	list, err := l.c.listAddresses(ctx, l.region())
	if err != nil {
		return err
	}
	kind := func(ip, typ string) (string, string) {
		if ip == "" {
			return "", ""
		}
		if a := addressByIP(list, ip, typ); a != nil {
			return ipStatic, a.Name
		}
		return ipEphemeral, ""
	}
	for i := range d.NetworkInterfaces {
		n := &d.NetworkInterfaces[i]
		n.InternalIPType, n.InternalIPAddress = kind(n.InternalIP, addrInternal)
		n.ExternalIPType, n.ExternalIPAddress = kind(n.ExternalIP, addrExternal)
		n.InternalIPv6Type, n.InternalIPv6Address = kind(n.InternalIPv6, addrInternal)
		n.ExternalIPv6Type, n.ExternalIPv6Address = kind(n.ExternalIPv6, addrExternal)
	}
	d.InternalIPType, d.InternalIPAddress = kind(d.InternalIP, addrInternal)
	d.ExternalIPType, d.ExternalIPAddress = kind(d.ExternalIP, addrExternal)
	d.InternalIPv6Type, d.InternalIPv6Address = kind(d.InternalIPv6, addrInternal)
	d.ExternalIPv6Type, d.ExternalIPv6Address = kind(d.ExternalIPv6, addrExternal)
	return nil
}

// ipText shows an IP with its kind: "203.0.113.18 (static web-ip,
// premium tier)".
func ipText(ip, typ, address, tier string) string {
	if ip == "" {
		return "none"
	}
	var notes []string
	switch typ {
	case ipStatic:
		notes = append(notes, "static "+address)
	case ipEphemeral:
		notes = append(notes, ipEphemeral)
	}
	if tier != "" {
		notes = append(notes, strings.ToLower(tier)+" tier")
	}
	if len(notes) == 0 {
		return ip
	}
	return ip + " (" + strings.Join(notes, ", ") + ")"
}

// onOff shows a setting that is switched on or off.
func onOff(name string, on bool) string {
	if on {
		return name + " on"
	}
	return name + " off"
}

// schedulingText shows how the instance is scheduled: "standard, migrates
// on host maintenance, restarts automatically".
func schedulingText(d instanceDetail) string {
	parts := []string{strings.ToLower(d.ProvisioningModel)}
	if d.Preemptible {
		parts = append(parts, "preemptible")
	}
	if d.TerminationAction != "" {
		parts = append(parts, strings.ToLower(d.TerminationAction)+" when preempted")
	}
	switch d.OnHostMaintenance {
	case "MIGRATE":
		parts = append(parts, "migrates on host maintenance")
	case "TERMINATE":
		parts = append(parts, "stops on host maintenance")
	}
	if d.AutomaticRestart {
		parts = append(parts, "restarts automatically")
	} else {
		parts = append(parts, "no automatic restart")
	}
	return strings.Join(parts, ", ")
}

func detailGrid(d instanceDetail) output.Grid {
	system := d.System
	if system == "" {
		system = "unknown"
	}
	g := output.KV(
		"name", d.Name, "id", d.ID, "profile", d.Profile, "project", d.Project, "zone", d.Zone, "status", d.Status,
		"machine type", d.MachineType, "system", system)
	add := func(k, v string) { g.Rows = append(g.Rows, []string{k, v}) }
	if d.SourceImage != "" {
		add("image", d.SourceImage)
	}
	if len(d.Licenses) > 0 {
		add("licenses", strings.Join(d.Licenses, ", "))
	}
	if len(d.GuestOSFeatures) > 0 {
		add("guest os features", strings.Join(d.GuestOSFeatures, ", "))
	}
	add("internal ip", ipText(d.InternalIP, d.InternalIPType, d.InternalIPAddress, ""))
	add("external ip", ipText(d.ExternalIP, d.ExternalIPType, d.ExternalIPAddress, d.NetworkTier))
	if d.StackType != "" && d.StackType != stackIPv4Only {
		add("stack type", d.StackType)
	}
	if d.InternalIPv6 != "" {
		add("internal ipv6", ipText(d.InternalIPv6, d.InternalIPv6Type, d.InternalIPv6Address, ""))
	}
	if d.ExternalIPv6 != "" {
		add("external ipv6", ipText(d.ExternalIPv6, d.ExternalIPv6Type, d.ExternalIPv6Address, ""))
	}
	add("network", d.Network)
	add("subnetwork", d.Subnetwork)
	for _, n := range d.NetworkInterfaces[min(1, len(d.NetworkInterfaces)):] {
		line := fmt.Sprintf("network %s, subnetwork %s, internal ip %s, external ip %s", n.Network, n.Subnetwork,
			ipText(n.InternalIP, n.InternalIPType, n.InternalIPAddress, ""), ipText(n.ExternalIP, n.ExternalIPType, n.ExternalIPAddress, n.NetworkTier))
		if n.StackType != stackIPv4Only {
			line += ", stack type " + n.StackType
		}
		if n.InternalIPv6 != "" {
			line += ", internal ipv6 " + ipText(n.InternalIPv6, n.InternalIPv6Type, n.InternalIPv6Address, "")
		}
		if n.ExternalIPv6 != "" {
			line += ", external ipv6 " + ipText(n.ExternalIPv6, n.ExternalIPv6Type, n.ExternalIPv6Address, "")
		}
		add(n.Name, line)
	}
	add("tags", strings.Join(d.Tags, ", "))
	add("service account", orNone(d.ServiceAccount))
	if len(d.Scopes) > 0 {
		add("scopes", strings.Join(d.Scopes, ", "))
	}
	add("shielded vm", strings.Join([]string{onOff("secure boot", d.SecureBoot), onOff("vtpm", d.VTPM), onOff("integrity monitoring", d.IntegrityMonitor)}, ", "))
	add("scheduling", schedulingText(d))
	add("ip forward", strconv.FormatBool(d.CanIPForward))
	add("deletion protection", strconv.FormatBool(d.DeletionProtection))
	if v, _ := output.FieldValue(d, "labels"); v != "" {
		add("labels", strings.ReplaceAll(v, ",", ", "))
	}
	if len(d.MetadataKeys) > 0 {
		add("metadata keys", strings.Join(d.MetadataKeys, ", "))
	}
	add("created", d.CreationTimestamp)
	for _, disk := range d.Disks {
		var notes []string
		if disk.Boot {
			notes = append(notes, "boot")
		}
		size := fmt.Sprintf("%dGB", disk.SizeGB)
		if disk.Type != "" {
			size += " " + disk.Type
		}
		notes = append(notes, size)
		if disk.AutoDelete {
			notes = append(notes, "auto-delete")
		} else {
			notes = append(notes, "kept on delete")
		}
		add("disk "+disk.Name, strings.Join(notes, ", "))
	}
	return g
}

// noExternalIPReason explains an instance without an external IP.
func noExternalIPReason(name, status string) string {
	switch {
	case stopped(status):
		return fmt.Sprintf("instance %s has no external IP: it is %s, and its ephemeral external IP was released (a static address stays bound while it is stopped)", name, status)
	case status == statusRunning:
		return fmt.Sprintf("instance %s has no external IP: it has no external access configured", name)
	}
	return fmt.Sprintf("instance %s has no external IP: it is %s", name, status)
}

// getFieldValue is the value --field prints: the field of the json, read
// with what it needs beyond the instance (its addresses, its boot disk).
// A field without a value is an error that says why.
func getFieldValue(ctx context.Context, l *locatedInstance, field string) (string, error) {
	d := detailFrom(l, nil)
	switch {
	case needsAddresses(field):
		if err := l.addressKinds(ctx, &d); err != nil {
			return "", fmt.Errorf("cannot tell whether the IPs of instance %s are static: %w", d.Name, err)
		}
	case slices.Contains([]string{"system", "source_image", "licenses", "guest_os_features"}, field):
		if b := bootDisk(l.inst); b != nil {
			disk, err := l.attachedDisk(ctx, b)
			if err == nil {
				d.setBootDisk(disk)
			} else if v, _ := output.FieldValue(d, field); v == "" {
				return "", fmt.Errorf("cannot read the boot disk of instance %s: %w", d.Name, err)
			}
		}
	}
	v, _ := output.FieldValue(d, field)
	if v != "" {
		return v, nil
	}
	switch field {
	case "external_ip", "external_ip_type", "external_ip_address", "network_tier":
		if d.ExternalIP == "" {
			return "", errors.New(noExternalIPReason(d.Name, d.Status))
		}
		return "", fmt.Errorf("instance %s has no %s: its external IP %s is ephemeral", d.Name, field, d.ExternalIP)
	case "internal_ip_address":
		if d.InternalIP != "" {
			return "", fmt.Errorf("instance %s has no %s: its internal IP %s is ephemeral", d.Name, field, d.InternalIP)
		}
	case "external_ipv6", "external_ipv6_type", "external_ipv6_address":
		if d.ExternalIPv6 == "" {
			return "", fmt.Errorf("instance %s has no external IPv6 on any network interface", d.Name)
		}
		return "", fmt.Errorf("instance %s has no %s: its external IPv6 %s is ephemeral", d.Name, field, d.ExternalIPv6)
	case "internal_ipv6", "internal_ipv6_type", "internal_ipv6_address":
		if d.InternalIPv6 == "" {
			nic := "nic0"
			if len(d.NetworkInterfaces) > 0 {
				nic = d.NetworkInterfaces[0].Name
			}
			return "", fmt.Errorf("instance %s has no internal IPv6 on %s (stack type %s)", d.Name, nic, d.StackType)
		}
		return "", fmt.Errorf("instance %s has no %s: its internal IPv6 %s is ephemeral", d.Name, field, d.InternalIPv6)
	}
	return "", fmt.Errorf("instance %s has no %s", d.Name, field)
}

// needsAddresses reports whether a field of get says whether an IP is
// static, which takes the addresses of the region.
func needsAddresses(field string) bool {
	for _, s := range []string{"_ip_type", "_ip_address", "_ipv6_type", "_ipv6_address"} {
		if strings.HasSuffix(field, s) {
			return true
		}
	}
	return false
}

func computeGetCmd(rt *app.Runtime) *cobra.Command {
	var zone, field string
	cmd := &cobra.Command{
		Use:   "get <name|id>",
		Short: "Show one Compute Engine instance with its system, addresses and disks",
		Long: help(docInstancePower,
			`Show one Compute Engine instance: its status, machine type, system and
image, addresses (static or ephemeral, IPv6 too), network interfaces,
tags, service account, Shielded VM settings, scheduling, labels, metadata
keys (not their values) and disks. It is read from Google Cloud every time.`,
			instanceArgHelp,
			`In scripts:
  --field <name> prints one field of -o json and nothing else, such as
  external_ip, external_ip_type (static or ephemeral), system or
  secure_boot. A list prints comma-separated, a bool true or false.

  A field that is empty, such as the external IP of an instance that has
  none, is exit code 1.`),
		Example: `  polyctl gcp compute instance get web-1

  # whether the external IP is static, for a script
  polyctl gcp compute instance get web-1 --field external_ip_type

  # the one of that name in a zone, as JSON
  polyctl gcp compute instance get web-1 --zone us-central1-a -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := getField(field)
			if field != "" && name == "" {
				return app.UsageErrf("unknown --field %q (one of %s)", field, strings.Join(output.FieldNames(instanceDetail{}), ", "))
			}
			args, err := instanceArg(ctx, rt, args, zone, "GCP instance", nil)
			if err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			if field != "" {
				v, err := getFieldValue(ctx, l, name)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(rt.Stdout, output.Clean(v))
				return err
			}
			warn := func(s string) { rt.Infof("%s", s) }
			disks, boot := l.instanceDisks(ctx, warn)
			d := detailFrom(l, disks)
			if boot != nil {
				d.setBootDisk(boot)
			}
			if err := l.addressKinds(ctx, &d); err != nil {
				warn(fmt.Sprintf("warning: cannot tell whether the IPs of %s are static: %v", d.Name, err))
			}
			if d.ExternalIP == "" {
				rt.Infof("warning: %s", noExternalIPReason(d.Name, d.Status))
			} else if d.Status != statusRunning {
				rt.Infof("note: instance %s is %s", d.Name, d.Status)
			}
			return rt.Render(d, func() output.Grid { return detailGrid(d) })
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	cmd.Flags().StringVar(&field, "field", "", "print only the value of this field of -o json, such as external_ip")
	return cmd
}

// ------------------------------------------------------------- create

var (
	// instanceNameRe is the Compute Engine name rule (63 characters at most).
	instanceNameRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
	// networkTagRe is the rule of network tags.
	networkTagRe = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// diskTypes are the persistent disk types --disk-type and --data-disk-type take.
var diskTypes = []string{"pd-standard", "pd-balanced", "pd-ssd", "pd-extreme"}

// serviceAccountScopes are the scopes of the instance's service account.
var serviceAccountScopes = []string{
	"https://www.googleapis.com/auth/devstorage.read_only",
	"https://www.googleapis.com/auth/logging.write",
	"https://www.googleapis.com/auth/monitoring.write",
	"https://www.googleapis.com/auth/service.management.readonly",
	"https://www.googleapis.com/auth/servicecontrol",
	"https://www.googleapis.com/auth/trace.append",
}

// checkInstanceName validates a new instance name.
func checkInstanceName(name string) error {
	if instanceNameRe.MatchString(name) {
		return nil
	}
	hint := "lower-case letters, digits and hyphens, at most 63 characters, not ending with a hyphen"
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		hint = "add a prefix such as \"vm-\""
	}
	return app.UsageErrf("invalid instance name %q: a GCE instance name must start with a lower-case letter (%s)", name, hint)
}

// createDerivedNames renders the static address names of create and
// checks them, and the disk names, against the Compute Engine name rule:
// a valid instance name can still be too long for them.
func createDerivedNames(rt *app.Runtime, o *createOptions, name, zone, region string) (ext, internal string, err error) {
	vars := map[string]string{"name": name, "zone": zone, "region": region}
	if ext, err = rt.ResourceName("gcp_instance_external_ip", "", vars); err != nil {
		return "", "", err
	}
	if internal, err = rt.ResourceName("gcp_instance_internal_ip", "", vars); err != nil {
		return "", "", err
	}
	type derived struct{ what, name, fix string }
	var check []derived
	if o.staticIP {
		check = append(check,
			derived{"external address", ext, "change naming.gcp_instance_external_ip, or pass --static-ip=false"},
			derived{"internal address", internal, "change naming.gcp_instance_internal_ip, or pass --static-ip=false"})
	}
	check = append(check, derived{"boot disk", name + "-boot", ""})
	if o.disk > 0 {
		check = append(check, derived{"data disk", name + "-data", ""})
	}
	for _, d := range check {
		if instanceNameRe.MatchString(d.name) {
			continue
		}
		hint := "use a shorter instance name"
		if d.fix != "" {
			hint += ", " + d.fix
		}
		return "", "", app.UsageErrf("the %s name %q derived from instance name %q is not a valid Compute Engine name (lower-case letters, digits and hyphens, at most 63 characters): %s", d.what, d.name, name, hint)
	}
	return ext, internal, nil
}

// mergeTags returns the --tag values followed by the configured ones,
// without repeats, each validated.
func mergeTags(flags, defaults []string) ([]string, error) {
	var out []string
	for _, t := range append(append([]string(nil), flags...), defaults...) {
		t = strings.TrimSpace(t)
		if t == "" || slices.Contains(out, t) {
			continue
		}
		if !networkTagRe.MatchString(t) {
			return nil, app.UsageErrf("invalid network tag %q: lower-case letters, digits and hyphens, starting with a letter, at most 63 characters", t)
		}
		out = append(out, t)
	}
	return out, nil
}

// createOptions are the flags of create.
type createOptions struct {
	machineType, zone, diskType, dataDiskType, osName, osVersion, image string
	network, subnet, serviceAccount, sshUser                            string
	disk, bootDiskSize                                                  int64
	sshKeys, sshKeyFiles, tags                                          []string
	spot, ipForward, staticIP, sshInstanceOnly                          bool
	// metadata and startupScriptFile are --metadata and
	// --startup-script-file; items are what they set, in that order.
	metadata          []string
	startupScriptFile string
	items             []metadataPair
	// access is --access: open the login port to this machine.
	access bool
	wf     app.WaitFlags
	// windowsUser and passwordTimeout are the Windows login of a Windows
	// instance.
	windowsUser     string
	passwordTimeout time.Duration
	// size is the size --machine-type was resolved from (nil: a type).
	size *machineChoice
}

// typeLabel is the machine type in the change report, with the size it
// was resolved from.
func (o *createOptions) typeLabel() string {
	if o.size == nil {
		return o.machineType
	}
	return o.machineType + " " + o.size.label()
}

// createDesc is the detail of the instance row of create.
func createDesc(o *createOptions, bootGB int64, tags []string, users []string) string {
	parts := []string{o.typeLabel(), fmt.Sprintf("boot %dGB %s", bootGB, o.diskType)}
	if o.disk > 0 {
		d := fmt.Sprintf("data %dGB", o.disk)
		if o.dataDiskType != o.diskType {
			d += " " + o.dataDiskType
		}
		parts = append(parts, d)
	}
	if len(tags) > 0 {
		parts = append(parts, "tags "+strings.Join(tags, ","))
	}
	if len(users) > 0 {
		parts = append(parts, "ssh keys "+strings.Join(users, ","))
	}
	if len(o.items) > 0 {
		keys := make([]string, 0, len(o.items))
		for _, it := range o.items {
			keys = append(keys, it.key)
		}
		parts = append(parts, "metadata "+strings.Join(keys, ","))
	}
	if o.spot {
		parts = append(parts, "spot")
	}
	parts = append(parts, "ip-forward "+strconv.FormatBool(o.ipForward))
	return strings.Join(parts, ", ")
}

func computeCreateCmd(rt *app.Runtime) *cobra.Command {
	o := &createOptions{}
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a Compute Engine instance, Linux or Windows Server",
		Long: app.HelpText("docs/platforms/gcp.md#"+docCreate+", docs/instances.md",
			`Create a Compute Engine instance named <name> and wait until it runs.
The image is the latest Debian, unless you pass --os or --image.`,
			`What it needs:
  --zone          the zone of the instance
  --machine-type  a machine type (e2-standard-4), or a size such as
                  2H4G: 2 vCPUs and 4 GiB, resolved to an E2 type
  an SSH key      for Linux: --ssh-key-file or --ssh-key, unless the
                  project has SSH keys or OS Login already
--zone and --machine-type default to defaults.gcp in config.yaml.`,
			`What it creates:
  - the boot disk, and with --disk <GB> an empty data disk; both are
    deleted with the instance
  - static external and internal addresses, <name>-external-ip and
    <name>-internal-ip; --static-ip=false uses temporary ones
  - unless --access=false, SSH (RDP on Windows) opened to your public
    IP through the firewall rule polyctl-bastion-ssh (-rdp) of the
    network and its network tag`,
			`On a terminal:
  A missing name, zone or machine type is asked for, and a public key
  is offered when a Linux instance would have none.`,
			`In scripts:
  <name>, --zone, --machine-type and, for Linux, an SSH key as above
  are required (exit code 2 without one); nothing is created.`,
			`Windows:
  --os windows has the instance create the user polyctl-admin with a
  new password. polyctl stores the login: "instance password" shows it.`),
		Example: `  # Linux: a size, and the public key to log in with
  polyctl gcp compute instance create web-1 --zone us-central1-a \
    --machine-type 2H4G --ssh-key-file ~/.ssh/id_ed25519.pub

  # Ubuntu with a data disk and a network tag; show the plan, create nothing
  polyctl gcp compute instance create web-1 --os ubuntu --disk 100 \
    --tag http-server --dry-run

  # Windows Server; the login is stored for "instance password"
  polyctl gcp compute instance create win-1 --os windows \
    --machine-type e2-standard-4`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCreate(cmd, rt, o, strings.TrimSpace(app.Arg(args, 0)))
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.machineType, "machine-type", "", "machine type (e2-standard-4) or size (2H4G) (default: defaults.gcp.machine_type)")
	f.StringVar(&o.zone, "zone", "", "zone of the instance (default: defaults.gcp.zone)")
	f.Int64Var(&o.disk, "disk", 0, "add an empty data disk of this size in GB, deleted with the instance")
	f.Int64Var(&o.bootDiskSize, "boot-disk-size", 0, "size of the boot disk in GB (default: the minimum of the image)")
	f.StringVar(&o.diskType, "disk-type", "pd-balanced", "type of the boot disk: "+strings.Join(diskTypes, "|"))
	f.StringVar(&o.dataDiskType, "data-disk-type", "", "type of the data disk (default: --disk-type)")
	f.StringVar(&o.osName, "os", "debian", "system of the image: "+strings.Join(listedOS(), "|"))
	f.StringVar(&o.osVersion, "os-version", "", "release of --os, such as 12 or 22.04 (default: the latest)")
	f.StringVar(&o.image, "image", "", "image to use instead of --os: projects/<p>/global/images/<name> or .../family/<family>")
	f.StringArrayVar(&o.sshKeys, "ssh-key", nil, "SSH public key itself, optionally as user:<key> (repeatable)")
	app.FlagValue(f, "ssh-key", "key")
	f.StringArrayVar(&o.sshKeyFiles, "ssh-key-file", nil, "file of SSH public keys; every key line is used (repeatable)")
	app.FlagValue(f, "ssh-key-file", "file")
	f.StringVar(&o.sshUser, "ssh-user", "", "user of the keys that have no user: prefix")
	f.BoolVar(&o.sshInstanceOnly, "ssh-key-instance-only", false, "write the keys to the instance even when the project metadata already holds them")
	f.StringArrayVar(&o.metadata, "metadata", nil, "metadata item of the instance, <key>=<value> (repeatable)")
	app.FlagValue(f, "metadata", "key=value")
	f.StringVar(&o.startupScriptFile, "startup-script-file", "", "script run at every boot, as startup-script (windows-startup-script-ps1 on Windows)")
	app.FlagValue(f, "startup-script-file", "file")
	f.StringArrayVar(&o.tags, "tag", nil, "network tag (repeatable; added to defaults.gcp.tags)")
	app.FlagValue(f, "tag", "tag")
	f.StringVar(&o.network, "network", "", "VPC network (default: defaults.gcp.network, else default)")
	f.StringVar(&o.subnet, "subnet", "", "subnetwork in the region of the zone (default: defaults.gcp.subnet, else the only one)")
	f.BoolVar(&o.spot, "spot", false, "create a Spot instance, which Google Cloud may stop at any time")
	f.BoolVar(&o.ipForward, "ip-forward", false, "allow the instance to forward IP packets")
	f.BoolVar(&o.staticIP, "static-ip", true, "reserve static external and internal addresses; --static-ip=false uses temporary ones")
	f.StringVar(&o.serviceAccount, "service-account", "default", "service account e-mail; \"default\" is the default compute service account")
	f.StringVar(&o.windowsUser, "windows-user", defaultWindowsUser, "Windows: the administrator the instance creates for you to log in as")
	f.DurationVar(&o.passwordTimeout, "password-timeout", defaultPasswordTimeout, "Windows: upper bound of the wait for the password, as a duration such as 10m")
	_ = cmd.MarkFlagFilename("ssh-key-file", "pub")
	app.AddWaitFlags(cmd, &o.wf, true, app.DefaultWaitTimeout)
	app.AddAccessFlag(cmd, &o.access, platform.GCP)
	return cmd
}

// windows reports a Windows image: --os windows, or an --image of the
// windows-cloud project.
func (o *createOptions) windows() bool {
	if o.image == "" {
		return o.osName == "windows"
	}
	project, _, _, err := parseImagePath(o.image)
	return err == nil && project == osImageProjects["windows"]
}

// checkProjectLogin makes sure a Linux instance created without an SSH key
// of its own can be logged in to: the project metadata holds SSH keys
// (and does not block them), or enables OS Login. Anything else, a project
// metadata the account may not read included, is a usage error: pass a
// key. Other read failures keep their own class.
func checkProjectLogin(rt *app.Runtime, read func() (*compute.Metadata, error)) error {
	const pass = "pass --ssh-key <public key> or --ssh-key-file <path>, or set defaults.gcp.ssh_keys (Linux instances log in with an SSH key only, never a password)"
	md, err := read()
	if err != nil {
		if errors.Is(err, platform.ErrForbidden) {
			return app.UsageErrf("no SSH key given, and the project metadata cannot be read to find one (%v): %s", err, pass)
		}
		// Anything else (an expired login, a network failure) keeps its
		// own exit code.
		return fmt.Errorf("no SSH key given, and the project metadata cannot be read to find one: %w", err)
	}
	switch {
	case osLoginEnabled(md):
		rt.Infof("note: no SSH key given: the project enables OS Login (enable-oslogin=TRUE), so SSH access needs roles/compute.osLogin in IAM")
		return nil
	case !projectKeysBlocked(md) && len(metadataKeys(md)) > 0:
		rt.Infof("note: no SSH key given: the instance accepts the SSH keys of the project metadata")
		return nil
	case projectKeysBlocked(md):
		return app.UsageErrf("no SSH key given, and the project metadata blocks its SSH keys (block-project-ssh-keys=TRUE): %s", pass)
	}
	return app.UsageErrf("no SSH key given, and the project metadata holds none and does not enable OS Login: %s", pass)
}

func runCreate(cmd *cobra.Command, rt *app.Runtime, o *createOptions, name string) error {
	ctx := cmd.Context()
	if name != "" || !rt.Interactive() {
		if err := checkInstanceName(name); err != nil {
			return err
		}
	}
	wait, timeout, err := o.wf.Resolve(cmd)
	if err != nil {
		return err
	}
	if o.image == "" {
		if _, ok := osImageProjects[o.osName]; !ok {
			return app.UsageErrf("--os %q is not supported (supported: %s)", o.osName, strings.Join(supportedOS, ", "))
		}
	} else {
		if _, _, _, err := parseImagePath(o.image); err != nil {
			return err
		}
		if cmd.Flags().Changed("os") || cmd.Flags().Changed("os-version") {
			rt.Infof("note: --image is given, so --os and --os-version are ignored")
		}
	}
	if o.dataDiskType == "" {
		o.dataDiskType = o.diskType
	}
	for _, f := range [][2]string{{"disk-type", o.diskType}, {"data-disk-type", o.dataDiskType}} {
		if !slices.Contains(diskTypes, f[1]) {
			return app.UsageErrf("--%s %q: expected one of %s", f[0], f[1], strings.Join(diskTypes, ", "))
		}
	}
	if o.disk < 0 || o.bootDiskSize < 0 {
		return app.UsageErrf("--disk and --boot-disk-size must be sizes in GB")
	}
	if o.disk == 0 && cmd.Flags().Changed("data-disk-type") {
		return app.UsageErrf("--data-disk-type needs --disk <GB>")
	}
	if o.sshUser != "" {
		if err := checkSSHUser(o.sshUser, "--ssh-user"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.serviceAccount) == "" {
		return app.UsageErrf("--service-account is empty (pass an e-mail, or default)")
	}
	script, err := o.readMetadata()
	if err != nil {
		return err
	}
	if o.image == "" && !o.windows() {
		// An --image is known to be Windows or not once it is read.
		if err := windowsCreateFlags(cmd, "--os "+o.osName+" is not Windows"); err != nil {
			return err
		}
	}
	if err := checkWindowsUser(o.windowsUser, "--windows-user"); err != nil {
		return err
	}
	if o.passwordTimeout <= 0 {
		return app.UsageErrf("--password-timeout must be a positive duration, got %s", o.passwordTimeout)
	}
	if _, _, err := platform.ParseTypeShorthand(o.machineType); err != nil {
		return err
	}
	if rt.Flags.Offline {
		return app.ErrOffline
	}
	profile, err := rt.ProfileFor(platform.GCP)
	if err != nil {
		return err
	}
	accessOn, err := rt.AccessEnabled(cmd, profile, platform.GCP, o.access)
	if err != nil {
		return err
	}
	// The interactive flow picks a machine type and a zone that neither
	// the flags nor defaults.gcp name, once the client is open.
	if o.machineType, err = rt.Setting(profile, platform.GCP, "machine_type", o.machineType); err != nil {
		return err
	}
	if o.zone, err = rt.Setting(profile, platform.GCP, "zone", o.zone); err != nil {
		return err
	}
	if !rt.Interactive() {
		if o.machineType, err = rt.RequireSetting(profile, platform.GCP, "machine_type", "machine-type", o.machineType); err != nil {
			return err
		}
		if o.zone, err = rt.RequireSetting(profile, platform.GCP, "zone", "zone", o.zone); err != nil {
			return err
		}
	}
	// A malformed size is refused before the client opens.
	if o.machineType != "" {
		if _, _, err := platform.ParseTypeShorthand(o.machineType); err != nil {
			return err
		}
	}
	if o.network, err = rt.Setting(profile, platform.GCP, "network", o.network); err != nil {
		return err
	}
	if o.subnet, err = rt.Setting(profile, platform.GCP, "subnet", o.subnet); err != nil {
		return err
	}
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	defTags, err := cfg.DefaultStrings(profile, platform.GCP, "tags")
	if err != nil {
		return app.UsageErrf("config.yaml: %v", err)
	}
	tags, err := mergeTags(o.tags, defTags)
	if err != nil {
		return err
	}
	defKeys, err := cfg.DefaultStrings(profile, platform.GCP, "ssh_keys")
	if err != nil {
		return app.UsageErrf("config.yaml: %v", err)
	}
	keys, err := collectSSHKeys(o.sshKeys, o.sshKeyFiles, defKeys, o.sshUser)
	if err != nil {
		return err
	}

	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return err
	}
	if c, err = newProject(ctx, rt, c, "the new instance"); err != nil {
		return err
	}
	askZone := o.zone == ""
	if askZone {
		if o.zone, err = pickZone(ctx, rt, c, profile); err != nil {
			return err
		}
	}
	if o.network == "" {
		if o.network, err = builtinNetwork(ctx, rt, c); err != nil {
			return err
		}
	}
	// A region the network cannot be used in is found out here, before the
	// other questions, and a zone that was chosen is asked again.
	subnet, err := createSubnet(ctx, rt, c, o)
	for no := (*noSubnetError)(nil); askZone && errors.As(err, &no); {
		rt.Infof("%s: choose a zone of another region", no.what)
		if o.zone, err = pickZone(ctx, rt, c, profile); err != nil {
			return err
		}
		subnet, err = createSubnet(ctx, rt, c, o)
	}
	if err != nil {
		return err
	}
	if o.machineType == "" {
		if o.machineType, err = pickMachineType(ctx, rt, c, o.zone, "", defaultPickMachineType, true); err != nil {
			return err
		}
	}
	size, isSize, err := platform.ParseTypeShorthand(o.machineType)
	if err != nil {
		return err
	}
	zone, region := o.zone, regionOf(o.zone)
	target := c.at(zone)
	warn := func(s string) { rt.Infof("%s", s) }

	// Observe (read-only, in a dry run too).
	if name == "" {
		// A new name cannot be listed: it is asked, and checked as it is
		// typed against the rules and the instances of the zone.
		if name, err = rt.AskInput("<name>", "Name of the new instance (in "+zone+")", "", func(s string) error {
			s = strings.TrimSpace(s)
			if err := checkInstanceName(s); err != nil {
				return err
			}
			if _, _, err := createDerivedNames(rt, o, s, zone, region); err != nil {
				return err
			}
			in, err := c.findInstance(ctx, zone, s)
			if err != nil {
				return err
			}
			if in != nil {
				return fmt.Errorf("instance %s already exists in zone %s (%s)", s, zone, in.Status)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	// The names derived from the instance name are checked before any
	// call: a name too long for them would fail with a raw API error.
	extName, intName, err := createDerivedNames(rt, o, name, zone, region)
	if err != nil {
		return err
	}
	existing, err := c.findInstance(ctx, zone, name)
	if err != nil {
		return err
	}
	if existing != nil {
		return fmt.Errorf("instance %s already exists in %s (%s): use `polyctl gcp compute instance get %s`, or choose another name", name, c.at(zone), existing.Status, name)
	}
	o.size = nil
	// A size resolves to an E2 type, which is x86_64; a machine type has
	// the architecture the API reports (machineArch).
	arch := archX86
	if isSize {
		ch, err := c.resolveMachineSize(ctx, zone, size)
		if err != nil {
			return err
		}
		rt.Infof("%s", ch.note())
		o.machineType, o.size = ch.Type, &ch
	} else {
		mt, err := c.machineType(ctx, zone, o.machineType)
		if err != nil {
			return err
		}
		arch = machineArch(mt)
	}
	var img imageChoice
	if o.image != "" {
		img, err = c.explicitImage(ctx, o.image, warn)
		if err == nil && img.Arch != "" && img.Arch != arch {
			return app.UsageErrf("--image %s is an %s image, but machine type %s is %s: pass an %s image, or a machine type of that architecture",
				o.image, archText(img.Arch), o.machineType, archText(arch), archText(arch))
		}
	} else {
		img, err = c.resolveImage(ctx, o.osName, o.osVersion, arch, o.machineType, zone)
	}
	if err != nil {
		return err
	}
	// Linux instances log in with an SSH key only (polyctl never sets a
	// password): without a key of its own, the project must hold one, or
	// enable OS Login, before anything is created. The image is known by
	// now, so that an image of one's own built from Windows Server counts
	// as Windows.
	var projectMD *compute.Metadata
	var projectMDErr error
	projectMDRead := false
	readProjectMD := func() (*compute.Metadata, error) {
		if !projectMDRead {
			projectMD, projectMDErr = c.projectMetadata(ctx)
			projectMDRead = true
		}
		return projectMD, projectMDErr
	}
	windows := o.windows() || img.Windows
	if !windows {
		if err := windowsCreateFlags(cmd, "image "+img.Name+" is not a Windows image"); err != nil {
			return err
		}
	}
	if script != nil {
		script.key = scriptKey(windows)
		o.items = append(o.items, *script)
	}
	for _, it := range o.items {
		if w := scriptMismatch(windows, it.key); w != "" {
			rt.Infof("warning: the new instance %s", w)
		}
	}
	if len(keys) == 0 && !windows {
		if err := checkProjectLogin(rt, readProjectMD); err != nil {
			if !rt.Interactive() || !errors.Is(err, app.ErrUsage) {
				return err
			}
			// The interactive flow offers a local public key for the
			// instance's own ssh-keys metadata instead.
			md, _ := readProjectMD()
			picked, perr := pickSSHKey(rt, o.sshUser, md)
			if perr != nil {
				return perr
			}
			keys = picked
		}
	}
	bootGB := img.MinDiskGB
	if o.bootDiskSize > 0 {
		if o.bootDiskSize < img.MinDiskGB {
			return app.UsageErrf("--boot-disk-size %d is smaller than the %d GB image %s needs", o.bootDiskSize, img.MinDiskGB, img.Name)
		}
		bootGB = o.bootDiskSize
	}

	var plan platform.Plan
	imgDetail := img.Name
	if img.Known {
		imgDetail += fmt.Sprintf(" (min disk %dGB)", img.MinDiskGB)
	} else {
		imgDetail += fmt.Sprintf(" (min disk assumed %dGB)", img.MinDiskGB)
	}
	plan.Add(platform.Step{Resource: "image/" + img.Label, Action: platform.Unchanged, ID: img.Path, Desc: imgDetail})

	var toWrite []sshKey
	if len(keys) > 0 {
		var projectKeys []metadataKey
		if md, err := readProjectMD(); err != nil {
			if errors.Is(err, context.Canceled) {
				return err
			}
			rt.Infof("warning: cannot read the project metadata (%v): every key goes into the instance metadata", err)
		} else {
			if osLoginEnabled(md) {
				rt.Infof("warning: the project enables OS Login (enable-oslogin=TRUE): ssh-keys metadata is ignored, and SSH access needs roles/compute.osLogin in IAM")
			}
			if projectKeysBlocked(md) {
				rt.Infof("note: the project metadata sets block-project-ssh-keys=TRUE: every key goes into the instance metadata")
			} else {
				projectKeys = metadataKeys(md)
			}
		}
		for _, k := range keys {
			if !o.sshInstanceOnly && k.presentIn(projectKeys) {
				plan.Add(platform.Step{Resource: "ssh-key/" + k.User, Action: platform.Unchanged, Desc: "present in project metadata (" + k.Key.Summary() + ")"})
				continue
			}
			toWrite = append(toWrite, k)
		}
	}

	var extIP, intIP string
	if o.staticIP {
		ext, err := c.getAddress(ctx, region, extName)
		if err != nil {
			return err
		}
		step, err := c.externalAddressStep(region, extName, ext, &extIP)
		if err != nil {
			return err
		}
		plan.Add(step)
		internal, err := c.getAddress(ctx, region, intName)
		if err != nil {
			return err
		}
		if step, err = c.internalAddressStep(region, intName, subnet, internal, &intIP); err != nil {
			return err
		}
		plan.Add(step)
	}

	// The login port: the bastion rule of the network is created or
	// updated before the instance, which is created with its tag.
	if accessOn {
		if tags, err = createAccess(ctx, rt, &plan, c, profile, zone, o.network, tags, o.serviceAccount, windows); err != nil {
			return err
		}
	}

	var users []string
	for _, k := range toWrite {
		if !slices.Contains(users, k.User) {
			users = append(users, k.User)
		}
	}
	desc := createDesc(o, bootGB, tags, users)
	var win *windowsLogin
	if windows {
		win = &windowsLogin{rt: rt, c: c, profile: profile, zone: zone, name: name, user: o.windowsUser, timeout: o.passwordTimeout, wait: wait}
		desc += ", Windows login " + o.windowsUser
	}
	var createdID string
	build := func() *compute.Instance {
		return instanceBody(c, o, name, zone, region, subnet, img.Path, bootGB, tags, toWrite, extIP, intIP)
	}
	plan.Add(platform.Step{Resource: "instance/" + name, Action: platform.Created, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, timeout, "instance/"+name, "created")
		defer cancel()
		if err := c.insertInstance(wctx, zone, build(), wait); err != nil {
			return platform.Change{}, conv(err)
		}
		if win != nil {
			win.created = true
		}
		if !wait {
			rt.Infof("instance %s is being created; `polyctl gcp compute instance get %s` shows its addresses once it runs", name, name)
			return platform.Change{Detail: desc + " (provisioning)"}, nil
		}
		return platform.Change{Detail: desc}, nil
	}})
	if wait {
		plan.Add(platform.Step{Resource: "instance/" + name + "/status", Action: platform.Created, Desc: statusRunning, Apply: func(ctx context.Context) (platform.Change, error) {
			in, err := c.waitStatus(ctx, zone, name, statusRunning, timeout)
			if in != nil {
				storeInstance(ctx, rt, c, profile, in)
			}
			if err != nil {
				return platform.Change{}, fmt.Errorf("instance %s was created but did not become RUNNING: %w", name, err)
			}
			createdID = strconv.FormatUint(in.Id, 10)
			in2, ext := ips(in)
			rt.Infof("instance %s is RUNNING: external ip %s, internal ip %s", name, orNone(ext), orNone(in2))
			if win == nil {
				rt.Infof("next: `polyctl gcp compute instance ssh %s` logs in", name)
			}
			return platform.Change{ID: strconv.FormatUint(in.Id, 10), Detail: fmt.Sprintf("RUNNING, external ip %s, internal ip %s", orNone(ext), orNone(in2)),
				Attrs: map[string]string{"external_ip": ext, "internal_ip": in2}}, nil
		}})
	}
	if win != nil && wait {
		plan.Add(win.step(func() string { return createdID }))
	}
	if win != nil && wait && !rt.DryRun() {
		// Before the first write: a login that cannot be stored would be
		// lost once the instance exists.
		if err := rt.PrepareSecrets(); err != nil {
			return fmt.Errorf("the Windows login could not be stored, nothing was created: %w", err)
		}
	}
	if o.staticIP {
		// The addresses are reserved, and the instance uses them.
		defer addressesChanged(ctx, rt, profile)
	}
	err = rt.Ensure(ctx, "gcp.compute.instance.create", target, &plan)
	if werr := win.finish(ctx); werr != nil {
		err = errors.Join(err, werr)
	}
	if err == nil && !wait && !rt.DryRun() {
		if in, gerr := c.getInstance(ctx, zone, name); gerr == nil {
			storeInstance(ctx, rt, c, profile, in)
		}
	}
	if err != nil && !rt.DryRun() && o.staticIP && (extIP != "" || intIP != "") {
		rt.Infof("note: nothing is rolled back: the addresses %s and %s in %s are kept and reused when create is run again; once the instance exists, `polyctl gcp compute instance delete %s --release-ips` releases them", extName, intName, region, name)
	}
	return err
}

// noSubnetError is a network without a subnetwork for the new instance in
// the region of its zone: what is wrong, and the flags that help.
type noSubnetError struct{ what, fix string }

func (e *noSubnetError) Error() string { return e.what + ": " + e.fix }

// createSubnet is resolveSubnet for the new instance o describes, whose
// static internal address needs a subnetwork to be reserved in.
func createSubnet(ctx context.Context, rt *app.Runtime, c *client, o *createOptions) (string, error) {
	region := regionOf(o.zone)
	subnet, err := resolveSubnet(ctx, rt, c, region, o.network, o.subnet)
	if err == nil && o.staticIP && subnet == "" {
		err = &noSubnetError{fmt.Sprintf("network %s has no subnetwork in region %s to reserve the internal address in", o.network, region), "pass --subnet, or --static-ip=false"}
	}
	return subnet, err
}

// resolveSubnet decides the subnetwork of the NIC: the one given (which
// must exist and belong to network), else the only ordinary (not
// proxy-only) subnetwork of network in the region. Several are a pick in the interactive flow and a usage
// error otherwise. None is "" for an auto-mode
// (or legacy) network, where Compute Engine picks the region's one, and a
// failure for a custom-mode network.
func resolveSubnet(ctx context.Context, rt *app.Runtime, c *client, region, network, subnet string) (string, error) {
	if subnet != "" {
		s, err := c.subnetwork(ctx, region, subnet)
		if err != nil {
			return "", err
		}
		if n := lastSegment(s.Network); n != "" && n != network {
			return "", app.UsageErrf("subnetwork %s belongs to network %s, not %s: pass --network %s", subnet, n, network, n)
		}
		return subnet, nil
	}
	all, err := c.subnetworksOf(ctx, region, network)
	if err != nil {
		return "", err
	}
	// Only an ordinary subnetwork holds instances: a proxy-only one (such
	// as the one a regional load balancer needs) is left out.
	var subs []*compute.Subnetwork
	for _, s := range all {
		if ordinarySubnet(s) {
			subs = append(subs, s)
		}
	}
	switch len(subs) {
	case 1:
		return subs[0].Name, nil
	case 0:
	default:
		if rt.Interactive() {
			return pickSubnet(rt, network, region, subs)
		}
		var names []string
		for _, s := range subs {
			names = append(names, s.Name)
		}
		sort.Strings(names)
		return "", app.UsageErrf("network %s has %d subnetworks in region %s (%s): pass --subnet", network, len(subs), region, strings.Join(names, ", "))
	}
	n, err := c.network(ctx, network)
	if err != nil {
		return "", err
	}
	if n.AutoCreateSubnetworks || n.IPv4Range != "" {
		return "", nil
	}
	return "", &noSubnetError{fmt.Sprintf("network %s is a custom-mode network without a subnetwork in region %s", network, region), "create one, or pass --subnet / --network"}
}

// instanceBody builds the instance create inserts.
func instanceBody(c *client, o *createOptions, name, zone, region, subnet, image string, bootGB int64, tags []string, keys []sshKey, extIP, intIP string) *compute.Instance {
	diskType := func(t string) string { return "zones/" + zone + "/diskTypes/" + t }
	disks := []*compute.AttachedDisk{{
		Boot: true, AutoDelete: true, Type: "PERSISTENT", Index: 0,
		InitializeParams: &compute.AttachedDiskInitializeParams{SourceImage: image, DiskSizeGb: bootGB, DiskType: diskType(o.diskType), DiskName: name + "-boot"},
	}}
	if o.disk > 0 {
		disks = append(disks, &compute.AttachedDisk{Boot: false, AutoDelete: true, Type: "PERSISTENT", Index: 1,
			InitializeParams: &compute.AttachedDiskInitializeParams{DiskSizeGb: o.disk, DiskType: diskType(o.dataDiskType), DiskName: name + "-data"}})
	}
	nic := &compute.NetworkInterface{Network: "global/networks/" + o.network, NetworkIP: intIP, StackType: "IPV4_ONLY",
		AccessConfigs: []*compute.AccessConfig{{Type: "ONE_TO_ONE_NAT", Name: "External NAT", NetworkTier: "PREMIUM", NatIP: extIP}}}
	if subnet != "" {
		nic.Subnetwork = "regions/" + region + "/subnetworks/" + subnet
	}
	in := &compute.Instance{
		Name:              name,
		MachineType:       machineTypeURL(zone, o.machineType),
		Disks:             disks,
		NetworkInterfaces: []*compute.NetworkInterface{nic},
		ShieldedInstanceConfig: &compute.ShieldedInstanceConfig{EnableSecureBoot: false, EnableVtpm: true, EnableIntegrityMonitoring: true,
			ForceSendFields: []string{"EnableSecureBoot"}},
		// Without a service account the instance gets none at all:
		// "default" is the default compute service account.
		ServiceAccounts:    []*compute.ServiceAccount{{Email: strings.TrimSpace(o.serviceAccount), Scopes: serviceAccountScopes}},
		CanIpForward:       o.ipForward,
		DeletionProtection: false,
		ForceSendFields:    []string{"CanIpForward", "DeletionProtection"},
	}
	restart := !o.spot
	if o.spot {
		in.Scheduling = &compute.Scheduling{ProvisioningModel: "SPOT", OnHostMaintenance: "TERMINATE", AutomaticRestart: &restart, Preemptible: true}
	} else {
		// OnHostMaintenance is left out: Compute Engine picks MIGRATE, or
		// TERMINATE for machine types with GPUs, which cannot migrate.
		in.Scheduling = &compute.Scheduling{ProvisioningModel: "STANDARD", AutomaticRestart: &restart, Preemptible: false,
			ForceSendFields: []string{"Preemptible"}}
	}
	if len(tags) > 0 {
		in.Tags = &compute.Tags{Items: tags}
	}
	var items []*compute.MetadataItems
	if len(keys) > 0 {
		items = append(items, sshKeysMetadata(keys))
	}
	for _, it := range o.items {
		items = append(items, &compute.MetadataItems{Key: it.key, Value: &it.value})
	}
	if len(items) > 0 {
		in.Metadata = &compute.Metadata{Items: items}
	}
	return in
}

// ------------------------------------------------------------- delete

// instanceAddressNames are the names of the static addresses of create.
func instanceAddressNames(rt *app.Runtime, name, zone string) (ext, internal string, err error) {
	vars := map[string]string{"name": name, "zone": zone, "region": regionOf(zone)}
	if ext, err = rt.ResourceName("gcp_instance_external_ip", "", vars); err != nil {
		return "", "", err
	}
	internal, err = rt.ResourceName("gcp_instance_internal_ip", "", vars)
	return ext, internal, err
}

func computeDeleteCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var releaseIPs bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:     "delete <name|id>",
		Aliases: []string{"terminate"},
		Short:   "Delete a Compute Engine instance",
		Long: help(docDelete,
			`Delete a Compute Engine instance. This cannot be undone: the instance and
the disks created with it are deleted for good.`,
			`What stays until you delete it:
  - disks that were attached later, which are billed
  - static addresses: an external IPv4 one is billed while reserved.
    --release-ips deletes the two polyctl named after the instance.`,
			instanceArgHelp,
			confirmHelp(`  The instance is shown with its disks and the static addresses it
  keeps, and you confirm the deletion. A second question offers to
  delete the addresses --release-ips deletes.`),
			`An instance with deletion protection is not deleted: switch it off
first with "instance update --deletion-protection=false".`,
			`The Windows login polyctl stored for the instance is removed.`),
		Example: `  polyctl gcp compute instance delete tmp-1

  # in a script: no question, and the static addresses go too
  polyctl gcp compute instance delete tmp-1 --release-ips --yes

  # show what would be deleted, and delete nothing
  polyctl gcp compute instance delete tmp-1 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if args, err = instanceArg(ctx, rt, args, zone, "GCP instance", nil); err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			if l.inst.DeletionProtection {
				return fmt.Errorf("instance %s has deletion protection: switch it off first (`polyctl gcp compute instance update %s --deletion-protection=false`)", l.label(), l.name())
			}
			region := l.region()
			extName, intName, err := instanceAddressNames(rt, l.name(), l.zone)
			if err != nil {
				return err
			}
			addrs, err := l.c.listAddresses(ctx, region)
			if err != nil {
				return err
			}
			byName := map[string]*compute.Address{}
			// left are the static addresses nothing uses once the instance
			// is gone, own those of them that --release-ips deletes.
			var left, own []*compute.Address
			for _, a := range addrs {
				byName[a.Name] = a
				named := a.Name == extName || a.Name == intName
				if usedOnlyBy(a, l.inst.SelfLink) || (named && a.Status == addrReserved) {
					if named {
						own = append(own, a)
					}
					left = append(left, a)
				}
			}
			isBilled := func(a *compute.Address) bool {
				return addressType(a) == addrExternal && ipVersionOf(a.Address) == ipv4
			}
			describe := func(as []*compute.Address) string {
				var out []string
				for _, a := range as {
					note := ""
					if isBilled(a) {
						note = ", billed while reserved"
					}
					out = append(out, fmt.Sprintf("%s (%s%s)", a.Name, addressViewOf(l.c.addressRow(a)).Address, note))
				}
				return strings.Join(out, ", ")
			}
			release := releaseIPs
			kept := func() []*compute.Address {
				if !release {
					return left
				}
				return slices.DeleteFunc(slices.Clone(left), func(a *compute.Address) bool { return slices.Contains(own, a) })
			}
			internal, external := ips(l.inst)
			rt.Infof("instance %s %s", l.name(), l.target().Via())
			rt.Infof("  status        %s", l.inst.Status)
			rt.Infof("  machine type  %s", lastSegment(l.inst.MachineType))
			rt.Infof("  internal ip   %s", orNone(internal))
			rt.Infof("  external ip   %s", orNone(external))
			for _, d := range l.inst.Disks {
				fate := "is deleted with the instance"
				if !d.AutoDelete {
					fate = "is kept (not auto-delete) and has to be deleted separately"
				}
				rt.Infof("  disk          %s %dGB %s", lastSegment(d.Source), d.DiskSizeGb, fate)
			}
			if k := kept(); len(k) > 0 {
				rt.Infof("  kept          %s: %s", output.Count(len(k), "static address", "static addresses"), describe(k))
			}
			if !rt.DryRun() {
				rt.Infof("This cannot be undone! The instance and its auto-delete disks will be permanently deleted!")
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete instance %s?", l.name()), false)
				if err != nil {
					return err
				}
				if !ok {
					return platform.Declinedf("instance %s was not deleted", l.name())
				}
				// The addresses polyctl reserved for the instance go with it
				// only when asked for: --release-ips, or this question. With
				// --yes nothing is asked, and they stay.
				if !release && !rt.Flags.Yes && len(own) > 0 {
					if release, err = rt.Confirm(ctx, fmt.Sprintf("Also delete %s?", describe(own)), false); err != nil {
						return err
					}
				}
			}
			var plan platform.Plan
			plan.Add(platform.Step{Resource: l.resource(), Action: platform.Deleted, ID: strconv.FormatUint(l.inst.Id, 10), Desc: "zone " + l.zone,
				Apply: func(ctx context.Context) (platform.Change, error) {
					wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "deleted")
					defer cancel()
					if err := l.c.deleteInstance(wctx, l.zone, l.name(), wait || release); err != nil {
						return platform.Change{}, conv(err)
					}
					dropInstance(ctx, rt, l.profile, strconv.FormatUint(l.inst.Id, 10))
					// Its static addresses are left unused, once the
					// deletion is through.
					for _, a := range addrs {
						if slices.ContainsFunc(a.Users, func(u string) bool { return sameResource(u, l.inst.SelfLink) }) {
							storeAddress(ctx, rt, l.c, l.profile, unassignedFrom(a, l.inst.SelfLink))
						}
					}
					rt.ForgetCredentials(ctx, secrets.Ref{Platform: platform.GCP, Profile: l.profile, Location: l.zone, InstanceID: strconv.FormatUint(l.inst.Id, 10)})
					if wait || release {
						return platform.Change{Detail: "zone " + l.zone + "; deleted"}, nil
					}
					rt.Infof("deletion of %s requested; it completes within a few minutes", l.name())
					return platform.Change{Detail: "zone " + l.zone + "; deletion requested"}, nil
				}})
			if release {
				for _, n := range []string{extName, intName} {
					s := l.c.releaseStep(region, n, byName[n], l.inst.SelfLink)
					s.ContinueOnError = true
					if apply, a := s.Apply, byName[n]; apply != nil {
						s.Apply = func(ctx context.Context) (platform.Change, error) {
							ch, err := apply(ctx)
							if err == nil && ch.Action == "" {
								dropAddress(ctx, rt, l.profile, a)
							}
							return ch, err
						}
					}
					plan.Add(s)
				}
			}
			rep, err := rt.RunPlan(ctx, l.target(), &plan)
			if rerr := rt.RenderReport(rep); rerr != nil && err == nil {
				err = rerr
			}
			if err == nil && !rt.DryRun() {
				var free []string
				for _, a := range kept() {
					if !isBilled(a) {
						free = append(free, a.Name)
						continue
					}
					rt.Infof("left behind: static address %s, still billed; once the instance is gone, `polyctl gcp compute address delete %s` releases it", a.Name, a.Name)
				}
				if len(free) > 0 {
					rt.Infof("left behind, not billed: %s (%s); `polyctl gcp compute address delete <name>` releases one", output.Count(len(free), "static address", "static addresses"), strings.Join(free, ", "))
				}
			}
			return err
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	cmd.Flags().BoolVar(&releaseIPs, "release-ips", false, "also delete the addresses <name>-external-ip and <name>-internal-ip when unused; waits")
	app.AddWaitFlags(cmd, &wf, false, app.DefaultWaitTimeout)
	return cmd
}

// ------------------------------------------------------------- reboot

// defaultResetTimeout bounds the wait of reboot --wait.
const defaultResetTimeout = 3 * time.Minute

func computeRebootCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "reboot <name|id|ip>",
		Short: "Hard-reset a running Compute Engine instance",
		Long: help(docInstancePower,
			`Reset a running Compute Engine instance, as "gcloud compute instances
reset" does. The machine restarts at once, without a clean shutdown of
its system: data not yet written to disk is lost.`,
			`The instance keeps its addresses. One that is not running is refused
(exit code 1): start it instead.`,
			`<name|id|ip> is the name, the numeric id or an internal or external IP
of the instance; polyctl finds its account, project and zone itself. On
a terminal, leave it out to choose the instance from a list.`,
			confirmHelp("  You confirm the reset."),
			`--wait waits until the reset has completed.`),
		Example: `  polyctl gcp compute instance reboot web-1

  # by IP address, in a script: no question
  polyctl gcp compute instance reboot 203.0.113.10 --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if args, err = instanceArg(ctx, rt, args, zone, "running GCP instance", statusIn(statusRunning)); err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, true)
			if err != nil {
				return err
			}
			if l.inst.Status != statusRunning {
				return fmt.Errorf("instance %s is %s: a reset applies to a RUNNING instance only (start it with `polyctl gcp compute instance start %s`)", l.label(), l.inst.Status, l.name())
			}
			internal, external := ips(l.inst)
			rt.Infof("instance %s %s", l.name(), l.target().Via())
			rt.Infof("  status        %s", l.inst.Status)
			rt.Infof("  internal ip   %s", orNone(internal))
			rt.Infof("  external ip   %s", orNone(external))
			change := platform.Change{Resource: l.resource(), Action: platform.Updated, ID: strconv.FormatUint(l.inst.Id, 10), Detail: "reset (hard reboot)"}
			if done, err := rt.WouldWrite(l.target(), change); done || err != nil {
				return err
			}
			rt.Infof("This is a hard reset: the operating system is not shut down gracefully and is restarted at once; unsaved data is lost.")
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Hard-reset instance %s (no graceful OS shutdown)?", l.name()), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("instance %s was not reset", l.name())
			}
			wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "reset")
			defer cancel()
			if err := l.c.resetInstance(wctx, l.zone, l.name(), wait); err != nil {
				return conv(err)
			}
			if wait {
				change.Detail += "; done"
				rt.Infof("instance %s was reset", l.name())
			} else {
				rt.Infof("reset of %s requested", l.name())
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	app.AddWaitFlags(cmd, &wf, false, defaultResetTimeout)
	return cmd
}
