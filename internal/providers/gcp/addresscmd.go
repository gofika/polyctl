package gcp

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func newAddressCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "address",
		Short: "Manage the static IP addresses of the enabled projects",
		Long: help(docAddresses,
			`Manage the static (reserved) IP addresses: list them with what uses
them, show one, delete one that nothing uses, and make the temporary
IPs of an instance static.`,
			`Start here:
  polyctl gcp compute address list                    with what uses them
  polyctl gcp compute address list --status reserved  the ones nothing uses
  polyctl gcp compute address delete <name|ip>        delete an unused one
  polyctl gcp compute address promote <instance>      make instance IPs static`),
	}
	cmd.AddCommand(addressListCmd(rt), addressGetCmd(rt), addressDeleteCmd(rt), addressPromoteCmd(rt))
	return cmd
}

// addressArgHelp says what the <name|ip> of an address command takes.
const addressArgHelp = `<name|ip> is the name of the address or its IP (an IPv6 range with or
without its length); polyctl finds its account, project and region
itself, and --region or --global pins the scope. On a terminal, leave it
out to choose the address from a list.`

// ---------------------------------------------------------------- view

// addressView is a static address as address list and get show it.
type addressView struct {
	Name string `json:"name" yaml:"name"`
	ID   string `json:"id" yaml:"id"`
	// Profile is set by get; the rows of list carry it as a list does.
	Profile string `json:"profile,omitempty" yaml:"profile,omitempty"`
	Project string `json:"project" yaml:"project"`
	// Scope is "regional" or "global"; Region is "" for a global address.
	Scope  string `json:"scope" yaml:"scope"`
	Region string `json:"region" yaml:"region"`
	// Address is the IP; an IPv6 range has its prefix length
	// (2001:db8:a1:874::/96).
	Address     string `json:"address" yaml:"address"`
	Type        string `json:"type" yaml:"type"`
	IPVersion   string `json:"ip_version" yaml:"ip_version"`
	NetworkTier string `json:"network_tier" yaml:"network_tier"`
	Status      string `json:"status" yaml:"status"`
	Purpose     string `json:"purpose" yaml:"purpose"`
	Network     string `json:"network" yaml:"network"`
	Subnetwork  string `json:"subnetwork" yaml:"subnetwork"`
	// UsedBy names the resources that use the address; Users are their
	// URLs.
	UsedBy            []string `json:"used_by" yaml:"used_by"`
	Users             []string `json:"users" yaml:"users"`
	Description       string   `json:"description,omitempty" yaml:"description,omitempty"`
	CreationTimestamp string   `json:"creation_timestamp,omitempty" yaml:"creation_timestamp,omitempty"`
}

const (
	ipv4 = "IPV4"
	ipv6 = "IPV6"
)

// ipVersionOf is the IP version of an address.
func ipVersionOf(addr string) string {
	if strings.Contains(addr, ":") {
		return ipv6
	}
	return ipv4
}

// addressViewOf is the view of an inventory row of an address.
func addressViewOf(a StaticAddress) addressView {
	v := addressView{Name: a.Name, ID: a.ID, Project: a.Project, Scope: "regional", Region: a.Region,
		Address: ipv6Prefix(a.Address, a.PrefixLength), Type: a.AddressType, IPVersion: ipVersionOf(a.Address),
		NetworkTier: a.NetworkTier, Status: a.Status, Purpose: a.Purpose, Network: a.Network, Subnetwork: a.Subnetwork,
		UsedBy: []string{}, Users: []string{}}
	if a.Region == "" {
		v.Scope = "global"
	}
	if v.Type == "" {
		v.Type = addrExternal
	}
	for _, u := range a.Users {
		v.UsedBy = append(v.UsedBy, lastSegment(u))
		v.Users = append(v.Users, u)
	}
	return v
}

// kindText says what kind of address v is: "external IPv4, premium
// tier", "internal IPv6".
func (v addressView) kindText() string {
	s := strings.ToLower(v.Type) + " " + strings.Replace(v.IPVersion, "IPV", "IPv", 1)
	if v.NetworkTier != "" && v.Type == addrExternal {
		s += ", " + strings.ToLower(v.NetworkTier) + " tier"
	}
	return s
}

// userLabel names a resource that uses an address: "instance app-vpn",
// "forwarding rule web-https", else "<collection>/<name>".
func userLabel(u string) string {
	parts := strings.Split(strings.TrimSuffix(u, "/"), "/")
	if len(parts) < 2 {
		return u
	}
	kind, name := parts[len(parts)-2], parts[len(parts)-1]
	switch kind {
	case "instances":
		return "instance " + name
	case "forwardingRules", "globalForwardingRules":
		return "forwarding rule " + name
	case "routers":
		return "router " + name
	}
	return kind + "/" + name
}

// userLabels names the resources that use an address.
func userLabels(a *compute.Address) string {
	if len(a.Users) == 0 {
		return "another resource"
	}
	names := make([]string, 0, len(a.Users))
	for _, u := range a.Users {
		names = append(names, userLabel(u))
	}
	return strings.Join(names, ", ")
}

// unassignHint is the command that takes the address off the instance
// that uses it, when it is the external IPv4 or an IPv6 range of one of
// its interfaces: "polyctl gcp compute instance nic update app-vpn nic1
// --zone asia-east2-c --project p --profile lab --no-external-ip". ""
// otherwise (an IPv6-only interface keeps its IPv6), or when the instance
// cannot be read.
func (l *locatedAddress) unassignHint(ctx context.Context) string {
	if len(l.addr.Users) != 1 {
		return ""
	}
	_, rest, _ := strings.Cut(l.addr.Users[0], "projects/")
	parts := strings.Split(rest, "/")
	if len(parts) != 5 || parts[0] != l.c.project || parts[1] != "zones" || parts[3] != "instances" {
		return ""
	}
	zone, name := parts[2], parts[4]
	in, err := l.c.getInstance(ctx, zone, name)
	if err != nil || in == nil {
		return ""
	}
	internal := addressType(l.addr) == addrInternal
	for i, ni := range in.NetworkInterfaces {
		internal6, external6 := nicIPv6(ni)
		flag := ""
		switch ac := natConfig(ni); {
		case !internal && ac != nil && ac.NatIP != "" && sameIP(ac.NatIP, l.addr.Address):
			flag = "--no-external-ip"
		case !internal && external6 != "" && sameIP(external6, l.addr.Address), internal && internal6 != "" && sameIP(internal6, l.addr.Address):
			if stackTypeOf(ni) == stackIPv6Only {
				return ""
			}
			flag = "--stack-type ipv4-only"
		}
		if flag != "" {
			return fmt.Sprintf("polyctl gcp compute instance nic update %s %s --zone %s --project %s%s %s",
				name, nicName(ni, i), zone, l.c.project, profileFlag(l.c.accountLabel()), flag)
		}
	}
	return ""
}

// ---------------------------------------------------------- inventory

// eipSet is the inventory set of the static addresses of a profile.
func eipSet(profile string) inventory.Set {
	return inventory.Set{Platform: platform.GCP, Profile: profile, Type: platform.ResEIP}
}

// dropAddress removes a static address from the inventory.
func dropAddress(ctx context.Context, rt *app.Runtime, profile string, a *compute.Address) {
	if a == nil || a.Id == 0 {
		return
	}
	if db, err := rt.DB(); err == nil {
		if err := db.Delete(ctx, eipSet(profile), platform.ResEIP, strconv.FormatUint(a.Id, 10)); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
}

// storeAddress writes a static address to the inventory as a command
// leaves it, as storeInstance does for an instance: one a change
// unassigned (unassignedFrom) or assigned (assignedTo). Compute Engine may
// show the change on the address a while after the change itself, and a
// sync then would keep the old state until the set is due again. Nothing
// of a project the syncs do not cover is stored.
func storeAddress(ctx context.Context, rt *app.Runtime, c *client, profile string, a *compute.Address) {
	if a == nil || a.Id == 0 || !c.cacheable(ctx) {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	ttl := time.Duration(0)
	if cfg, _ := rt.Config(); cfg != nil {
		ttl = cfg.TTLFor(platform.ResEIP)
	}
	if err := db.Upsert(ctx, eipSet(profile), c.addressRow(a).resource(), ttl); err != nil {
		rt.Verbosef("inventory: %v", err)
	}
}

// addressesChanged marks the static addresses of the inventory of profile
// as due once a command reserved or released addresses, or changed what
// uses them (an instance, a forwarding rule), and waited for it: the next
// list reads them from Google Cloud again. A dry run changed nothing.
func addressesChanged(ctx context.Context, rt *app.Runtime, profile string) {
	if rt.DryRun() {
		return
	}
	if db, err := rt.DB(); err == nil {
		if err := db.ExpireSet(ctx, eipSet(profile)); err != nil {
			rt.Verbosef("inventory: %v", err)
		}
	}
}

// touchesAddresses reports whether a plan reserves or releases a static
// address, or creates or deletes a forwarding rule, which may use one.
func touchesAddresses(p *platform.Plan) bool {
	for _, s := range p.Steps {
		if s.Action != platform.Unchanged && s.Action != platform.Skipped &&
			(strings.HasPrefix(s.Resource, "address/") || strings.HasPrefix(s.Resource, string(kindRule)+"/")) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- list

// addressFilter keeps the addresses of the --type, --status and
// --ip-version of address list; an empty field keeps any.
type addressFilter struct{ typ, status, version string }

// newAddressFilter reads the three flags, in either case, with - or _
// ("in-use", "IN_USE").
func newAddressFilter(typ, status, version string) (addressFilter, error) {
	norm := func(flag, v string, allowed ...string) (string, error) {
		got := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(v), "-", "_"))
		if got == "" || slices.Contains(allowed, got) {
			return got, nil
		}
		names := make([]string, len(allowed))
		for i, a := range allowed {
			names[i] = strings.ToLower(strings.ReplaceAll(a, "_", "-"))
		}
		return "", app.UsageErrf("--%s takes %s, got %q", flag, strings.Join(names, ", "), v)
	}
	var f addressFilter
	var err error
	if f.typ, err = norm("type", typ, addrExternal, addrInternal); err != nil {
		return f, err
	}
	if f.status, err = norm("status", status, addrReserved, addrInUse, "RESERVING"); err != nil {
		return f, err
	}
	f.version, err = norm("ip-version", version, ipv4, ipv6)
	return f, err
}

func (f addressFilter) keep(v addressView) bool {
	return (f.typ == "" || v.Type == f.typ) && (f.status == "" || v.Status == f.status) && (f.version == "" || v.IPVersion == f.version)
}

// cachedAddresses serves address list through the inventory, as
// cachedInstances serves the instances.
func cachedAddresses(ctx context.Context, rt *app.Runtime, profile string) ([]StaticAddress, bool, error) {
	return cachedRows(ctx, rt, profile, platform.ResEIP, (*client).syncAddresses, func(a *StaticAddress) *string { return &a.Project })
}

func addressListCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	var typ, status, version string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the static addresses with their status and users",
		Long: help(docAddresses,
			`List the static (reserved) addresses of every enabled project, regional
and global, external and internal, IPv4 and IPv6, with their status and
the resources that use them.`,
			`--region or --global lists one scope instead of all of them. --type,
--status and --ip-version keep the addresses of that kind: --status
reserved keeps the ones nothing uses.`,
			inventoryHelp("static addresses")),
		Example: `  polyctl gcp compute address list

  # the addresses nothing uses, in one region
  polyctl gcp compute address list --region asia-east2 --status reserved

  # the external IPv6 ranges, as JSON
  polyctl gcp compute address list --type external --ip-version ipv6 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			f, err := newAddressFilter(typ, status, version)
			if err != nil {
				return err
			}
			profile, err := rt.ProfileFor(platform.GCP)
			if err != nil {
				return err
			}
			list, cached, err := cachedAddresses(cmd.Context(), rt, profile)
			if err != nil {
				return err
			}
			rows := []addressView{}
			for _, a := range list {
				if v := addressViewOf(a); (all || a.Region == region) && f.keep(v) {
					rows = append(rows, v)
				}
			}
			sort.Slice(rows, func(i, j int) bool {
				a, b := rows[i], rows[j]
				if a.Project != b.Project {
					return a.Project < b.Project
				}
				if a.Region != b.Region {
					return regionCell(a.Region) < regionCell(b.Region)
				}
				return a.Name < b.Name
			})
			title := output.CountOrNo(len(rows), "static address", "static addresses", "static addresses") + " via gcp/" + profile + output.CacheNote(cached)
			if len(rows) == 0 && !all {
				// The heading of the rows says their region; without rows
				// the title names the scope of --region / --global.
				title += ", region " + regionCell(region)
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", headerProject, headerRegion, "ADDRESS", "TYPE", "VERSION", "TIER", "STATUS", "USED-BY"},
					Empty: "no static addresses", Context: []string{headerProject, headerRegion}, Optional: []string{"TIER", "USED-BY"}}
				for _, v := range rows {
					tier := "-"
					if v.Type == addrExternal && v.NetworkTier != "" {
						tier = v.NetworkTier
					}
					g.Rows = append(g.Rows, []string{v.Name, v.Project, regionCell(v.Region), v.Address, v.Type, v.IPVersion, tier, v.Status,
						dash(strings.Join(v.UsedBy, ","))})
				}
				return g
			})
		}),
	}
	sf.registerList(cmd, "addresses")
	cmd.Flags().StringVar(&typ, "type", "", "only the addresses of this type: external|internal")
	cmd.Flags().StringVar(&status, "status", "", "only the addresses of this status: reserved|in-use|reserving")
	cmd.Flags().StringVar(&version, "ip-version", "", "only the addresses of this IP version: ipv4|ipv6")
	return cmd
}

// ------------------------------------------------------------ lookup

// locatedAddress is a static address found for a command, with the client
// of the project that holds it. addr is read live.
type locatedAddress struct {
	c       *client
	profile string
	// region is "" for a global address.
	region string
	addr   *compute.Address
}

func (l *locatedAddress) name() string            { return l.addr.Name }
func (l *locatedAddress) resource() string        { return "address/" + l.addr.Name }
func (l *locatedAddress) target() platform.Target { return l.c.at(l.region) }

// where is the place of the address: "gcp/lab, project p1, region
// asia-east2", "..., global".
func (l *locatedAddress) where() string {
	if l.region == "" {
		return l.target().String() + ", global"
	}
	return l.target().String()
}

// label names the address with its IP and place: "spare (34.96.1.1,
// gcp/lab, project p1, region asia-east2)".
func (l *locatedAddress) label() string {
	return fmt.Sprintf("%s (%s, %s)", l.addr.Name, ipv6Prefix(l.addr.Address, l.addr.PrefixLength), l.where())
}

// view is the view of address get.
func (l *locatedAddress) view() addressView {
	v := addressViewOf(l.c.addressRow(l.addr))
	v.Profile, v.Description, v.CreationTimestamp = l.profile, l.addr.Description, l.addr.CreationTimestamp
	return v
}

// addressLabel is the label of an address in a list to choose from:
// "app-vpn-pub-ip2  203.0.113.6  external IPv4, premium tier  RESERVED
// asia-east2  -  project p1  gcp/lab".
func addressLabel(l locatedAddress) string {
	v := l.view()
	return prompt.Cells(v.Name, v.Address, v.kindText(), v.Status, regionCell(l.region), dash(strings.Join(v.UsedBy, ",")), "project "+l.c.project, "gcp/"+l.profile)
}

// matchesAddress reports whether ref names a: by IP when byIP, else by
// name; "" names every address.
func matchesAddress(a *compute.Address, ref string, byIP bool) bool {
	switch {
	case ref == "":
		return true
	case byIP:
		return sameIP(a.Address, ref)
	}
	return a.Name == ref
}

// addressesMatching finds the static addresses ref names (every address
// for ""), by name or by IP, in every enabled project of every selected
// GCP account: in every scope (all), in region, or the global ones (region
// "" without all), that keep accepts (nil: all). searched names the scopes
// read. With several scopes, one that cannot be read (a project, or a
// region of one) is a warning; when none of the others holds the address,
// the lookup cannot tell where it is.
func addressesMatching(ctx context.Context, rt *app.Runtime, ref, region string, all bool, keep func(*compute.Address) bool) ([]locatedAddress, []string, error) {
	_, byIP := parseIP(ref)
	var gaps unreached
	hits, searched, missed, err := walkScopes(ctx, rt, "addresses", func(ctx context.Context, c *client, sc scope) ([]locatedAddress, error) {
		var list []*compute.Address
		switch {
		case ref != "" && !byIP && !all:
			a, err := c.getAddress(ctx, region, ref)
			if err != nil {
				return nil, err
			}
			if a != nil {
				list = []*compute.Address{a}
			}
		case all:
			var unreachable []string
			var err error
			if list, unreachable, err = c.allAddresses(ctx); err != nil {
				return nil, err
			}
			gaps.add(rt, sc, unreachable)
		default:
			var err error
			if list, err = c.listAddresses(ctx, region); err != nil {
				return nil, err
			}
		}
		var out []locatedAddress
		for _, a := range list {
			if matchesAddress(a, ref, byIP) && (keep == nil || keep(a)) {
				out = append(out, locatedAddress{c: c, profile: sc.profile, region: lastSegment(a.Region), addr: a})
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if a.profile != b.profile {
			return a.profile < b.profile
		}
		if a.c.project != b.c.project {
			return a.c.project < b.c.project
		}
		if a.region != b.region {
			return regionCell(a.region) < regionCell(b.region)
		}
		return a.addr.Name < b.addr.Name
	})
	if missed == nil {
		missed = gaps.err()
	}
	if len(hits) == 0 && missed != nil {
		if ref == "" {
			return nil, nil, fmt.Errorf("cannot list every static address: %w", missed)
		}
		return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where address %q is: %w", ref, missed))
	}
	return hits, searched, nil
}

// locateAddress finds the static address ref names, by name or by IP: one
// is the answer, several are a pick on a terminal and exit code 5 in
// scripts, none is exit code 4.
func locateAddress(ctx context.Context, rt *app.Runtime, ref, region string, all bool) (*locatedAddress, error) {
	if _, ok := parseIP(ref); !ok {
		if err := checkComputeName(ref, "<name|ip>"); err != nil {
			return nil, err
		}
	}
	hits, searched, err := addressesMatching(ctx, rt, ref, region, all, nil)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		where := strings.Join(searched, "; ")
		switch {
		case all:
		case region != "":
			where += ", region " + region
		default:
			where += ", global"
		}
		return nil, fmt.Errorf("%w: address %q in %s", platform.ErrNotFound, ref, where)
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, where: regionCell(h.region), detail: h.addr.Name + " " + h.addr.Address})
	}
	h, err := app.OneOf(rt, ambiguous("address", ref, cands, regionFlags, ""), hits, addressLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// addressArg finds the address of a command: <name|ip> through
// locateAddress, or, without it on a terminal, a pick of the addresses
// keep accepts (what names them when there is none).
func addressArg(ctx context.Context, rt *app.Runtime, args []string, region string, all bool, what string, keep func(*compute.Address) bool) (*locatedAddress, error) {
	if len(args) > 0 {
		return locateAddress(ctx, rt, strings.TrimSpace(args[0]), region, all)
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<name|ip> is required")
	}
	hits, _, err := addressesMatching(ctx, rt, "", region, all, keep)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: "Static address", Arg: "<name|ip>", What: what}, hits, addressLabel)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// reservedAddress keeps the addresses nothing uses.
func reservedAddress(a *compute.Address) bool { return a.Status == addrReserved }

// ----------------------------------------------------------------- get

func addressGetCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	cmd := &cobra.Command{
		Use:   "get <name|ip>",
		Short: "Show a static address and the resources that use it",
		Long: help(docAddresses,
			`Show a static address: its IP (an IPv6 range with its length), type,
IP version, network tier, status, purpose, network and subnetwork, and
the resources that use it.`,
			addressArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp compute address get app-vpn-pub-ip2

  # by its IP, as JSON
  polyctl gcp compute address get 203.0.113.6 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			l, err := addressArg(ctx, rt, args, region, all, "static address", nil)
			if err != nil {
				return err
			}
			v := l.view()
			rt.Infof("address %s (%s)", v.Name, l.where())
			return rt.Render(v, func() output.Grid { return addressDetailGrid(v) })
		},
	}
	sf.register(cmd, "address")
	return cmd
}

// addressDetailGrid is the view of address get: the fields the address
// has, and what uses it.
func addressDetailGrid(v addressView) output.Grid {
	g := output.KV("name", v.Name, "id", v.ID, "project", v.Project, "region", regionCell(v.Region), "address", v.Address,
		"type", v.Type, "ip version", v.IPVersion)
	tier := ""
	if v.Type == addrExternal {
		tier = v.NetworkTier
	}
	for _, kv := range [][2]string{{"network tier", tier}, {"status", v.Status}, {"purpose", v.Purpose}, {"network", v.Network},
		{"subnetwork", v.Subnetwork}, {"description", v.Description}, {"created", v.CreationTimestamp}} {
		if kv[1] != "" {
			g.Rows = append(g.Rows, []string{kv[0], kv[1]})
		}
	}
	if len(v.Users) == 0 {
		g.Rows = append(g.Rows, []string{"used by", "none"})
	}
	for _, u := range v.Users {
		g.Rows = append(g.Rows, []string{"used by", userLabel(u)})
	}
	return g
}

// -------------------------------------------------------------- delete

func addressDeleteCmd(rt *app.Runtime) *cobra.Command {
	var sf scopeFlags
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <name|ip>",
		Short: "Delete a static address that nothing uses",
		Long: help(docAddresses,
			`Delete (release) a static address that nothing uses: its IP goes back
to Google Cloud.`,
			addressArgHelp,
			confirmHelp(`  The address is shown with its IP, type, tier and status, and you
  confirm the deletion.`),
			`An address in use is not deleted: the error names what uses it.`),
		Example: `  polyctl gcp compute address delete app-vpn-pub-ip2

  # by its IP, in a script: without the question
  polyctl gcp compute address delete 203.0.113.6 --yes

  # show what would be deleted, and delete nothing
  polyctl gcp compute address delete app-vpn-pub-ip2 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			region, all, err := sf.resolve(false)
			if err != nil {
				return err
			}
			// An address in use cannot be deleted: a terminal offers the
			// reserved ones.
			l, err := addressArg(ctx, rt, args, region, all, "reserved static address", reservedAddress)
			if err != nil {
				return err
			}
			target, v := l.target(), l.view()
			if l.addr.Status == addrInUse {
				err := fmt.Errorf("address %s is in use by %s: delete it once nothing uses it", l.label(), userLabels(l.addr))
				if hint := l.unassignHint(ctx); hint != "" {
					err = fmt.Errorf("%w; %s unassigns it", err, hint)
				}
				return err
			}
			rt.Infof("address %s (%s)", v.Name, l.where())
			rt.Infof("  ip            %s", v.Address)
			rt.Infof("  type          %s", v.kindText())
			rt.Infof("  status        %s", v.Status)
			ch := platform.Change{Resource: l.resource(), Action: platform.Deleted, ID: v.Address, Detail: v.kindText()}
			if done, err := rt.WouldWrite(target, ch); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete static address %s?", l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; address %s was not deleted", platform.ErrNothingToDo, l.name())
			}
			wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "deleted")
			defer cancel()
			if err := l.c.deleteAddress(wctx, l.region, l.name(), wait); err != nil {
				return conv(err)
			}
			dropAddress(ctx, rt, l.profile, l.addr)
			if !wait {
				rt.Infof("address %s is being deleted", l.name())
			}
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{ch}})
		},
	}
	sf.register(cmd, "address")
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// ------------------------------------------------------------- promote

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
the instance is deleted, until "address delete" or "instance delete
--release-ips" releases it.`,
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
			defer addressesChanged(ctx, rt, l.profile)
			return rt.Ensure(ctx, "gcp.compute.address.promote", l.c.at(l.region()), &plan)
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}
