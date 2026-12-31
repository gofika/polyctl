package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/platform"
)

// Opening the login port of an instance to the operator's public address:
// a group per network and role (polyctl-bastion-ssh, polyctl-bastion-rdp)
// that holds one entry per machine, attached to the instance. The flow is
// here once; a platform implements AccessBackend for its groups (AWS and
// Alibaba Cloud security groups, GCP firewall rules with a network tag).

// AccessDocs is the section of docs/ about the login port.
const AccessDocs = "docs/instances.md#opening-the-login-port"

// AccessGroup is the bastion group of a network as a platform reads it.
type AccessGroup struct {
	// ID is the platform id (the firewall rule name on GCP).
	ID   string
	Name string
	// Entries are its sources on the role's port.
	Entries []platform.AccessEntry
}

// AccessBackend is what a platform implements so that instance create,
// instance ensure and instance access open the login port of one instance.
// It is bound to that instance (and its network) when it is made. Every
// method is one platform operation; the comparison and the report rows
// are AccessSteps'.
type AccessBackend interface {
	// Kind is the resource kind of the report rows: "security-group" or
	// "firewall-rule".
	Kind() string
	// InstanceGroups are the groups (firewall rules on GCP, as groups of
	// one rule set) whose rules already apply to the instance; the
	// bastion group may be among them. At create: the groups it will get.
	InstanceGroups(ctx context.Context) ([]platform.SecurityGroup, error)
	// FindGroup returns the bastion group named name of the instance's
	// network, its entries on port; nil when there is none. A group of
	// that name that polyctl does not manage (no managed tag) is an error.
	FindGroup(ctx context.Context, name string, port int) (*AccessGroup, error)
	// CreateGroup creates the group with entries and returns its id. An
	// error after the group exists returns its id too.
	CreateGroup(ctx context.Context, name string, port int, entries []platform.AccessEntry) (string, error)
	// UpdateGroup adds and then removes entries, so that the port is never
	// closed in between.
	UpdateGroup(ctx context.Context, g AccessGroup, port int, add, remove []platform.AccessEntry) error
	// Attachment reports whether the instance carries g; when it does not
	// and cannot take it (the group limit), the error says why. g.ID is
	// "" for a group this run creates. At create it checks that the new
	// instance can take the group besides the others.
	Attachment(g AccessGroup) (attached bool, err error)
	// Attach adds the group to the instance, keeping its other groups.
	Attach(ctx context.Context, g AccessGroup) error
}

// AccessSourceFilter is implemented by a backend whose group cannot take
// every address family (a GCP firewall rule holds IPv4 or IPv6 ranges,
// not both): AccessSteps passes the source through it first. An error
// means none of the source's addresses fits.
type AccessSourceFilter interface {
	AccessSource(src platform.AccessSource) (platform.AccessSource, error)
}

// InstanceAccessSource is the AccessSource of a backend whose instance
// may have no IPv6 address (polyctl creates IPv4-only instances): without
// one, an IPv6 entry lets nothing in and would only fill a group slot, so
// the IPv6 addresses are dropped. instance names it in the error when
// nothing is left (an IPv6 --ip).
func InstanceAccessSource(src platform.AccessSource, ipv6 bool, instance string) (platform.AccessSource, error) {
	if ipv6 {
		return src, nil
	}
	out := src.WithoutIPv6()
	if len(out.Sources) == 0 {
		return out, UsageErrf("%s has no IPv6 address, so an IPv6 entry would let nothing in: pass an IPv4 --ip", instance)
	}
	return out, nil
}

// AccessDenier is implemented by a backend whose rules can also deny, in
// an order (GCP firewall rules, Alibaba Cloud security group rules, by
// priority): an allow rule lets an address in only when no deny rule comes
// before it. InstanceGroups and FindGroup run first.
type AccessDenier interface {
	// DeniedBy names the rule ("firewall rule deny-ssh (priority 100)") that blocks
	// source on port ahead of the allow group named by, or ahead of the
	// bastion group when by is ""; "" when none does.
	DeniedBy(port int, source, by string) string
}

// AccessDetailer is implemented by a backend whose bastion group has more to
// check than its entries (the priority of a GCP firewall rule): what the
// report row of the group adds to its detail, and its attrs. FindGroup runs
// first.
type AccessDetailer interface {
	GroupDetail() (detail string, attrs map[string]string)
}

// AccessRequest is one instance whose login port is opened.
type AccessRequest struct {
	Backend AccessBackend
	// Windows picks RDP (3389) instead of SSH (22).
	Windows bool
	Source  platform.AccessSource
	// Instance is the resource of the attach row ("instance/web-1");
	// Attach says the instance exists and must carry the group. At create
	// the caller puts the group into the new instance (AccessPlan.Resource).
	Instance string
	Attach   bool
}

// AccessPlan is what AccessSteps decided.
type AccessPlan struct {
	// Role is the port opened, Name the group's name.
	Role platform.BastionRole
	Name string
	// Resource is the report row of the group: plan.ID(Resource) is its
	// id once its step ran (platform.Pending in a dry run).
	Resource string
	// Needed says the instance must carry the group; false when its other
	// groups already let every address in.
	Needed bool
	// Attached says the instance's groups hold the group already (at
	// create: a --sg or --tag named it), so it is not added again.
	Attached bool
}

// AccessSteps reads the instance's groups and its network's bastion group
// and returns the steps that open the login port to req.Source: create the
// group or update its entries, and attach it. Every write is in a step's
// Apply, so a dry run changes nothing.
func AccessSteps(ctx context.Context, req AccessRequest) ([]platform.Step, AccessPlan, error) {
	role := platform.BastionRoleFor(req.Windows)
	b := req.Backend
	ap := AccessPlan{Role: role, Name: role.Name(), Resource: b.Kind() + "/" + role.Name()}
	ruleRes := ap.Resource + "/rule"
	port := "tcp:" + strconv.Itoa(role.Port)
	if f, ok := b.(AccessSourceFilter); ok {
		s, err := f.AccessSource(req.Source)
		if err != nil {
			return nil, ap, err
		}
		req.Source = s
	}
	groups, err := b.InstanceGroups(ctx)
	if err != nil {
		return nil, ap, err
	}
	denier, _ := b.(AccessDenier)
	// Addresses another group already lets in need no entry.
	var src platform.AccessSource
	src.Owner = req.Source.Owner
	var allowed []string
	for _, s := range req.Source.Sources {
		by := ""
		for _, g := range groups {
			if g.Name == ap.Name {
				continue
			}
			n := platform.AllowedBy([]platform.SecurityGroup{g}, role.Port, s)
			if n != "" && (denier == nil || denier.DeniedBy(role.Port, s, n) == "") {
				by = n
				break
			}
		}
		if by != "" {
			allowed = append(allowed, fmt.Sprintf("%s from %s already allowed by %s", port, s, by))
			continue
		}
		src.Sources = append(src.Sources, s)
	}
	if len(src.Sources) == 0 {
		return []platform.Step{{Resource: ap.Resource, Action: platform.Skipped, Desc: strings.Join(allowed, "; ")}}, ap, nil
	}
	ap.Needed = true
	g, err := b.FindGroup(ctx, ap.Name, role.Port)
	if err != nil {
		return nil, ap, err
	}
	if denier != nil {
		// An entry behind a deny rule would let nothing in.
		for _, s := range src.Sources {
			if d := denier.DeniedBy(role.Port, s, ""); d != "" {
				return nil, ap, fmt.Errorf("%s from %s is denied by %s, ahead of %s: change that rule, or pass --access=false", port, s, d, ap.Name)
			}
		}
	}
	var steps []platform.Step
	entryDesc := func(e platform.AccessEntry) string { return port + " from " + e.String() }
	group := AccessGroup{Name: ap.Name}
	createdID := ""
	var more string
	var attrs map[string]string
	if d, ok := b.(AccessDetailer); ok {
		more, attrs = d.GroupDetail()
	}
	if g == nil {
		want := src.Entries()
		desc := fmt.Sprintf("login port %s of polyctl instances", port)
		if more != "" {
			desc += ", " + more
		}
		steps = append(steps, platform.Step{Resource: ap.Resource, Action: platform.Created, Desc: desc, Attrs: attrs,
			Apply: func(ctx context.Context) (platform.Change, error) {
				id, err := b.CreateGroup(ctx, ap.Name, role.Port, want)
				createdID = id
				return platform.Change{ID: id}, err
			}})
		for _, e := range want {
			steps = append(steps, platform.Step{Resource: ruleRes, Action: platform.Created, Desc: entryDesc(e)})
		}
	} else {
		group = *g
		steps = append(steps, platform.Step{Resource: ap.Resource, Action: platform.Unchanged, ID: g.ID, Desc: more, Attrs: attrs})
		d := platform.DiffAccess(g.Entries, src)
		var rows []platform.Step
		for _, e := range d.Add {
			rows = append(rows, platform.Step{Resource: ruleRes, Action: platform.Created, Desc: entryDesc(e)})
		}
		for _, e := range d.Remove {
			rows = append(rows, platform.Step{Resource: ruleRes, Action: platform.Deleted, Desc: entryDesc(e) + ", replaced"})
		}
		if len(rows) > 0 {
			// The first row writes the whole change; the others report it.
			gg := *g
			rows[0].Apply = func(ctx context.Context) (platform.Change, error) {
				return platform.Change{}, b.UpdateGroup(ctx, gg, role.Port, d.Add, d.Remove)
			}
			steps = append(steps, rows...)
		}
		for _, e := range d.Keep {
			steps = append(steps, platform.Step{Resource: ruleRes, Action: platform.Unchanged, Desc: entryDesc(e)})
		}
		for _, e := range d.Covered {
			steps = append(steps, platform.Step{Resource: ruleRes, Action: platform.Unchanged, Desc: entryDesc(e) + ", the entry of another machine"})
		}
	}
	// Before any write: an instance without room for the group fails
	// here, at create too.
	attached, err := b.Attachment(group)
	if err != nil {
		return nil, ap, err
	}
	ap.Attached = attached
	if !req.Attach {
		return steps, ap, nil
	}
	if attached {
		steps = append(steps, platform.Step{Resource: req.Instance, Action: platform.Unchanged, Desc: ap.Name + " already attached"})
		return steps, ap, nil
	}
	steps = append(steps, platform.Step{Resource: req.Instance, Action: platform.Updated, Desc: ap.Name + " attached",
		Apply: func(ctx context.Context) (platform.Change, error) {
			at := group
			if at.ID == "" {
				at.ID = createdID
			}
			return platform.Change{}, b.Attach(ctx, at)
		}})
	return steps, ap, nil
}

// ------------------------------------------------------------ settings

// AccessFlag is the flag of instance create and ensure that turns the
// login port off.
const AccessFlag = "access"

// AddAccessFlag registers --access on an instance create or ensure of
// platform id.
func AddAccessFlag(cmd *cobra.Command, v *bool, id platform.ID) {
	cmd.Flags().BoolVar(v, AccessFlag, true, "open SSH or RDP to this machine's public IP (default: defaults."+string(id)+".access, else true)")
}

// AccessEnabled says whether a create or ensure opens the login port:
// --access when given, else defaults.<platform>.access (or the profile's),
// else on.
func (rt *Runtime) AccessEnabled(cmd *cobra.Command, profile string, id platform.ID, flag bool) (bool, error) {
	if f := cmd.Flags().Lookup(AccessFlag); f != nil && f.Changed {
		return flag, nil
	}
	v, err := rt.Setting(profile, id, AccessFlag, "")
	if err != nil || v == "" {
		return true, err
	}
	on, perr := strconv.ParseBool(v)
	if perr != nil {
		return false, UsageErrf("config.yaml: defaults.%s.%s: %q is not true or false", id, AccessFlag, v)
	}
	return on, nil
}

// ------------------------------------------------------------ detection

// checkIPURL answers the public IPv4 address of the caller.
const checkIPURL = "https://checkip.amazonaws.com"

// detectTimeout bounds the address lookup.
const detectTimeout = 5 * time.Second

// defaultIPDetector asks checkip.amazonaws.com over IPv4 and takes the
// IPv6 address the system would send from, when it is a global one.
type defaultIPDetector struct{}

func (defaultIPDetector) PublicAddrs(ctx context.Context) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, detectTimeout)
	defer cancel()
	dialer := &net.Dialer{}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checkIPURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", checkIPURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return nil, err
	}
	v4, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !v4.Is4() {
		return nil, fmt.Errorf("%s answered %q, not an IPv4 address", checkIPURL, strings.TrimSpace(string(body)))
	}
	out := []netip.Addr{v4}
	if v6, ok := ipv6Egress(); ok {
		out = append(out, v6)
	}
	return out, nil
}

// ipv6Egress is the global IPv6 address the system would send from. A UDP
// "connection" sends nothing: it only picks the route and the source.
func ipv6Egress() (netip.Addr, bool) {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53")
	if err != nil {
		return netip.Addr{}, false
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	a, ok := netip.AddrFromSlice(ua.IP)
	if !ok || a.Is4In6() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return netip.Addr{}, false
	}
	return a.WithZone(""), true
}

// errNoDetectorInTests keeps tests off the network: a test that opens the
// login port injects Runtime.IPDetector.
var errNoDetectorInTests = errors.New("public IP detection is off in tests")

func (rt *Runtime) ipDetector() platform.IPDetector {
	if rt.IPDetector != nil {
		return rt.IPDetector
	}
	if testing.Testing() {
		return failingDetector{errNoDetectorInTests}
	}
	return defaultIPDetector{}
}

type failingDetector struct{ err error }

func (d failingDetector) PublicAddrs(context.Context) ([]netip.Addr, error) { return nil, d.err }

// ParseAccessIP reads --ip: an IPv4 or IPv6 address.
func ParseAccessIP(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, UsageErrf("--ip %q: expected an IPv4 or IPv6 address", s)
	}
	return a.Unmap().WithZone(""), nil
}

// accessOwnerFile, in the config directory, keeps the name of this
// machine's entries.
const accessOwnerFile = "access-owner"

// AccessOwner is the name of this machine's entries: the one stored in the
// config directory, else platform.SourceIdentity(), stored there on first
// use. A hostname that changes from one network to another (macOS without
// a set HostName takes one from DHCP) must not leave the entries of the
// earlier name behind, open and never replaced.
func (rt *Runtime) AccessOwner() string {
	dir, err := rt.ConfigDir()
	if err != nil {
		return platform.SourceIdentity()
	}
	path := filepath.Join(dir, accessOwnerFile)
	if b, err := os.ReadFile(path); err == nil {
		if owner := platform.AccessOwner(string(b)); owner != "" {
			return owner
		}
	}
	owner := platform.SourceIdentity()
	if err := os.MkdirAll(dir, 0o700); err == nil {
		if err := os.WriteFile(path, []byte(owner+"\n"), 0o600); err != nil {
			rt.Infof("warning: cannot store the name of this machine's entries in %s: %v", path, err)
		}
	}
	return owner
}

// AccessSource is this machine and its public addresses: ip when given
// (--ip), else the detected ones.
func (rt *Runtime) AccessSource(ctx context.Context, ip string) (platform.AccessSource, error) {
	owner := rt.AccessOwner()
	if ip != "" {
		a, err := ParseAccessIP(ip)
		if err != nil {
			return platform.AccessSource{}, err
		}
		return platform.NewAccessSource(owner, []netip.Addr{a}), nil
	}
	addrs, err := rt.ipDetector().PublicAddrs(ctx)
	if err == nil && len(addrs) == 0 {
		err = errors.New("no address found")
	}
	if err != nil {
		return platform.AccessSource{}, fmt.Errorf("cannot tell this machine's public IP: %w", err)
	}
	return platform.NewAccessSource(owner, addrs), nil
}

// CreateAccessSource is AccessSource for a create or ensure: a failure is
// a warning, and the instance is made without the login port (ok false).
func (rt *Runtime) CreateAccessSource(ctx context.Context, tree string) (platform.AccessSource, bool) {
	src, err := rt.AccessSource(ctx, "")
	if err != nil {
		rt.Infof("warning: %v; the login port is not opened (later: polyctl %s access <name|id> --ip <addr>)", err, tree)
		return src, false
	}
	return src, true
}

// ------------------------------------------------------------ command

// InstanceAccessCommand describes the access command of a platform's
// instance tree.
type InstanceAccessCommand struct {
	Platform platform.ID
	// Tree is the instance group ("aws ec2 instance").
	Tree string
	// Detail is the platform's paragraph of the help.
	Detail string
	// Flags registers the platform's own flags (--region, --zone).
	Flags func(cmd *cobra.Command)
	// Resolve finds the instance arg names (a name or an id), in any
	// profile or account like the other commands on an existing instance.
	// With arg "" (on a terminal only) it offers the instances to pick.
	Resolve func(ctx context.Context, arg string) (*AccessInstance, error)
}

// AccessInstance is an instance a platform resolved for the access command.
type AccessInstance struct {
	// Name names the report row ("instance/<Name>").
	Name, ID string
	// Target is the account and location of the change report.
	Target  platform.Target
	Windows bool
	// Backend is bound to the instance.
	Backend AccessBackend
}

// AccessCommand builds `<tree> access [<name|id>] [--ip <addr>]`.
func AccessCommand(rt *Runtime, ac InstanceAccessCommand) *cobra.Command {
	var ip string
	cmd := &cobra.Command{
		Use:   "access <name|id>",
		Short: "Open the login port of an instance to this machine's public IP",
		Long: HelpText(AccessDocs,
			"Open the login port of an instance (SSH 22 on Linux, RDP 3389 on\n"+
				"Windows) to the public IP of this machine, or to --ip.",
			"What it changes:\n"+
				"  The group polyctl-bastion-ssh (or -rdp) of the instance's network\n"+
				"  holds one entry per machine, named <user>@<hostname>. Your entry is\n"+
				"  added, or replaced when your IP changed; other machines' entries\n"+
				"  stay. The group is created and attached when missing.",
			"Nothing changes when the instance's groups already let the IP in.",
			ac.Detail,
			"On a terminal:\n"+
				"  Leave <name|id> out to choose the instance from a list.",
			"In scripts:\n"+
				"  <name|id> is required (exit code 2 without it)."),
		Example: "  # open SSH (or RDP) of web-1 to this machine\n" +
			"  polyctl " + ac.Tree + " access web-1\n\n" +
			"  # open it to another address\n" +
			"  polyctl " + ac.Tree + " access web-1 --ip 203.0.113.7",
		Args: ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if ip != "" {
				if _, err := ParseAccessIP(ip); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return ErrOffline
			}
			inst, err := ac.Resolve(ctx, Arg(args, 0))
			if err != nil {
				return err
			}
			src, err := rt.AccessSource(ctx, ip)
			if err != nil {
				return fmt.Errorf("%w; pass --ip <addr>", err)
			}
			name := inst.Name
			if name == "" {
				name = inst.ID
			}
			var plan platform.Plan
			if _, err := AddAccessSteps(ctx, &plan, AccessRequest{Backend: inst.Backend, Windows: inst.Windows, Source: src,
				Instance: "instance/" + name, Attach: true}); err != nil {
				return err
			}
			return rt.Ensure(ctx, strings.ReplaceAll(ac.Tree, " ", ".")+".access", inst.Target, &plan)
		},
	}
	if ac.Flags != nil {
		ac.Flags(cmd)
	}
	cmd.Flags().StringVar(&ip, "ip", "", "address to let in instead of this machine's public IP")
	FlagValue(cmd.Flags(), "ip", "addr")
	return cmd
}

// AddAccessSteps adds the steps of AccessSteps to plan.
func AddAccessSteps(ctx context.Context, plan *platform.Plan, req AccessRequest) (AccessPlan, error) {
	steps, ap, err := AccessSteps(ctx, req)
	if err != nil {
		return ap, err
	}
	plan.Add(steps...)
	return ap, nil
}
