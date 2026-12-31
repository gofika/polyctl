package gcp

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// The login port of an instance on GCP is a firewall rule of its network
// named polyctl-bastion-ssh (-rdp), INGRESS, allowing tcp:22 (tcp:3389)
// from every machine's entry to the instances with the network tag of the
// same name. A firewall rule keeps its sources as one list and has no
// tags: its description ("polyctl access: <user>@<host>=<cidr> ...") says
// which source belongs to which machine and marks the rule as polyctl's.
//
// Rule names are unique in a project, not per network: when
// polyctl-bastion-ssh belongs to another network, the rule of this one is
// polyctl-bastion-ssh-<network>. The target tag is the role name either
// way.

// maxAccessDescription bounds the description of a bastion rule (Compute
// Engine refuses longer ones).
const maxAccessDescription = 2048

// maxInstanceTags is how many network tags an instance takes.
const maxInstanceTags = 64

// gceAccess is the app.AccessBackend of one Compute Engine instance.
type gceAccess struct {
	rt      *app.Runtime
	c       *client
	profile string
	zone    string
	network string
	role    platform.BastionRole
	// inst is the instance; nil at create.
	inst *compute.Instance
	// tags are the network tags of the instance (at create: the ones it
	// will have), serviceAccounts the e-mails of its service accounts.
	tags            []string
	serviceAccounts []string
	// defaultSA says the new instance gets the project's default compute
	// service account (--service-account default), whose e-mail
	// InstanceGroups reads when a rule targets service accounts.
	defaultSA bool
	timeout   time.Duration
	// ruleName is the name of the bastion rule of the network, chosen by
	// FindGroup.
	ruleName string
	// priorities are the priorities of the network's allow rules that
	// apply to the instance and of the bastion rule (by its role name),
	// denies its deny rules that apply, read by InstanceGroups and
	// FindGroup.
	priorities map[string]int64
	denies     []*compute.Firewall
}

var (
	_ app.AccessBackend      = (*gceAccess)(nil)
	_ app.AccessSourceFilter = (*gceAccess)(nil)
	_ app.AccessDetailer     = (*gceAccess)(nil)
	_ app.AccessDenier       = (*gceAccess)(nil)
)

func (a *gceAccess) Kind() string { return "firewall-rule" }

// ruleNames are the names the bastion rule of the network may have.
func (a *gceAccess) ruleNames() []string {
	return []string{a.role.Name(), fitName(a.role.Name() + "-" + a.network)}
}

// AccessSource keeps the IPv4 addresses: a firewall rule holds IPv4 or
// IPv6 ranges, not both, and polyctl creates IPv4-only instances.
func (a *gceAccess) AccessSource(src platform.AccessSource) (platform.AccessSource, error) {
	out := src.WithoutIPv6()
	if len(out.Sources) == 0 {
		return out, app.UsageErrf("the firewall rule %s takes IPv4 addresses only (a GCP firewall rule holds IPv4 or IPv6 ranges, not both): pass an IPv4 --ip", a.role.Name())
	}
	return out, nil
}

// applies reports whether an ingress rule of the network applies to the
// instance: no target, or a target tag or service account it has.
func (a *gceAccess) applies(fw *compute.Firewall) bool {
	if everyInstance(fw) {
		return true
	}
	for _, t := range fw.TargetTags {
		if slices.Contains(a.tags, t) {
			return true
		}
	}
	for _, s := range fw.TargetServiceAccounts {
		if slices.Contains(a.serviceAccounts, s) {
			return true
		}
	}
	return false
}

// reaches reports whether an ingress rule covers the address of the
// instance: always without destination ranges, else when one of them holds
// its internal address, which a new instance does not have yet.
func (a *gceAccess) reaches(fw *compute.Firewall) bool {
	if len(fw.DestinationRanges) == 0 {
		return true
	}
	if a.inst == nil || len(a.inst.NetworkInterfaces) == 0 {
		return false
	}
	return destinationEnd(fw).covers(endOf([]string{a.inst.NetworkInterfaces[0].NetworkIP}, nil, nil))
}

// firewallGroup maps the allowed entries of a rule to the rules of a group.
func firewallGroup(fw *compute.Firewall) platform.SecurityGroup {
	g := platform.SecurityGroup{ID: fw.Name, Name: fw.Name}
	for _, al := range fw.Allowed {
		proto := strings.ToLower(al.IPProtocol)
		var ranges []platform.PortRange
		if len(al.Ports) == 0 {
			ranges = []platform.PortRange{{From: -1, To: -1}}
		} else if rs, err := platform.ParsePortSpec(strings.Join(al.Ports, ",")); err == nil {
			ranges = rs
		}
		for _, src := range fw.SourceRanges {
			s, kind, err := platform.ParseRuleSource(src)
			if err != nil {
				continue
			}
			for _, r := range ranges {
				g.Ingress = append(g.Ingress, platform.SecurityGroupRule{Protocol: proto, FromPort: r.From, ToPort: r.To, Source: s, SourceType: kind})
			}
		}
	}
	return g
}

func (a *gceAccess) InstanceGroups(ctx context.Context) ([]platform.SecurityGroup, error) {
	all, err := a.c.listFirewalls(ctx)
	if err != nil {
		return nil, err
	}
	own := a.ruleNames()
	if a.defaultSA && slices.ContainsFunc(all, func(fw *compute.Firewall) bool { return len(fw.TargetServiceAccounts) > 0 }) {
		sa, err := a.c.defaultServiceAccount(ctx)
		if err != nil {
			return nil, err
		}
		a.serviceAccounts = append(a.serviceAccounts, sa)
		a.defaultSA = false
	}
	var out []platform.SecurityGroup
	a.priorities = map[string]int64{a.role.Name(): defaultFirewallPriority}
	a.denies = nil
	for _, fw := range all {
		if lastSegment(fw.Network) != a.network || fw.Direction != dirIngress || fw.Disabled || slices.Contains(own, fw.Name) || !a.applies(fw) || !a.reaches(fw) {
			continue
		}
		if len(fw.Denied) > 0 {
			a.denies = append(a.denies, fw)
			continue
		}
		a.priorities[fw.Name] = fw.Priority
		out = append(out, firewallGroup(fw))
	}
	return out, nil
}

// DeniedBy finds a deny rule of the network that applies to the instance,
// blocks source on port and comes before the allow rule by (the bastion
// rule when ""): a lower priority number, or the same one (a deny wins a
// tie).
func (a *gceAccess) DeniedBy(port int, source, by string) string {
	if by == "" {
		by = a.role.Name()
	}
	prio := a.priorityOf(by)
	for _, fw := range a.denies {
		if fw.Priority > prio {
			continue
		}
		deny := *fw
		deny.Allowed = asAllowed(fw.Denied)
		if platform.AllowedBy([]platform.SecurityGroup{firewallGroup(&deny)}, port, source) != "" {
			return fmt.Sprintf("firewall rule %s (priority %d)", fw.Name, fw.Priority)
		}
	}
	return ""
}

// priorityOf is the priority of an allow rule of priorities; a rule that is
// not there yet gets the default one.
func (a *gceAccess) priorityOf(name string) int64 {
	if p, ok := a.priorities[name]; ok {
		return p
	}
	return defaultFirewallPriority
}

// GroupDetail reports the priority of the bastion rule.
func (a *gceAccess) GroupDetail() (string, map[string]string) {
	p := a.priorityOf(a.role.Name())
	return priorityLabel(p), ruleAttrs(p, nil, nil)
}

func (a *gceAccess) FindGroup(ctx context.Context, name string, port int) (*app.AccessGroup, error) {
	names := a.ruleNames()
	found := make([]*compute.Firewall, len(names))
	for i, n := range names {
		fw, err := a.c.findFirewall(ctx, n)
		if err != nil {
			return nil, err
		}
		found[i] = fw
	}
	a.ruleName = ""
	for i, fw := range found {
		if fw != nil && lastSegment(fw.Network) == a.network {
			return a.group(fw, name, port)
		}
		if fw == nil && a.ruleName == "" {
			a.ruleName = names[i]
		}
	}
	if a.ruleName == "" {
		return nil, fmt.Errorf("firewall rules %s belong to other networks than %s: rename one, or pass --access=false", strings.Join(names, " and "), a.network)
	}
	return nil, nil
}

// group reads the bastion rule fw of the network; a rule polyctl did not
// create, or one that cannot let traffic in on port, is refused.
func (a *gceAccess) group(fw *compute.Firewall, name string, port int) (*app.AccessGroup, error) {
	if !platform.IsAccessMap(fw.Description) {
		return nil, fmt.Errorf("firewall rule %s of network %s is not polyctl's (its description does not start with %q), so polyctl leaves it alone: rename it, or pass --access=false",
			fw.Name, a.network, platform.FormatAccessMap(nil))
	}
	if fw.Direction != dirIngress || fw.Disabled || len(fw.Denied) > 0 {
		return nil, fmt.Errorf("firewall rule %s of network %s is no longer an enabled ingress allow rule: delete it (polyctl creates it again), or pass --access=false", fw.Name, a.network)
	}
	if !allowsPort(fw, port) {
		return nil, fmt.Errorf("firewall rule %s of network %s no longer allows tcp:%d: delete it (polyctl creates it again), or pass --access=false", fw.Name, a.network, port)
	}
	if !slices.Contains(fw.TargetTags, name) {
		return nil, fmt.Errorf("firewall rule %s of network %s does not target the network tag %s: delete it (polyctl creates it again), or pass --access=false", fw.Name, a.network, name)
	}
	a.ruleName = fw.Name
	if a.priorities != nil {
		a.priorities[name] = fw.Priority
	}
	return &app.AccessGroup{ID: fw.Name, Name: name, Entries: platform.AccessEntriesOf(fw.SourceRanges, fw.Description)}, nil
}

// allowsPort reports whether a rule's allowed list lets TCP traffic reach
// port (from any source).
func allowsPort(fw *compute.Firewall, port int) bool {
	any4 := &compute.Firewall{Allowed: fw.Allowed, SourceRanges: []string{"0.0.0.0/0"}}
	for _, r := range firewallGroup(any4).Ingress {
		if platform.RuleAllows(r, port, netip.IPv4Unspecified()) {
			return true
		}
	}
	return false
}

// sourcesOf are the sources of entries, without repeats.
func sourcesOf(entries []platform.AccessEntry) []string {
	var out []string
	for _, e := range entries {
		if !slices.Contains(out, e.Source) {
			out = append(out, e.Source)
		}
	}
	return out
}

func (a *gceAccess) CreateGroup(ctx context.Context, name string, port int, entries []platform.AccessEntry) (string, error) {
	fw := &compute.Firewall{
		Name:         a.ruleName,
		Network:      a.c.networkPath(a.network),
		Direction:    dirIngress,
		Priority:     a.priorityOf(name),
		Allowed:      []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: []string{strconv.Itoa(port)}}},
		SourceRanges: sourcesOf(entries),
		TargetTags:   []string{name},
		Description:  platform.FormatAccessMapWithin(entries, maxAccessDescription),
	}
	if err := a.c.insertFirewall(ctx, fw, true); err != nil {
		if !alreadyExists(err) {
			return "", err
		}
		// Another run created the rule since FindGroup read none: add
		// this machine's entries to it, as to a rule found.
		have, ferr := a.c.findFirewall(ctx, a.ruleName)
		if ferr != nil || have == nil || lastSegment(have.Network) != a.network {
			return "", err
		}
		g, gerr := a.group(have, name, port)
		if gerr != nil {
			return "", gerr
		}
		d := platform.DiffAccess(g.Entries, platform.AccessSource{Owner: ownerOf(entries), Sources: sourcesOf(entries)})
		if !d.Changes() {
			return g.ID, nil
		}
		return g.ID, a.UpdateGroup(ctx, *g, port, d.Add, d.Remove)
	}
	return a.ruleName, nil
}

// ownerOf is the owner of entries one machine wants.
func ownerOf(entries []platform.AccessEntry) string {
	if len(entries) == 0 {
		return ""
	}
	return entries[0].Owner
}

// UpdateGroup writes the whole list at once (the port is never closed in
// between), re-read first so that an entry another machine added since
// FindGroup is kept.
func (a *gceAccess) UpdateGroup(ctx context.Context, g app.AccessGroup, port int, add, remove []platform.AccessEntry) error {
	fw, err := a.c.getFirewall(ctx, g.ID)
	if err != nil {
		return err
	}
	have := platform.AccessEntriesOf(fw.SourceRanges, fw.Description)
	var entries []platform.AccessEntry
	seen := map[string]bool{}
	for _, e := range (platform.AccessDiff{Add: add, Remove: remove}).Apply(have) {
		if !seen[e.Source] {
			seen[e.Source] = true
			entries = append(entries, e)
		}
	}
	return a.c.patchFirewall(ctx, g.ID, &compute.Firewall{SourceRanges: sourcesOf(entries),
		Description: platform.FormatAccessMapWithin(entries, maxAccessDescription)}, true)
}

func (a *gceAccess) Attachment(g app.AccessGroup) (bool, error) {
	if slices.Contains(a.tags, g.Name) {
		return true, nil
	}
	if len(a.tags) < maxInstanceTags {
		return false, nil
	}
	if a.inst == nil {
		return false, app.UsageErrf("the new instance would have %d network tags, more than the %d Compute Engine allows: pass fewer --tag, or --access=false",
			len(a.tags)+1, maxInstanceTags)
	}
	return false, fmt.Errorf("instance %s already has %d network tags, the most Compute Engine allows, so %s cannot be added: remove one first",
		a.inst.Name, len(a.tags), g.Name)
}

// Attach adds the network tag, keeping the instance's other tags.
func (a *gceAccess) Attach(ctx context.Context, g app.AccessGroup) error {
	step := a.c.EnsureInstanceTag(a.zone, a.inst, g.Name, true, a.timeout, func(in *compute.Instance) {
		storeInstance(ctx, a.rt, a.c, a.profile, in)
	})
	if step.Apply == nil {
		return nil
	}
	_, err := step.Apply(ctx)
	if err == nil {
		a.tags = append(a.tags, g.Name)
	}
	return err
}

// createAccess adds to plan the steps that open the login port of a new
// instance on network with tags and the service account sa ("default":
// the project's default one), and returns the tags it is created with:
// tags plus the bastion rule's target tag when it needs it.
func createAccess(ctx context.Context, rt *app.Runtime, plan *platform.Plan, c *client, profile, zone, network string, tags []string, sa string, windows bool) ([]string, error) {
	src, ok := rt.CreateAccessSource(ctx, computeInstanceTree)
	if !ok {
		return tags, nil
	}
	be := &gceAccess{rt: rt, c: c, profile: profile, zone: zone, network: network, role: platform.BastionRoleFor(windows),
		tags: tags, timeout: app.DefaultWaitTimeout}
	if sa = strings.TrimSpace(sa); sa == "default" {
		be.defaultSA = true
	} else if sa != "" {
		be.serviceAccounts = []string{sa}
	}
	ap, err := app.AddAccessSteps(ctx, plan, app.AccessRequest{Backend: be, Windows: windows, Source: src})
	if err != nil || !ap.Needed || ap.Attached {
		return tags, err
	}
	return append(slices.Clone(tags), ap.Name), nil
}

// existingAccess is the backend of an instance that exists.
func existingAccess(rt *app.Runtime, l *locatedInstance) (*gceAccess, error) {
	if len(l.inst.NetworkInterfaces) == 0 {
		return nil, fmt.Errorf("%w: instance %s has no network interface", platform.ErrNotSupported, l.label())
	}
	var tags, sas []string
	if l.inst.Tags != nil {
		tags = slices.Clone(l.inst.Tags.Items)
	}
	for _, s := range l.inst.ServiceAccounts {
		if s != nil {
			sas = append(sas, s.Email)
		}
	}
	// A Shared VPC network belongs to its host project, whose firewall
	// rules polyctl does not read or write from the instance's project.
	network := l.inst.NetworkInterfaces[0].Network
	if p := projectOfURL(network); p != "" && p != l.c.project {
		return nil, fmt.Errorf("%w: instance %s is on network %s of project %s (Shared VPC), and polyctl opens the login port only in a network of the instance's own project %s: open it with a firewall rule of %s",
			platform.ErrNotSupported, l.label(), lastSegment(network), p, l.c.project, p)
	}
	windows := instanceWindows(l.inst)
	return &gceAccess{rt: rt, c: l.c, profile: l.profile, zone: l.zone, network: lastSegment(network),
		role: platform.BastionRoleFor(windows), inst: l.inst, tags: tags, serviceAccounts: sas, timeout: app.DefaultWaitTimeout}, nil
}

// `gcp compute instance access` opens the login port of an existing
// instance.
func computeAccessCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	return app.AccessCommand(rt, app.InstanceAccessCommand{
		Platform: platform.GCP,
		Tree:     computeInstanceTree,
		Detail: `The group is a firewall rule of the instance's network that targets
the network tag of the same name; the instance gets that tag next to
its other tags. The rule takes IPv4 addresses only.`,
		Flags: func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
		},
		Resolve: func(ctx context.Context, arg string) (*app.AccessInstance, error) {
			if arg == "" {
				args, err := instanceArg(ctx, rt, nil, zone, "GCP instance", nil)
				if err != nil {
					return nil, err
				}
				arg = args[0]
			}
			l, err := resolveInstance(ctx, rt, arg, zone, true)
			if err != nil {
				return nil, err
			}
			be, err := existingAccess(rt, l)
			if err != nil {
				return nil, err
			}
			return &app.AccessInstance{Name: l.name(), ID: strconv.FormatUint(l.inst.Id, 10), Target: l.target(),
				Windows: be.role == platform.BastionRDP, Backend: be}, nil
		},
	})
}

// projectOfURL is the project of a resource URL or path
// (".../projects/<p>/global/networks/<n>"), "" when it names none.
func projectOfURL(u string) string {
	_, rest, ok := strings.Cut(u, "projects/")
	if !ok {
		return ""
	}
	p, _, _ := strings.Cut(rest, "/")
	return p
}
