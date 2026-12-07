package aliyun

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// maxInstanceGroups is the default quota of security groups an ECS
// instance (its primary network interface) joins.
const maxInstanceGroups = 5

// ecsAccess is the app.AccessBackend of one ECS instance: the bastion
// security group of its VPC (polyctl-bastion-ssh / -rdp), tagged
// polyctl:managed=true, one ingress rule per machine, the machine named in
// the rule's description.
type ecsAccess struct {
	rt *app.Runtime
	s  *ecsScope
	// vpc is the instance's VPC; "" while this run is still to create it.
	vpc func() string
	// groups are the ids of the instance's groups that exist; planned
	// are the rules this run gives its group (a group it creates, or the
	// rules it adds to one), as the instance will have them.
	groups  []string
	planned []platform.SecurityGroup
	// count is how many groups the instance has (at create: will have).
	count int
	// instanceID is "" at create; label names an existing one.
	instanceID, label string
	// ruleIDs are the rule ids of each entry (source and owner) of the
	// group FindGroup read: ECS keeps two rules of one source at different
	// priorities, and revoking one machine's entry leaves the other's.
	ruleIDs map[platform.AccessEntry][]string
	// ipv6 says the instance has an IPv6 address (polyctl creates none).
	ipv6 bool
	// groupType is the type of the instance's groups ("normal" or
	// "enterprise"), read by InstanceGroups; "" when it has none yet (a
	// group this run creates is normal). ECS does not put an instance in
	// groups of both types, so the bastion group must be of this one.
	groupType string
	// weighed are the ingress rules of the instance's groups with their
	// policy and priority, read by InstanceGroups: ECS weighs the rules of
	// all of an instance's groups together.
	weighed []weighedRule
}

// weighedRule is a rule of one of the instance's groups as DeniedBy weighs
// it.
type weighedRule struct {
	// group names the group as platform.AllowedBy does: its name, else
	// its id.
	group    string
	rule     platform.SecurityGroupRule
	drop     bool
	priority int
}

var (
	_ app.AccessBackend      = (*ecsAccess)(nil)
	_ app.AccessSourceFilter = (*ecsAccess)(nil)
	_ app.AccessDenier       = (*ecsAccess)(nil)
)

func (a *ecsAccess) AccessSource(src platform.AccessSource) (platform.AccessSource, error) {
	label := "the new instance"
	if a.instanceID != "" {
		label = "instance " + a.label
	}
	return app.InstanceAccessSource(src, a.ipv6, label)
}

func (a *ecsAccess) Kind() string { return "security-group" }

func (a *ecsAccess) InstanceGroups(ctx context.Context) ([]platform.SecurityGroup, error) {
	out := slices.Clone(a.planned)
	a.weighed = nil
	for _, g := range a.planned {
		// This run writes them at the default priority.
		for _, r := range g.Ingress {
			a.weighed = append(a.weighed, weighedRule{group: g.Name, rule: r, priority: sgPriorityDefault})
		}
	}
	if len(a.groups) == 0 {
		return out, nil
	}
	ids, err := json.Marshal(a.groups)
	if err != nil {
		return nil, err
	}
	sgs, err := a.s.c.listSecurityGroups(ctx, a.s.region, "", "", string(ids))
	if err != nil {
		return nil, err
	}
	for _, sg := range sgs {
		if sg.Type != "" {
			a.groupType = sg.Type
		}
		rules, err := a.s.c.securityGroupRules(ctx, a.s.region, sg.ID)
		if err != nil {
			return nil, err
		}
		g := platform.SecurityGroup{ID: sg.ID, Name: sg.Name, VPC: sg.VPC, Region: a.s.region}
		label := nameOr(sg.Name, sg.ID)
		for _, r := range rules {
			pr, ok := ruleOf(r)
			if !ok {
				continue
			}
			drop := r.Policy != "accept"
			a.weighed = append(a.weighed, weighedRule{group: label, rule: pr, drop: drop, priority: rulePriority(r.Priority)})
			if !drop {
				g.Ingress = append(g.Ingress, pr)
			}
		}
		out = append(out, g)
	}
	return out, nil
}

// rulePriority is the priority ECS gives a rule: 1 (first) when unset.
func rulePriority(p int) int {
	if p <= 0 {
		return sgPriorityDefault
	}
	return p
}

// DeniedBy finds a drop rule of the instance's groups that blocks source
// on port ahead of the accept rules of the group by that let it in (the
// bastion rule, at the default priority, when ""): a lower priority number,
// or the same one (a drop wins a tie).
func (a *ecsAccess) DeniedBy(port int, source, by string) string {
	p, err := netip.ParsePrefix(source)
	if err != nil {
		return ""
	}
	prio := sgPriorityDefault
	if by != "" {
		prio = -1
		for _, w := range a.weighed {
			if !w.drop && w.group == by && platform.RuleAllows(w.rule, port, p.Addr()) && (prio < 0 || w.priority < prio) {
				prio = w.priority
			}
		}
		if prio < 0 {
			return ""
		}
	}
	for _, w := range a.weighed {
		if w.drop && w.priority <= prio && platform.RuleAllows(w.rule, port, p.Addr()) {
			return fmt.Sprintf("security group rule %s %s drop of %s (priority %d)", w.rule.Protocol, w.rule.Source, w.group, w.priority)
		}
	}
	return ""
}

// platformRule maps a stored rule that lets traffic in; a drop rule or one
// polyctl cannot read maps nothing.
func platformRule(r sgRule) (platform.SecurityGroupRule, bool) {
	if r.Policy != "accept" {
		return platform.SecurityGroupRule{}, false
	}
	return ruleOf(r)
}

// ruleOf maps a stored rule whatever its policy; one polyctl cannot read
// maps nothing.
func ruleOf(r sgRule) (platform.SecurityGroupRule, bool) {
	proto := r.Protocol
	if proto == "icmpv6" {
		proto = "icmp"
	}
	src, kind, err := platform.ParseRuleSource(r.Source)
	if err != nil {
		return platform.SecurityGroupRule{}, false
	}
	from, to := -1, -1
	switch proto {
	case "tcp", "udp":
		var ok bool
		if from, to, ok = parsePortRange(r.Port); !ok {
			return platform.SecurityGroupRule{}, false
		}
	case "icmp", "all":
	default:
		return platform.SecurityGroupRule{}, false
	}
	return platform.SecurityGroupRule{Protocol: proto, FromPort: from, ToPort: to, Source: src, SourceType: kind, Description: r.Description}, true
}

// plannedGroup is a group as the rules this run gives it make it.
func plannedGroup(name string, rules []platform.IngressRule) platform.SecurityGroup {
	g := platform.SecurityGroup{Name: name}
	for _, r := range rules {
		g.Ingress = append(g.Ingress, platform.SecurityGroupRule{Protocol: r.Protocol, FromPort: r.FromPort, ToPort: r.ToPort,
			Source: r.Source, SourceType: r.SourceKind})
	}
	return g
}

func (a *ecsAccess) FindGroup(ctx context.Context, name string, port int) (*app.AccessGroup, error) {
	vpc := a.vpc()
	if vpc == "" {
		return nil, nil
	}
	found, err := a.s.c.findSecurityGroups(ctx, a.s.region, name, vpc)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	var sg *securityGroup
	for i := range found {
		if found[i].managed {
			sg = &found[i]
			break
		}
	}
	if sg == nil {
		return nil, fmt.Errorf("security group %s (%s) of %s is not polyctl's (no tag %s=true), so polyctl leaves it alone: rename it, or pass --access=false",
			name, found[0].ID, vpc, managedTag)
	}
	if t := sgType(sg.Type); a.groupType != "" && t != sgType(a.groupType) {
		return nil, fmt.Errorf("%w: security group %s (%s) of %s is a %s security group and the instance is in %s ones, which ECS does not mix: open the port in one of the instance's groups and pass --access=false",
			platform.ErrNotSupported, name, sg.ID, vpc, sgTypeLabel(t), sgTypeLabel(sgType(a.groupType)))
	}
	storeSG(ctx, a.rt, a.s, *sg)
	rules, err := a.s.c.securityGroupRules(ctx, a.s.region, sg.ID)
	if err != nil {
		return nil, err
	}
	g := &app.AccessGroup{ID: sg.ID, Name: sg.Name}
	a.ruleIDs = map[platform.AccessEntry][]string{}
	for _, r := range rules {
		pr, ok := platformRule(r)
		if !ok || pr.Protocol != "tcp" || pr.FromPort != port || pr.ToPort != port ||
			(pr.SourceType != platform.SourceIPv4 && pr.SourceType != platform.SourceIPv6) {
			continue
		}
		e := platform.AccessEntry{Source: pr.Source, Owner: platform.AccessOwner(r.Description)}
		if _, dup := a.ruleIDs[e]; !dup {
			g.Entries = append(g.Entries, e)
		}
		a.ruleIDs[e] = append(a.ruleIDs[e], r.ID)
	}
	return g, nil
}

func (a *ecsAccess) CreateGroup(ctx context.Context, name string, port int, entries []platform.AccessEntry) (string, error) {
	id, err := a.s.c.createSecurityGroupTagged(ctx, a.s.region, name, a.vpc(),
		"polyctl: tcp "+strconv.Itoa(port)+" from the machines the rule descriptions name", a.groupType, true)
	if err != nil {
		return "", err
	}
	err = a.add(ctx, id, port, entries, true)
	refreshSG(ctx, a.rt, a.s, id)
	return id, err
}

func (a *ecsAccess) UpdateGroup(ctx context.Context, g app.AccessGroup, port int, add, remove []platform.AccessEntry) error {
	if err := a.add(ctx, g.ID, port, add, false); err != nil {
		return err
	}
	var ids []string
	for _, e := range remove {
		ids = append(ids, a.ruleIDs[e]...)
	}
	return a.s.c.revokeIngress(ctx, a.s.region, g.ID, ids)
}

// add authorizes entries, each with its owner as the description.
func (a *ecsAccess) add(ctx context.Context, id string, port int, entries []platform.AccessEntry, justCreated bool) error {
	role := platform.BastionRole{Port: port}
	for _, e := range entries {
		r, err := role.Rule(e.Source)
		if err != nil {
			return err
		}
		if err := a.s.c.authorizeIngress(ctx, a.s.region, id, []platform.IngressRule{r}, sgPriorityDefault, e.Owner, justCreated); err != nil {
			return err
		}
	}
	return nil
}

func (a *ecsAccess) Attachment(g app.AccessGroup) (bool, error) {
	if g.ID != "" && slices.Contains(a.groups, g.ID) {
		return true, nil
	}
	if a.instanceID == "" {
		if a.count+1 > maxInstanceGroups {
			return false, app.UsageErrf("the new instance would have %d security groups, more than the default quota of %d: pass --access=false",
				a.count+1, maxInstanceGroups)
		}
		return false, nil
	}
	if a.count >= maxInstanceGroups {
		return false, fmt.Errorf("instance %s already has %d security groups (%s), the default quota, so %s cannot be added: take it out of one in Alibaba Cloud first or raise the quota",
			a.label, a.count, strings.Join(a.groups, ", "), g.Name)
	}
	return false, nil
}

func (a *ecsAccess) Attach(ctx context.Context, g app.AccessGroup) error {
	if err := a.s.c.joinSecurityGroup(ctx, a.s.region, a.instanceID, g.ID); err != nil {
		return err
	}
	a.groups = append(a.groups, g.ID)
	a.count++
	refreshInstance(a.rt, ctx, a.s.c, a.s.profile, a.s.region, a.instanceID)
	return nil
}

// newInstanceAccess adds to plan the steps that open the login port of a
// new instance in vpc (read when the steps run: this run may create it)
// whose group is group (nil: this run creates it) and gets the rules
// planned from this run, named plannedName. It returns the groups the
// instance joins besides its group once the steps ran; nil when it needs
// none (the port is open to this machine already, or the address is not
// known).
func newInstanceAccess(ctx context.Context, rt *app.Runtime, plan *platform.Plan, s *ecsScope, vpc func() string, group *securityGroup,
	plannedName string, planned []platform.IngressRule, windows bool) (func() []string, error) {
	src, ok := rt.CreateAccessSource(ctx, ecsInstanceTree)
	if !ok {
		return nil, nil
	}
	be := &ecsAccess{rt: rt, s: s, vpc: vpc, count: 1}
	if group != nil {
		be.groups = []string{group.ID}
	} else {
		// The group this run creates is a basic one.
		be.groupType = "normal"
	}
	if len(planned) > 0 {
		be.planned = []platform.SecurityGroup{plannedGroup(plannedName, planned)}
	}
	ap, err := app.AddAccessSteps(ctx, plan, app.AccessRequest{Backend: be, Windows: windows, Source: src})
	if err != nil || !ap.Needed || ap.Attached {
		return nil, err
	}
	return func() []string { return []string{plan.ID(ap.Resource)} }, nil
}

// existingAccess is the backend of an existing instance.
func existingAccess(rt *app.Runtime, s *ecsScope, in *Instance) (*ecsAccess, error) {
	label := nameOr(in.Name, in.ID)
	if in.Name != "" && in.Name != in.ID {
		label += " (" + in.ID + ")"
	}
	if in.VpcID == "" {
		return nil, fmt.Errorf("%w: instance %s is not in a VPC, and polyctl opens the login port through a security group of the VPC", platform.ErrNotSupported, label)
	}
	vpc := in.VpcID
	return &ecsAccess{rt: rt, s: s, vpc: func() string { return vpc }, groups: slices.Clone(in.SecurityGroupIDs),
		count: len(in.SecurityGroupIDs), instanceID: in.ID, label: label, ipv6: instanceHasIPv6(*in)}, nil
}

// `aliyun ecs instance access` opens the login port of an existing
// instance.
func ecsAccessCmd(rt *app.Runtime) *cobra.Command {
	var region string
	return app.AccessCommand(rt, app.InstanceAccessCommand{
		Platform: platform.Aliyun,
		Tree:     ecsInstanceTree,
		Detail: `The group is a security group of the instance's VPC, tagged
polyctl:managed=true, joined next to the instance's other groups.`,
		Flags: func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&region, "region", "", instanceRegionFlag)
		},
		Resolve: func(ctx context.Context, arg string) (*app.AccessInstance, error) {
			if arg == "" {
				args, err := instanceArg(ctx, rt, nil, region, "instance", nil)
				if err != nil {
					return nil, err
				}
				arg = args[0]
			}
			s, in, err := resolveECSInstance(ctx, rt, arg, region)
			if err != nil {
				return nil, err
			}
			be, err := existingAccess(rt, s, in)
			if err != nil {
				return nil, err
			}
			return &app.AccessInstance{Name: in.Name, ID: in.ID, Target: s.target(), Windows: windowsInstance(*in), Backend: be}, nil
		},
	})
}

// instanceHasIPv6 reports whether an instance has an IPv6 address.
func instanceHasIPv6(in Instance) bool {
	for _, n := range in.Interfaces {
		if len(n.IPv6) > 0 {
			return true
		}
	}
	return false
}

// sgType is a group type as ECS names it, "normal" when empty.
func sgType(t string) string {
	if t == "" {
		return "normal"
	}
	return t
}

// sgTypeLabel names a group type in a message.
func sgTypeLabel(t string) string {
	if t == "enterprise" {
		return "advanced (enterprise)"
	}
	return "basic"
}
