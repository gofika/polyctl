package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// `gcp compute instance firewall` lists the firewall rules that apply to
// the network interfaces of an instance in the order Google Cloud
// evaluates them, and with --port works out the verdict: the addresses
// the traffic is allowed from (to, for egress) and denied from.
//
// The rules come from instances.getEffectiveFirewalls, per interface: the
// VPC firewall rules of its network and the firewall policies that apply
// to it. Google Cloud evaluates them in stages:
//
//	hierarchical policies (the organization, then the folders, top down)
//	system policies
//	VPC firewall rules           ┐ the network policies come first when
//	network policy (global)      │ the network's enforcement order is
//	network policy (regional)    ┘ BEFORE_CLASSIC_FIREWALL
//	implied rules (deny ingress, allow egress)
//
// Within a policy the matching rule with the lowest priority number
// decides: allow and deny end the evaluation, goto_next goes on to the
// next stage, and so does a policy without a matching rule. Among the VPC
// firewall rules the lowest priority number wins and a deny wins a tie.
// Where the system policies of type SYSTEM_GLOBAL go is not documented:
// they are taken to come before the SYSTEM_REGIONAL ones.

// Stages of the evaluation, as -o json names them.
const (
	stageHierarchical = "hierarchical_policy"
	stageSystem       = "system_policy"
	stageVPC          = "vpc_firewall"
	stageNetwork      = "network_policy"
	stageRegional     = "regional_network_policy"
	// stageUnknown is a policy of a type polyctl does not know, evaluated
	// after the network policies.
	stageUnknown = "policy"
	stageImplied = "implied"
)

// Actions of the rules, as the API names them.
const (
	actionAllow    = "allow"
	actionDeny     = "deny"
	actionGotoNext = "goto_next"
	actionInspect  = "apply_security_profile_group"
)

// The enforcement orders of a network.
const (
	orderAfterClassic  = "AFTER_CLASSIC_FIREWALL"
	orderBeforeClassic = "BEFORE_CLASSIC_FIREWALL"
)

// ------------------------------------------------------------ --port

// portQuery is what --port names: a protocol and, but for ICMP, one port.
type portQuery struct {
	proto string
	port  int
}

func (q portQuery) String() string {
	if q.port == 0 {
		return q.proto
	}
	return q.proto + ":" + strconv.Itoa(q.port)
}

// parsePortQuery reads --port: tcp:10800, udp:53, sctp:9, a port or the
// alias of one (tcp), or icmp.
func parsePortQuery(s string) (portQuery, error) {
	spec := strings.ToLower(strings.TrimSpace(s))
	bad := app.UsageErrf("--port %q: expected one port, such as tcp:10800, udp:53 or 443 (tcp), or icmp", s)
	proto, ports, ok := strings.Cut(spec, ":")
	if !ok {
		if spec == "icmp" {
			return portQuery{proto: "icmp"}, nil
		}
		proto, ports = "tcp", spec
	}
	switch proto {
	case "tcp", "udp", "sctp":
	default:
		return portQuery{}, bad
	}
	rs, err := platform.ParsePortSpec(ports)
	if err != nil || len(rs) != 1 || rs[0].From != rs[0].To || rs[0].From <= 0 {
		return portQuery{}, bad
	}
	return portQuery{proto: proto, port: rs[0].From}, nil
}

// l4Entry is one protocol a rule matches and its ports (none: all).
type l4Entry struct {
	proto string
	ports []string
}

// protoName is the name of an IP protocol a rule gives by name or number.
func protoName(p string) string {
	switch p = strings.ToLower(strings.TrimSpace(p)); p {
	case "1":
		return "icmp"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "132":
		return "sctp"
	}
	return p
}

func (e l4Entry) matches(q portQuery) bool {
	if p := protoName(e.proto); p != "all" && p != q.proto {
		return false
	}
	if q.port == 0 || len(e.ports) == 0 {
		return true
	}
	for _, spec := range e.ports {
		from, to, ranged := strings.Cut(strings.TrimSpace(spec), "-")
		f, err := strconv.Atoi(from)
		if err != nil {
			continue
		}
		t := f
		if ranged {
			if t, err = strconv.Atoi(to); err != nil {
				continue
			}
		}
		if q.port >= f && q.port <= t {
			return true
		}
	}
	return false
}

func (e l4Entry) String() string {
	if len(e.ports) == 0 {
		return protoName(e.proto)
	}
	return protoName(e.proto) + ":" + strings.Join(e.ports, ",")
}

// ------------------------------------------------------------ rules

// effectiveRule is one rule of `instance firewall`, as -o json prints it.
type effectiveRule struct {
	// Stage is where the rule is evaluated (stage* above); Policy is the
	// name of its firewall policy.
	Stage    string `json:"stage" yaml:"stage"`
	Policy   string `json:"policy,omitempty" yaml:"policy,omitempty"`
	Name     string `json:"name" yaml:"name"`
	Priority int64  `json:"priority" yaml:"priority"`
	// Action is allow, deny, goto_next or apply_security_profile_group.
	Action string `json:"action" yaml:"action"`
	// Protocols are the protocols and ports the rule matches: "tcp:80,443",
	// "udp", "all".
	Protocols []string `json:"protocols" yaml:"protocols"`
	// Sources (ingress) or Destinations (egress) are the address ranges
	// of the other end the rule matches, then what else it matches that
	// end by: tag <t>, service account <e>, fqdn <name>, region <code>,
	// threat intelligence <list>, address group <g>, secure tag <t>.
	Sources      []string `json:"sources,omitempty" yaml:"sources,omitempty"`
	Destinations []string `json:"destinations,omitempty" yaml:"destinations,omitempty"`
	// Conditions narrow the rule further, all of which must hold: the
	// ranges the rule names for the instance's own end ("destination
	// 10.0.0.0/8 or 10.0.0.5/32" for an ingress rule), which polyctl
	// compares with the internal address of the interface, and others such
	// as "source network type INTERNET", which it does not check.
	Conditions []string `json:"conditions,omitempty" yaml:"conditions,omitempty"`
	// Target says why the rule applies to the instance: all instances,
	// tag <t>, service account <e>, secure tag <t> or network <n>.
	Target               string `json:"target" yaml:"target"`
	SecurityProfileGroup string `json:"security_profile_group,omitempty" yaml:"security_profile_group,omitempty"`

	l4 []l4Entry
	// far are the address ranges of the other end as the rule gives them,
	// ranges the ones polyctl reads, peers the other matchers of that end.
	far    []string
	ranges []netip.Prefix
	peers  []string
	// near are the ranges of the instance's own end (none: every address),
	// nearText their condition.
	near     []netip.Prefix
	nearText string
	// unchecked are the conditions polyctl cannot tell the answer of.
	unchecked []string
	// opaque says why polyctl cannot evaluate the rule at all.
	opaque string
}

// setRanges reads the address ranges of the other end.
func (r *effectiveRule) setRanges(list []string) {
	for _, s := range list {
		s = strings.TrimSpace(s)
		r.far = append(r.far, s)
		if p, err := netip.ParsePrefix(s); err == nil {
			r.ranges = append(r.ranges, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			r.ranges = append(r.ranges, netip.PrefixFrom(a, a.BitLen()))
		} else {
			r.peers = append(r.peers, "range "+s)
		}
	}
}

func (r *effectiveRule) addPeers(kind string, values []string) {
	for _, v := range values {
		r.peers = append(r.peers, kind+" "+v)
	}
}

func (r *effectiveRule) addConditions(kind string, values ...string) {
	for _, v := range values {
		if v != "" && v != "UNSPECIFIED" {
			r.Conditions = append(r.Conditions, kind+" "+v)
			r.unchecked = append(r.unchecked, kind+" "+v)
		}
	}
}

// setNear reads the ranges of the instance's own end: the word "source" of
// an egress rule, "destination" of an ingress rule.
func (r *effectiveRule) setNear(word string, list []string) {
	if len(list) == 0 {
		return
	}
	r.near = endOf(list, nil, nil).ranges
	r.nearText = word + " " + strings.Join(list, " or ")
	r.Conditions = append(r.Conditions, r.nearText)
}

// ownEnd is the end of the traffic that a network interface is.
type ownEnd struct {
	// addrs are its internal addresses, which the firewall evaluates.
	addrs []netip.Addr
	// aliases are its alias IP ranges, and forwards says that it may send
	// and receive for other addresses.
	aliases  []netip.Prefix
	forwards bool
	// fronts reads the addresses of the forwarding rules that pass traffic
	// on unchanged to instances of its network, of which it may be one;
	// known is false when they cannot be read. nil: they play no part.
	fronts func() (list []netip.Prefix, known bool)
}

// fronted reports whether near holds an address of such a forwarding rule,
// or may.
func (o ownEnd) fronted(near []netip.Prefix) bool {
	if o.fronts == nil {
		return false
	}
	list, known := o.fronts()
	return !known || slices.ContainsFunc(list, func(f netip.Prefix) bool { return slices.ContainsFunc(near, f.Overlaps) })
}

// passesThrough reports a forwarding rule whose traffic reaches the
// instances with the address of the rule as its destination: one of a
// passthrough load balancer or of protocol forwarding, not of a proxy.
func passesThrough(fr *compute.ForwardingRule) bool {
	if fr.Target != "" {
		return strings.Contains(fr.Target, "/targetInstances/") || strings.Contains(fr.Target, "/targetPools/")
	}
	return fr.LoadBalancingScheme == "INTERNAL" || fr.LoadBalancingScheme == "EXTERNAL"
}

func ownEndOf(in *compute.Instance, nic *compute.NetworkInterface) ownEnd {
	o := ownEnd{forwards: in.CanIpForward}
	own := []string{nic.NetworkIP, nic.Ipv6Address}
	for _, ac := range nic.Ipv6AccessConfigs {
		if ac != nil {
			own = append(own, ac.ExternalIpv6)
		}
	}
	for _, s := range own {
		if a, err := netip.ParseAddr(s); err == nil {
			o.addrs = append(o.addrs, a)
		}
	}
	for _, al := range nic.AliasIpRanges {
		if al != nil {
			o.aliases = append(o.aliases, endOf([]string{al.IpCidrRange}, nil, nil).ranges...)
		}
	}
	return o
}

// settle compares the ranges the rule names for the instance's own end with
// that end, and reports whether the rule can match its traffic. What only
// an alias range, forwarded traffic or that of a forwarding rule could match
// is left unchecked.
func (r *effectiveRule) settle(o ownEnd) bool {
	if r.nearText == "" || slices.ContainsFunc(o.addrs, func(a netip.Addr) bool {
		return slices.ContainsFunc(r.near, func(p netip.Prefix) bool { return p.Contains(a) })
	}) {
		return true
	}
	if len(o.addrs) > 0 && !o.forwards && !slices.ContainsFunc(o.aliases, func(al netip.Prefix) bool { return slices.ContainsFunc(r.near, al.Overlaps) }) &&
		!o.fronted(r.near) {
		return false
	}
	r.unchecked = append(r.unchecked, r.nearText)
	return true
}

// finish fills what -o json prints from what the rule matches. A rule
// that names nothing of the other end matches every address.
func (r *effectiveRule) finish(egress bool) {
	if len(r.l4) == 0 {
		r.l4 = []l4Entry{{proto: "all"}}
	}
	for _, e := range r.l4 {
		r.Protocols = append(r.Protocols, e.String())
	}
	if len(r.ranges) == 0 && len(r.peers) == 0 {
		r.setRanges([]string{"0.0.0.0/0", "::/0"})
	}
	far := append(slices.Clone(r.far), r.peers...)
	if egress {
		r.Destinations = far
	} else {
		r.Sources = far
	}
}

func (r *effectiveRule) matchesPort(q portQuery) bool {
	return slices.ContainsFunc(r.l4, func(e l4Entry) bool { return e.matches(q) })
}

type ruleMatch int

const (
	matchNo ruleMatch = iota
	// matchMaybe is a rule that might match: by what polyctl cannot turn
	// into addresses, or under conditions it does not check.
	matchMaybe
	matchYes
)

// ruleRef names a rule in a note.
func ruleRef(r *effectiveRule) string {
	what := fmt.Sprintf("(priority %d, %s)", r.Priority, r.Action)
	switch {
	case r.Stage == stageImplied:
		return "the implied rule " + what
	case r.Stage == stageVPC:
		return fmt.Sprintf("VPC firewall rule %s %s", r.Name, what)
	case r.Name != "":
		return fmt.Sprintf("rule %s of %s %s %s", r.Name, stageLabel(r.Stage), r.Policy, what)
	}
	return fmt.Sprintf("the rule of %s %s %s", stageLabel(r.Stage), r.Policy, what)
}

// stageLabel is a stage in words.
func stageLabel(stage string) string { return strings.ReplaceAll(stage, "_", " ") }

// vpcRule maps a VPC firewall rule that applies to the instance for the
// reason target.
func vpcRule(fw *compute.Firewall, target string) *effectiveRule {
	r := &effectiveRule{Stage: stageVPC, Name: fw.Name, Priority: fw.Priority, Action: actionAllow, Target: target}
	for _, a := range fw.Allowed {
		if a != nil {
			r.l4 = append(r.l4, l4Entry{a.IPProtocol, a.Ports})
		}
	}
	if len(fw.Denied) > 0 {
		r.Action, r.l4 = actionDeny, nil
		for _, d := range fw.Denied {
			if d != nil {
				r.l4 = append(r.l4, l4Entry{d.IPProtocol, d.Ports})
			}
		}
	}
	if fw.Direction == dirEgress {
		r.setRanges(fw.DestinationRanges)
		r.setNear("source", fw.SourceRanges)
	} else {
		r.setRanges(fw.SourceRanges)
		r.addPeers("tag", fw.SourceTags)
		r.addPeers("service account", fw.SourceServiceAccounts)
		r.setNear("destination", fw.DestinationRanges)
	}
	r.finish(fw.Direction == dirEgress)
	return r
}

// vpcTarget says why a VPC firewall rule applies to an instance with the
// network tags tags and the service accounts sas.
func vpcTarget(fw *compute.Firewall, tags, sas []string) string {
	if len(fw.TargetTags) == 0 && len(fw.TargetServiceAccounts) == 0 {
		return "all instances"
	}
	var parts []string
	for _, t := range fw.TargetTags {
		if slices.Contains(tags, t) {
			parts = append(parts, "tag "+t)
		}
	}
	for _, s := range fw.TargetServiceAccounts {
		if slices.Contains(sas, s) {
			parts = append(parts, "service account "+s)
		}
	}
	return strings.Join(parts, ", ")
}

// policyRule maps a rule of a firewall policy.
func policyRule(stage, policy string, pr *compute.FirewallPolicyRule, sas []string) *effectiveRule {
	r := &effectiveRule{Stage: stage, Policy: policy, Name: pr.RuleName, Priority: pr.Priority,
		Action: strings.ToLower(pr.Action), SecurityProfileGroup: pr.SecurityProfileGroup, Target: policyTarget(pr, sas)}
	m := pr.Match
	if m == nil {
		m = &compute.FirewallPolicyRuleMatcher{}
	}
	for _, c := range m.Layer4Configs {
		if c != nil {
			r.l4 = append(r.l4, l4Entry{c.IpProtocol, c.Ports})
		}
	}
	egress := pr.Direction == dirEgress
	if egress {
		r.setRanges(m.DestIpRanges)
		r.addPeers("fqdn", m.DestFqdns)
		r.addPeers("region", m.DestRegionCodes)
		r.addPeers("threat intelligence", m.DestThreatIntelligences)
		r.addPeers("address group", m.DestAddressGroups)
		r.setNear("source", m.SrcIpRanges)
		r.addConditions("destination network type", m.DestNetworkType)
		r.addConditions("destination network context", m.DestNetworkContext)
	} else {
		r.setRanges(m.SrcIpRanges)
		r.addPeers("fqdn", m.SrcFqdns)
		r.addPeers("region", m.SrcRegionCodes)
		r.addPeers("threat intelligence", m.SrcThreatIntelligences)
		r.addPeers("address group", m.SrcAddressGroups)
		for _, t := range m.SrcSecureTags {
			if t != nil {
				r.peers = append(r.peers, "secure tag "+t.Name)
			}
		}
		r.setNear("destination", m.DestIpRanges)
		r.addConditions("source network type", m.SrcNetworkType)
		r.addConditions("source network context", m.SrcNetworkContext)
		r.addConditions("source network", m.SrcNetworks...)
	}
	switch r.Action {
	case actionAllow, actionDeny, actionGotoNext, actionInspect:
	default:
		r.opaque = fmt.Sprintf("has the action %q, which polyctl does not know", pr.Action)
	}
	r.finish(egress)
	return r
}

// policyTarget says why a rule of a policy applies to an instance with
// the service accounts sas. getEffectiveFirewalls returns the rules that
// apply to the interface.
func policyTarget(pr *compute.FirewallPolicyRule, sas []string) string {
	var parts []string
	for _, s := range pr.TargetServiceAccounts {
		if slices.Contains(sas, s) {
			parts = append(parts, "service account "+s)
		}
	}
	if len(parts) == 0 {
		for _, s := range pr.TargetServiceAccounts {
			parts = append(parts, "service account "+s)
		}
	}
	for _, t := range pr.TargetSecureTags {
		if t != nil {
			parts = append(parts, "secure tag "+t.Name)
		}
	}
	for _, n := range pr.TargetResources {
		parts = append(parts, "network "+lastSegment(n))
	}
	if len(parts) == 0 {
		return "all instances"
	}
	return strings.Join(parts, ", ")
}

// ignoredPolicyRule reports a rule that never applies to an instance: one
// for load balancers (targetType other than INSTANCES), or one whose
// target secure tags are all INEFFECTIVE.
func ignoredPolicyRule(pr *compute.FirewallPolicyRule) bool {
	if pr.TargetType != "" && pr.TargetType != "INSTANCES" {
		return true
	}
	if len(pr.TargetSecureTags) == 0 {
		return false
	}
	for _, t := range pr.TargetSecureTags {
		if t != nil && t.State != "INEFFECTIVE" {
			return false
		}
	}
	return true
}

// impliedRule is the rule Google Cloud applies last.
func impliedRule(dir string, v4, v6 bool) *effectiveRule {
	r := &effectiveRule{Stage: stageImplied, Name: "implied-deny-ingress", Priority: 65535, Action: actionDeny, Target: "all instances"}
	if dir == dirEgress {
		r.Name, r.Action = "implied-allow-egress", actionAllow
	}
	var far []string
	if v4 {
		far = append(far, "0.0.0.0/0")
	}
	if v6 {
		far = append(far, "::/0")
	}
	r.setRanges(far)
	r.finish(dir == dirEgress)
	return r
}

// ------------------------------------------------------------ reading

// fwStage is one stage of the evaluation: a policy, the VPC firewall
// rules or the implied rules, its rules in the order it tries them.
type fwStage struct {
	kind     string
	policy   string
	rules    []*effectiveRule
	disabled []*effectiveRule
}

// nicFirewalls is what `instance firewall` shows of one network interface.
type nicFirewalls struct {
	Name       string `json:"name" yaml:"name"`
	Network    string `json:"network" yaml:"network"`
	InternalIP string `json:"internal_ip" yaml:"internal_ip"`
	ExternalIP string `json:"external_ip" yaml:"external_ip"`
	// EnforcementOrder is the networkFirewallPolicyEnforcementOrder of
	// the network, read when firewall policies of the network apply.
	EnforcementOrder string `json:"enforcement_order,omitempty" yaml:"enforcement_order,omitempty"`
	// PoliciesRead is false when the firewall policies could not be read
	// (no permission compute.instances.getEffectiveFirewalls): Rules holds
	// the VPC firewall rules alone.
	PoliciesRead bool             `json:"policies_read" yaml:"policies_read"`
	Rules        []effectiveRule  `json:"rules" yaml:"rules"`
	Disabled     []effectiveRule  `json:"disabled" yaml:"disabled"`
	Verdict      *firewallVerdict `json:"verdict,omitempty" yaml:"verdict,omitempty"`

	stages []fwStage
	v4, v6 bool
	// problems are what kept the reading short of the whole picture.
	problems []string
}

// instanceFirewalls is the output of `instance firewall`.
type instanceFirewalls struct {
	Instance string `json:"instance" yaml:"instance"`
	Zone     string `json:"zone" yaml:"zone"`
	Project  string `json:"project" yaml:"project"`
	Profile  string `json:"profile" yaml:"profile"`
	// Direction is ingress or egress; Port is --port.
	Direction  string         `json:"direction" yaml:"direction"`
	Port       string         `json:"port,omitempty" yaml:"port,omitempty"`
	Interfaces []nicFirewalls `json:"interfaces" yaml:"interfaces"`
}

// effectiveFirewalls reads the firewall rules and policies that apply to
// one network interface of an instance. The error is the API's, so that
// a missing permission can be told apart.
func (c *client) effectiveFirewalls(ctx context.Context, zone, instance, nic string) (*compute.InstancesGetEffectiveFirewallsResponse, error) {
	return c.compute.Instances.GetEffectiveFirewalls(c.project, zone, instance, nic).Context(ctx).Do()
}

// lacksPermission reports a 403 of a missing permission, not one of a
// disabled API or of a quota.
func lacksPermission(err error) bool {
	var ge *googleapi.Error
	if !errors.As(err, &ge) || ge.Code != http.StatusForbidden {
		return false
	}
	reason := googleReason(err)
	return reason != "accessNotConfigured" && !strings.Contains(ge.Message, "has not been used") && !strings.Contains(ge.Message, "is disabled") &&
		!isCapacity(reason) && !isCapacityMessage(ge.Message)
}

// sameNetwork reports whether two references name the same network.
func sameNetwork(a, b string) bool {
	if lastSegment(a) != lastSegment(b) {
		return false
	}
	pa, pb := projectOfURL(a), projectOfURL(b)
	return pa == "" || pb == "" || pa == pb
}

// readInstanceFirewalls reads the rules of every network interface of the
// instance for traffic of direction dir and, when q is set, of q alone.
func readInstanceFirewalls(ctx context.Context, l *locatedInstance, dir string, q *portQuery) (instanceFirewalls, error) {
	out := instanceFirewalls{Instance: l.name(), Zone: l.zone, Project: l.c.project, Profile: l.profile,
		Direction: strings.ToLower(dir), Interfaces: []nicFirewalls{}}
	if q != nil {
		out.Port = q.String()
	}
	if len(l.inst.NetworkInterfaces) == 0 {
		return out, fmt.Errorf("%w: instance %s has no network interface", platform.ErrNotSupported, l.label())
	}
	// Read only when a rule would be left out of the verdict.
	forwarding := sync.OnceValues(func() ([]component, error) {
		list, unreachable, err := l.c.listComponents(ctx, kindRule)
		return list, cmp.Or(err, unreachableListErr("forwarding rules", unreachable))
	})
	for i, nic := range l.inst.NetworkInterfaces {
		if nic == nil {
			continue
		}
		own := ownEndOf(l.inst, nic)
		if q != nil {
			own.fronts = func() (out []netip.Prefix, known bool) {
				list, err := forwarding()
				for _, v := range list {
					if fr := v.obj.(*compute.ForwardingRule); passesThrough(fr) && (fr.Network == "" || sameNetwork(fr.Network, nic.Network)) {
						out = append(out, endOf([]string{fr.IPAddress}, nil, nil).ranges...)
					}
				}
				return out, err == nil
			}
		}
		n, err := readNICFirewalls(ctx, l, nic, i, dir, q, own)
		if err != nil {
			return out, err
		}
		out.Interfaces = append(out.Interfaces, *n)
	}
	return out, nil
}

// nicName is the name of the network interface at index i.
func nicName(nic *compute.NetworkInterface, i int) string {
	if nic.Name != "" {
		return nic.Name
	}
	return fmt.Sprintf("nic%d", i)
}

// readNICFirewalls reads the rules of one network interface; own is the end
// of the traffic that it is.
func readNICFirewalls(ctx context.Context, l *locatedInstance, nic *compute.NetworkInterface, i int, dir string, q *portQuery, own ownEnd) (*nicFirewalls, error) {
	n := &nicFirewalls{Name: nicName(nic, i), Network: lastSegment(nic.Network), InternalIP: nic.NetworkIP, PoliciesRead: true,
		Rules: []effectiveRule{}, Disabled: []effectiveRule{},
		v4: nic.StackType != "IPV6_ONLY", v6: strings.Contains(nic.StackType, "IPV6") || nic.Ipv6Address != "" || len(nic.Ipv6AccessConfigs) > 0}
	for _, ac := range nic.AccessConfigs {
		if ac != nil && ac.NatIP != "" && n.ExternalIP == "" {
			n.ExternalIP = ac.NatIP
		}
	}
	resp, err := l.c.effectiveFirewalls(ctx, l.zone, l.inst.Name, n.Name)
	if err != nil {
		if !lacksPermission(err) {
			return nil, computeErr(err)
		}
		// The VPC firewall rules of the network are in its project (the
		// host project of a Shared VPC network).
		all, lerr := l.c.inProject(projectOfURL(nic.Network)).listFirewalls(ctx)
		if lerr != nil {
			return nil, lerr
		}
		n.PoliciesRead = false
		n.problems = append(n.problems, fmt.Sprintf("the firewall policies of %s of instance %s were not read (no permission compute.instances.getEffectiveFirewalls): the rules are the VPC firewall rules of network %s alone, and hierarchical or network firewall policies may allow or deny the traffic first",
			n.Name, l.name(), n.Network))
		resp = &compute.InstancesGetEffectiveFirewallsResponse{Firewalls: all}
	}
	var tags, sas []string
	if l.inst.Tags != nil {
		tags = l.inst.Tags.Items
	}
	for _, s := range l.inst.ServiceAccounts {
		if s != nil {
			sas = append(sas, s.Email)
		}
	}
	// Without --port every rule of the interface is listed, also one whose
	// ranges do not hold its address.
	keep := func(r *effectiveRule) bool {
		holds := r.settle(own)
		return q == nil || holds && r.matchesPort(*q)
	}

	vpc := fwStage{kind: stageVPC}
	target := &gceAccess{tags: tags, serviceAccounts: sas}
	for _, fw := range resp.Firewalls {
		if fw == nil || fw.Direction != dir || !sameNetwork(fw.Network, nic.Network) || !target.applies(fw) {
			continue
		}
		r := vpcRule(fw, vpcTarget(fw, tags, sas))
		switch {
		case !keep(r):
		case fw.Disabled:
			vpc.disabled = append(vpc.disabled, r)
		default:
			vpc.rules = append(vpc.rules, r)
		}
	}
	byVPCOrder := func(a, b *effectiveRule) int {
		if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
			return c
		}
		if (a.Action == actionDeny) != (b.Action == actionDeny) {
			if a.Action == actionDeny {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	}
	slices.SortStableFunc(vpc.rules, byVPCOrder)
	slices.SortStableFunc(vpc.disabled, byVPCOrder)

	var hierarchical, system, network, regional, unknown []fwStage
	var networkPrio, regionalPrio []int64
	for _, p := range resp.FirewallPolicys {
		if p == nil {
			continue
		}
		name := cmp.Or(p.ShortName, p.DisplayName, p.Name)
		st := fwStage{policy: name}
		for _, pr := range p.Rules {
			if pr == nil || pr.Direction != dir || ignoredPolicyRule(pr) {
				continue
			}
			r := policyRule("", name, pr, sas)
			switch {
			case !keep(r):
			case pr.Disabled:
				st.disabled = append(st.disabled, r)
			default:
				st.rules = append(st.rules, r)
			}
		}
		byPriority := func(a, b *effectiveRule) int { return cmp.Compare(a.Priority, b.Priority) }
		slices.SortStableFunc(st.rules, byPriority)
		slices.SortStableFunc(st.disabled, byPriority)
		switch p.Type {
		case "HIERARCHY":
			st.kind = stageHierarchical
			hierarchical = append(hierarchical, st)
		case "SYSTEM_GLOBAL":
			st.kind = stageSystem
			system = append([]fwStage{st}, system...)
		case "SYSTEM_REGIONAL":
			st.kind = stageSystem
			system = append(system, st)
		case "NETWORK":
			st.kind = stageNetwork
			network, networkPrio = insertByPriority(network, networkPrio, st, p.Priority)
		case "NETWORK_REGIONAL":
			st.kind = stageRegional
			regional, regionalPrio = insertByPriority(regional, regionalPrio, st, p.Priority)
		default:
			st.kind = stageUnknown
			unknown = append(unknown, st)
			n.problems = append(n.problems, fmt.Sprintf("firewall policy %s has the type %q, which polyctl does not know: it is taken to come after the network firewall policies", name, p.Type))
		}
	}
	policies := slices.Concat(network, regional)
	if len(policies) > 0 {
		n.EnforcementOrder = orderAfterClassic
		netw, err := l.c.inProject(projectOfURL(nic.Network)).network(ctx, lastSegment(nic.Network))
		switch {
		case err != nil:
			n.problems = append(n.problems, fmt.Sprintf("cannot read network %s (%v): its VPC firewall rules are taken to come before its firewall policies (%s, the default)", n.Network, err, orderAfterClassic))
		case netw.NetworkFirewallPolicyEnforcementOrder != "":
			n.EnforcementOrder = netw.NetworkFirewallPolicyEnforcementOrder
		}
	}
	stages := slices.Concat(hierarchical, system)
	if n.EnforcementOrder == orderBeforeClassic {
		stages = slices.Concat(stages, policies, []fwStage{vpc})
	} else {
		stages = slices.Concat(stages, []fwStage{vpc}, policies)
	}
	stages = append(slices.Concat(stages, unknown), fwStage{kind: stageImplied, rules: []*effectiveRule{impliedRule(dir, n.v4, n.v6)}})
	for i := range stages {
		for _, r := range stages[i].rules {
			r.Stage = stages[i].kind
			n.Rules = append(n.Rules, *r)
		}
		for _, r := range stages[i].disabled {
			r.Stage = stages[i].kind
			n.Disabled = append(n.Disabled, *r)
		}
	}
	n.stages = stages
	if q != nil {
		n.Verdict = verdictOf(n, dir, *q)
	}
	return n, nil
}

// insertByPriority adds the stage of a policy whose association has the
// priority prio, keeping the stages in priority order (lower first).
func insertByPriority(stages []fwStage, prios []int64, st fwStage, prio int64) ([]fwStage, []int64) {
	i := len(prios)
	for i > 0 && prios[i-1] > prio {
		i--
	}
	return slices.Insert(stages, i, st), slices.Insert(prios, i, prio)
}

// ------------------------------------------------------------ verdict

// firewallVerdict is the verdict of --port for one network interface.
type firewallVerdict struct {
	// Allowed, Denied and Inspected (sent to layer 7 inspection by
	// apply_security_profile_group) are the address ranges of the other
	// end. An address in two of them gets the action of the longer
	// prefix: 0.0.0.0/0 is in one of them, and holds every address the
	// others do not.
	Allowed   []string `json:"allowed" yaml:"allowed"`
	Denied    []string `json:"denied" yaml:"denied"`
	Inspected []string `json:"inspected" yaml:"inspected"`
	// Partial is true when the verdict leaves out rules polyctl cannot
	// evaluate, or the firewall policies were not read; Notes say which,
	// and what else to know.
	Partial bool     `json:"partial" yaml:"partial"`
	Notes   []string `json:"notes" yaml:"notes"`

	families []familyVerdict
}

// familyVerdict is the verdict for the addresses of one family: rest is
// the action of every address but those of except.
type familyVerdict struct {
	v6     bool
	rest   string
	except map[string][]netip.Prefix
}

// fwOutcome is how the evaluation ends for one address.
type fwOutcome struct {
	action string
	rule   *effectiveRule
	// maybe are the rules before rule that might match the address.
	maybe []*effectiveRule
}

// evaluate walks the stages for traffic whose other end is a. The implied
// stage matches every address.
func evaluate(stages []fwStage, a netip.Addr) fwOutcome {
	var maybe []*effectiveRule
	for _, st := range stages {
	rules:
		for _, r := range st.rules {
			switch r.matches(farEnd{addr: a}) {
			case matchNo:
				continue
			case matchMaybe:
				maybe = append(maybe, r)
				continue
			}
			if r.Action == actionGotoNext {
				break rules
			}
			return fwOutcome{action: r.Action, rule: r, maybe: maybe}
		}
	}
	return fwOutcome{action: actionDeny, maybe: maybe}
}

// verdictActions are the outcomes of the evaluation, in the order the
// verdict lists them.
var verdictActions = []string{actionAllow, actionDeny, actionInspect}

// verdictOf works out the verdict of the stages of n for each address
// family of the interface.
func verdictOf(n *nicFirewalls, dir string, q portQuery) *firewallVerdict {
	v := &firewallVerdict{Allowed: []string{}, Denied: []string{}, Inspected: []string{}, Notes: slices.Clone(n.problems)}
	v.Partial = len(n.problems) > 0
	var prefixes []netip.Prefix
	for _, st := range n.stages {
		for _, r := range st.rules {
			prefixes = append(prefixes, r.ranges...)
		}
	}
	implied := actionDeny
	if dir == dirEgress {
		implied = actionAllow
	}
	var maybe, inspect []*effectiveRule
	lists := map[string]*[]string{actionAllow: &v.Allowed, actionDeny: &v.Denied, actionInspect: &v.Inspected}
	for _, v6 := range []bool{false, true} {
		if v6 && !n.v6 || !v6 && !n.v4 {
			continue
		}
		type run struct {
			span   ipSpan
			action string
		}
		var runs []run
		size := map[string]*big.Int{}
		for _, s := range splitSpans(v6, prefixes) {
			o := evaluate(n.stages, s.lo)
			for _, r := range o.maybe {
				if !slices.Contains(maybe, r) {
					maybe = append(maybe, r)
				}
			}
			if o.action == actionInspect && !slices.Contains(inspect, o.rule) {
				inspect = append(inspect, o.rule)
			}
			if size[o.action] == nil {
				size[o.action] = new(big.Int)
			}
			size[o.action].Add(size[o.action], spanSize(s))
			if k := len(runs) - 1; k >= 0 && runs[k].action == o.action {
				runs[k].span.hi = s.hi
				continue
			}
			runs = append(runs, run{s, o.action})
		}
		// The action of the most addresses is said once, for the whole
		// family; a tie goes to the implied rule.
		fv := familyVerdict{v6: v6, rest: implied, except: map[string][]netip.Prefix{}}
		for _, a := range verdictActions {
			if size[a] != nil && (size[fv.rest] == nil || size[a].Cmp(size[fv.rest]) > 0) {
				fv.rest = a
			}
		}
		*lists[fv.rest] = append(*lists[fv.rest], familyRoot(v6).String())
		for _, r := range runs {
			if r.action != fv.rest {
				fv.except[r.action] = append(fv.except[r.action], spanPrefixes(r.span)...)
			}
		}
		for _, a := range verdictActions {
			for _, p := range fv.except[a] {
				*lists[a] = append(*lists[a], p.String())
			}
		}
		v.families = append(v.families, fv)
	}
	for _, r := range maybe {
		v.Partial = true
		v.Notes = append(v.Notes, maybeNote(r))
	}
	for _, r := range inspect {
		v.Notes = append(v.Notes, inspectNote(r))
	}
	if dir == dirEgress && q.proto == "tcp" && q.port == 25 {
		v.Notes = append(v.Notes, smtpNote)
	}
	return v
}

// smtpNote is the block Google Cloud lifts for a project by itself, once it
// sees a low risk of spam; only the console shows whether it did.
const smtpNote = "Google Cloud blocks egress to TCP port 25 of external IP addresses, whatever the rules allow, unless it lifted the block for the project (a banner on the console's VPC networks page says so)"

// inspectNote says that a rule leaves the decision to layer 7 inspection.
func inspectNote(r *effectiveRule) string {
	return fmt.Sprintf("%s sends the traffic to layer 7 inspection by security profile group %s, which allows or denies it",
		ruleRef(r), orNone(lastSegment(r.SecurityProfileGroup)))
}

// maybeNote says what of a rule polyctl left out of the verdict.
func maybeNote(r *effectiveRule) string {
	return ruleDoubt(r) + ": the verdict counts it as not matching"
}

// ruleDoubt says what of a rule polyctl cannot evaluate.
func ruleDoubt(r *effectiveRule) string {
	var parts []string
	if r.opaque != "" {
		parts = append(parts, r.opaque)
	}
	if len(r.peers) > 0 {
		parts = append(parts, "also matches "+strings.Join(r.peers, ", ")+", which polyctl cannot turn into addresses")
	}
	if len(r.unchecked) > 0 {
		parts = append(parts, "matches only when "+strings.Join(r.unchecked, " and ")+", which polyctl does not check")
	}
	return ruleRef(r) + " " + strings.Join(parts, "; ")
}

// ------------------------------------------------------------ output

// firewallRow is a rule of the tables; the NIC column only when asked.
func firewallRow(nic string, r effectiveRule, withNIC bool) []string {
	far := r.Sources
	if far == nil {
		far = r.Destinations
	}
	action := r.Action
	if action == actionInspect {
		action = "inspect"
	}
	row := []string{stageLabel(r.Stage), dash(r.Policy), strconv.FormatInt(r.Priority, 10), dash(r.Name), action,
		strings.Join(r.Protocols, " "), strings.Join(far, ", "), strings.Join(r.Conditions, ", "), r.Target}
	if withNIC {
		row = append([]string{nic}, row...)
	}
	return row
}

// effectiveGrid is the table of the rules of every interface.
func effectiveGrid(out instanceFirewalls, disabled, withNIC bool) output.Grid {
	far := "SOURCES"
	if out.Direction == strings.ToLower(dirEgress) {
		far = "DESTINATIONS"
	}
	g := output.Grid{Headers: []string{"STAGE", "POLICY", "PRIORITY", "RULE", "ACTION", "PROTOCOLS", far, "CONDITIONS", "TARGET"},
		Optional: []string{"POLICY", "CONDITIONS"}}
	if withNIC {
		g.Headers = append([]string{"NIC"}, g.Headers...)
		g.Context = []string{"NIC"}
	}
	for _, n := range out.Interfaces {
		rules := n.Rules
		if disabled {
			rules = n.Disabled
		}
		for _, r := range rules {
			g.Rows = append(g.Rows, firewallRow(n.Name, r, withNIC))
		}
	}
	return g
}

// verdictGrid is the verdict of an interface as key and value lines.
func verdictGrid(v *firewallVerdict, egress bool) output.Grid {
	word := map[string]string{actionAllow: "allowed from", actionDeny: "denied from", actionInspect: "inspected from"}
	if egress {
		word = map[string]string{actionAllow: "allowed to", actionDeny: "denied to", actionInspect: "inspected to"}
	}
	g := output.Grid{}
	for _, fv := range v.families {
		family := "IPv4"
		if fv.v6 {
			family = "IPv6"
		}
		some := false
		for _, a := range verdictActions {
			var cidrs []string
			for _, p := range fv.except[a] {
				cidrs = append(cidrs, p.String())
			}
			if len(cidrs) > 0 {
				some = true
				g.Rows = append(g.Rows, []string{word[a], strings.Join(cidrs, ", ")})
			}
		}
		rest := "every " + family + " address"
		if some {
			rest = "every other " + family + " address"
		}
		g.Rows = append(g.Rows, []string{word[fv.rest], rest})
	}
	for _, note := range v.Notes {
		g.Rows = append(g.Rows, []string{"note", note})
	}
	return g
}

// renderInstanceFirewalls prints the rules, then in a table the disabled
// rules and the verdict of each interface. The problems of the reading are
// warnings when there is no verdict to say them.
func renderInstanceFirewalls(rt *app.Runtime, out instanceFirewalls) error {
	count := 0
	withNIC := len(out.Interfaces) > 1
	var disabled int
	for _, n := range out.Interfaces {
		count += len(n.Rules)
		disabled += len(n.Disabled)
		if n.Verdict == nil {
			for _, p := range n.problems {
				rt.Infof("warning: %s", p)
			}
		}
	}
	toFrom := "to"
	if out.Direction == strings.ToLower(dirEgress) {
		toFrom = "from"
	}
	rules := output.Count(count, "firewall rule", "firewall rules")
	title := fmt.Sprintf("%s apply to %s traffic %s %s", rules, out.Direction, toFrom, out.Instance)
	if out.Port != "" {
		title = fmt.Sprintf("%s match %s %s %s %s", rules, out.Direction, out.Port, toFrom, out.Instance)
	}
	if err := rt.RenderTitled(title, out, func() output.Grid { return effectiveGrid(out, false, true) }); err != nil {
		return err
	}
	if f := rt.Format(); f != output.Table && f != "" {
		return nil
	}
	if disabled > 0 {
		fmt.Fprintf(rt.Stdout, "\n%s (not evaluated):\n", output.Count(disabled, "disabled rule", "disabled rules"))
		if err := output.RenderGrid(rt.Stdout, "", effectiveGrid(out, true, withNIC)); err != nil {
			return err
		}
	}
	for _, n := range out.Interfaces {
		if n.Verdict == nil {
			continue
		}
		of := out.Instance
		if withNIC {
			of = n.Name + " of " + out.Instance
		}
		partial := ""
		if n.Verdict.Partial {
			partial = " (partial)"
		}
		fmt.Fprintf(rt.Stdout, "\n%s", output.Clean(fmt.Sprintf("Verdict%s for %s %s %s %s:\n", partial, out.Direction, out.Port, toFrom, of)))
		if err := output.RenderGrid(rt.Stdout, "", verdictGrid(n.Verdict, out.Direction == strings.ToLower(dirEgress))); err != nil {
			return err
		}
	}
	return nil
}

// ------------------------------------------------------------ command

// `gcp compute instance firewall` shows the firewall rules of an instance.
func computeFirewallCmd(rt *app.Runtime) *cobra.Command {
	var zone, port, direction string
	cmd := &cobra.Command{
		Use:   "firewall <name|id>",
		Short: "Show the firewall rules that apply to an instance, in evaluation order",
		Long: help(docInstanceFirewall,
			`Show the firewall rules that apply to each network interface of an
instance, in the order Google Cloud evaluates them: hierarchical and system
firewall policies, the VPC firewall rules and the network firewall
policies (in the order the network sets), and the implied rules last.`,
			`--port keeps the rules that match one protocol and port, and the internal
address of the instance, and works out the verdict: the source addresses
(--direction egress: destinations) the traffic is allowed from and denied
from, as ranges. Disabled rules are listed apart and play no part in it.`,
			`A rule that matches by network tag, service account, FQDN, region and the
like is counted as not matching, and the verdict, partial, names it. Without
compute.instances.getEffectiveFirewalls, only the VPC firewall rules are
shown, with a warning.`,
			instanceArgHelp,
			`In scripts:
  -o json prints one object: the rules of each network interface, the
  disabled ones, and with --port the verdict. An address in two of its
  ranges gets the action of the longer prefix.`),
		Example: `  polyctl gcp compute instance firewall app-prod --port tcp:10800

  # where web-1 may send mail to
  polyctl gcp compute instance firewall web-1 --port 25 --direction egress

  # every ingress rule, as JSON
  polyctl gcp compute instance firewall web-1 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			dir, err := parseDirection(direction)
			if err != nil {
				return err
			}
			var q *portQuery
			if port != "" {
				pq, err := parsePortQuery(port)
				if err != nil {
					return err
				}
				q = &pq
			}
			args, err = instanceArg(ctx, rt, args, zone, "GCP instance", nil)
			if err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			out, err := readInstanceFirewalls(ctx, l, dir, q)
			if err != nil {
				return err
			}
			return renderInstanceFirewalls(rt, out)
		},
	}
	cmd.Flags().StringVar(&port, "port", "", "only the rules matching one port (tcp:10800, udp:53, 443 for tcp, icmp), with the verdict")
	cmd.Flags().StringVar(&direction, "direction", "ingress", "ingress (traffic to the instance) or egress (traffic it sends)")
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}
