package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// `gcp compute firewall check` answers whether one connection gets through:
// from a source to a destination, on one port. It evaluates what `gcp
// compute instance firewall` lists, for one address: the egress rules of the
// source when it is an instance, then the ingress rules of the destination
// when it is one. Both must allow the connection. The answers to it need no
// rule: the firewall is stateful.

// The verdicts of a check.
const (
	verdictAllowed = "allowed"
	verdictDenied  = "denied"
	// verdictUnknown is a check that depends on what polyctl cannot tell.
	verdictUnknown = "unknown"
)

// What a rule that matches did for the connection.
const (
	ruleDecides    = "decides"
	ruleMayMatch   = "may_match"
	ruleGoesOn     = "goes_on"
	ruleNotReached = "not_reached"
)

// metadataServers are the addresses every instance reaches, whatever the
// firewall rules say.
var metadataServers = []string{"169.254.169.254", "fd20:ce::254"}

// checkedRule is a rule that matches the connection, or may.
type checkedRule struct {
	effectiveRule `yaml:",inline"`
	// Result is decides (after a may_match rule: where that one does not
	// match), goes_on (a goto_next rule), may_match (polyctl cannot tell) or
	// not_reached (a rule before it decided).
	Result string `json:"result" yaml:"result"`
}

// checkStep is the evaluation at one instance.
type checkStep struct {
	Direction string `json:"direction" yaml:"direction"`
	Instance  string `json:"instance" yaml:"instance"`
	Interface string `json:"interface" yaml:"interface"`
	Network   string `json:"network" yaml:"network"`
	Verdict   string `json:"verdict" yaml:"verdict"`
	// DecidedBy is the rule that decides. It is missing when polyctl cannot
	// tell: the verdict is unknown, or a rule that may match comes first and
	// leads to the same verdict.
	DecidedBy *effectiveRule `json:"decided_by,omitempty" yaml:"decided_by,omitempty"`
	// Rules are the rules that match, in the order of the evaluation.
	Rules []checkedRule `json:"rules" yaml:"rules"`
	// PoliciesRead is false when the firewall policies could not be read.
	PoliciesRead bool `json:"policies_read" yaml:"policies_read"`
}

// checkEndView is one end of the connection.
type checkEndView struct {
	// Kind is instance, cloud_sql or address.
	Kind    string `json:"kind" yaml:"kind"`
	Name    string `json:"name,omitempty" yaml:"name,omitempty"`
	Project string `json:"project,omitempty" yaml:"project,omitempty"`
	Zone    string `json:"zone,omitempty" yaml:"zone,omitempty"`
	Network string `json:"network,omitempty" yaml:"network,omitempty"`
	// Address is the address the rules of the other end see; empty when it
	// is not known.
	Address string `json:"address" yaml:"address"`
}

func (v checkEndView) String() string {
	if v.Name == "" {
		return v.Address
	}
	return v.Name
}

// firewallCheck is the output of `firewall check`.
type firewallCheck struct {
	Verdict     string       `json:"verdict" yaml:"verdict"`
	Port        string       `json:"port" yaml:"port"`
	Source      checkEndView `json:"source" yaml:"source"`
	Destination checkEndView `json:"destination" yaml:"destination"`
	Steps       []checkStep  `json:"steps" yaml:"steps"`
	Notes       []string     `json:"notes" yaml:"notes"`
}

// ------------------------------------------------------------ the other end

// farEnd is the other end of the traffic of an instance.
type farEnd struct {
	// addr is its address; the zero value is an address polyctl does not
	// know.
	addr netip.Addr
	// known says that tags and accounts are all the network tags and
	// service accounts the rules can match it by.
	known          bool
	tags, accounts []string
}

// inVPC reports an address that is not one of the internet.
func inVPC(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLinkLocalUnicast() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// matchesPeer says whether a matcher that is not a range ("tag web") holds
// for the end.
func (e farEnd) matchesPeer(peer string) ruleMatch {
	have := func(list []string, v string) ruleMatch {
		switch {
		case !e.known:
			return matchMaybe
		case slices.Contains(list, v):
			return matchYes
		}
		return matchNo
	}
	if v, ok := strings.CutPrefix(peer, "tag "); ok {
		return have(e.tags, v)
	}
	if v, ok := strings.CutPrefix(peer, "service account "); ok {
		return have(e.accounts, v)
	}
	internet := strings.HasPrefix(peer, "region ") || strings.HasPrefix(peer, "threat intelligence ")
	if internet && e.addr.IsValid() && inVPC(e.addr) {
		return matchNo
	}
	return matchMaybe
}

// matches says whether the rule matches traffic with the end e.
func (r *effectiveRule) matches(e farEnd) ruleMatch {
	m := matchNo
	for _, p := range r.ranges {
		switch {
		case e.addr.IsValid():
			if p.Contains(e.addr) {
				m = matchYes
			}
		case p.Bits() == 0:
			m = matchYes
		default:
			m = max(m, matchMaybe)
		}
	}
	for _, p := range r.peers {
		m = max(m, e.matchesPeer(p))
	}
	if m == matchYes && (len(r.unchecked) > 0 || r.opaque != "") {
		return matchMaybe
	}
	return m
}

// decide evaluates the stages for traffic with the end e: the rules that
// match, the one that decides, and every action the evaluation may end with
// once the rules that only may match are taken both ways.
func decide(stages []fwStage, e farEnd) (rules []checkedRule, decided *effectiveRule, actions []string) {
	for _, st := range stages {
		left := false
		for _, r := range st.rules {
			c := checkedRule{effectiveRule: *r, Result: ruleNotReached}
			switch m := r.matches(e); {
			case m == matchNo:
				continue
			case decided != nil || left:
			case m == matchMaybe:
				c.Result = ruleMayMatch
			case r.Action == actionGotoNext:
				c.Result, left = ruleGoesOn, true
			default:
				c.Result, decided = ruleDecides, r
			}
			rules = append(rules, c)
		}
	}
	// From the last stage to the first: what a stage may end with, given
	// what the stages after it may.
	next := []string{actionDeny}
	for _, st := range slices.Backward(stages) {
		var may []string
		falls := true
		for _, r := range st.rules {
			m := r.matches(e)
			if m == matchNo {
				continue
			}
			if r.Action == actionGotoNext {
				may = append(may, next...)
			} else {
				may = append(may, r.Action)
			}
			if m == matchYes {
				falls = false
				break
			}
		}
		if falls {
			may = append(may, next...)
		}
		next = dedupe(may)
	}
	return rules, decided, next
}

// ------------------------------------------------------------ the ends

// checkEnd is an end of the connection while it is worked out.
type checkEnd struct {
	// ref is what the user typed, ip its address when it is one.
	ref string
	ip  netip.Addr
	l   *locatedInstance
	sql *locatedSQL
	// nic is the network interface of the instance, at index i.
	nic *compute.NetworkInterface
	i   int
}

func parseEnd(ref string) *checkEnd {
	e := &checkEnd{ref: strings.TrimSpace(ref)}
	e.ip, _ = netip.ParseAddr(e.ref)
	return e
}

// nicAddrs are the internal and external addresses of an interface, of one
// address family; an address it does not have is the zero value. An IPv6
// address of an instance is the same inside and outside.
func nicAddrs(nic *compute.NetworkInterface, v6 bool) (internal, external netip.Addr) {
	if v6 {
		internal, _ = netip.ParseAddr(nic.Ipv6Address)
		for _, ac := range nic.Ipv6AccessConfigs {
			if ac != nil && ac.ExternalIpv6 != "" {
				external, _ = netip.ParseAddr(ac.ExternalIpv6)
			}
		}
		if !internal.IsValid() {
			internal = external
		}
		return internal, external
	}
	internal, _ = netip.ParseAddr(nic.NetworkIP)
	for _, ac := range nic.AccessConfigs {
		if ac != nil && ac.NatIP != "" {
			external, _ = netip.ParseAddr(ac.NatIP)
		}
	}
	return internal, external
}

// inside reports whether the end was named by an internal address of the
// interface, one of an alias IP range included.
func (e *checkEnd) inside(nic *compute.NetworkInterface) bool {
	if !e.ip.IsValid() {
		return false
	}
	own := ownEndOf(e.l.inst, nic)
	return slices.Contains(own.addrs, e.ip) || slices.ContainsFunc(own.aliases, func(p netip.Prefix) bool { return p.Contains(e.ip) })
}

// nics are the interfaces the end may use: all, or with an address the ones
// that have it.
func (e *checkEnd) nics() []int {
	var all, holds []int
	for i, nic := range e.l.inst.NetworkInterfaces {
		if nic == nil {
			continue
		}
		all = append(all, i)
		if _, ex := nicAddrs(nic, e.ip.Is6()); e.inside(nic) || e.ip.IsValid() && ex == e.ip {
			holds = append(holds, i)
		}
	}
	if len(holds) > 0 {
		return holds
	}
	return all
}

func (e *checkEnd) use(i int) { e.nic, e.i = e.l.inst.NetworkInterfaces[i], i }

// external says that the end was named by an external address.
func (e *checkEnd) external() bool {
	return e.l != nil && e.ip.IsValid() && !e.inside(e.nic)
}

// hasInside says that the end, a destination, is reached by an internal
// address: the one it was named by, the private one of a Cloud SQL instance,
// or the only one an instance has.
func (e *checkEnd) hasInside(v6 bool) bool {
	switch {
	case e.l == nil && e.sql == nil:
		return inVPC(e.ip)
	case e.sql != nil:
		return len(sqlInstanceFromAPI(e.sql.inst).PrivateIPs) > 0
	case e.ip.IsValid():
		return !e.external()
	}
	return !hasExternal(e.nic, v6)
}

func hasExternal(nic *compute.NetworkInterface, v6 bool) bool {
	_, ex := nicAddrs(nic, v6)
	return ex.IsValid()
}

func (e *checkEnd) view(addr netip.Addr) checkEndView {
	v := checkEndView{Kind: "address"}
	if addr.IsValid() {
		v.Address = addr.String()
	}
	switch {
	case e.l != nil:
		v.Kind, v.Name, v.Project, v.Zone, v.Network = "instance", e.l.name(), e.l.c.project, e.l.zone, lastSegment(e.nic.Network)
	case e.sql != nil:
		v.Kind, v.Name, v.Project = "cloud_sql", e.sql.inst.Name, e.sql.c.project
	}
	return v
}

// instanceAt finds the instance with the address ip: nil when no instance of
// the selected accounts has it. Two networks may use one internal address,
// so next to an instance of the other end, near, only its networks count,
// and those they are peered with.
func instanceAt(ctx context.Context, rt *app.Runtime, ip netip.Addr, near *locatedInstance) (*locatedInstance, error) {
	return holderOf(ip.String(), func() (*locatedInstance, error) { return instanceKnownAt(ctx, rt, ip.String(), near) })
}

// instanceKnownAt is instanceAt by what the inventory knows.
func instanceKnownAt(ctx context.Context, rt *app.Runtime, ip string, near *locatedInstance) (*locatedInstance, error) {
	accounts, err := gcpAccounts(rt)
	if err != nil {
		return nil, err
	}
	hits, syncErr, err := inventoryInstanceHits(ctx, rt, accounts, ip, true)
	if err == nil && len(hits) == 0 {
		hits, err = liveInstanceHits(ctx, rt, accounts, ip, true)
	}
	if err != nil {
		return nil, err
	}
	if len(hits) == 0 && syncErr != nil {
		rt.Infof("warning: an instance may have the address %s: %v", ip, syncErr)
	}
	// The inventory knows a network by its name; the instance read live, by
	// its project too.
	var networks []string
	in := func(h instanceHit, networks []string) bool {
		return near == nil || h.inst.hasExternalIP(ip) || slices.ContainsFunc(h.inst.Interfaces, func(n NetIface) bool { return inNetworks(networks, n.Network) })
	}
	if near != nil {
		networks = networksOf(near.inst)
	}
	if len(hits) > 0 && !slices.ContainsFunc(hits, func(h instanceHit) bool { return in(h, networks) }) {
		networks = peeredWith(ctx, rt, near.c, networks)
	}
	hits = slices.DeleteFunc(hits, func(h instanceHit) bool { return !in(h, networks) })
	if near != nil && len(hits) > 1 {
		// The same network name in several projects.
		if own := slices.DeleteFunc(slices.Clone(hits), func(h instanceHit) bool { return h.inst.Project != near.c.project }); len(own) > 0 {
			hits = own
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	h := hits[0]
	if len(hits) > 1 {
		if h, err = chooseHit(rt, "instance with IP", ip, hits, ""); err != nil {
			return nil, err
		}
	}
	l, err := openHit(ctx, rt, h)
	if err != nil || near == nil || h.inst.hasExternalIP(ip) || slices.ContainsFunc(networksOf(l.inst), func(n string) bool { return inNetworks(networks, n) }) {
		return l, err
	}
	return nil, nil
}

// networksOf are the networks of the interfaces of an instance.
func networksOf(in *compute.Instance) []string {
	var out []string
	for _, n := range in.NetworkInterfaces {
		if n != nil {
			out = append(out, n.Network)
		}
	}
	return out
}

func inNetworks(networks []string, network string) bool {
	return slices.ContainsFunc(networks, func(n string) bool { return sameNetwork(n, network) })
}

// peeredWith are the networks that have an active VPC peering with one of
// networks: their internal addresses reach each other.
func peeredWith(ctx context.Context, rt *app.Runtime, c *client, networks []string) []string {
	var out []string
	for _, u := range networks {
		n, err := c.inProject(projectOfURL(u)).network(ctx, lastSegment(u))
		if err != nil {
			rt.Infof("warning: the VPC peerings of network %s were not read: %v", lastSegment(u), err)
			continue
		}
		for _, p := range n.Peerings {
			if p != nil && p.State == "ACTIVE" {
				out = append(out, p.Network)
			}
		}
	}
	return out
}

// findEnds finds what the two ends are: a name first, since the network of
// an instance tells which of several holders of an address is meant.
func findEnds(ctx context.Context, rt *app.Runtime, src, dst *checkEnd) error {
	if rt.Flags.Offline {
		return app.ErrOffline
	}
	var err error
	if !src.ip.IsValid() && src.l == nil {
		if src.l, err = resolveInstanceBy(ctx, rt, src.ref, "", false, ""); err != nil {
			return err
		}
	}
	if !dst.ip.IsValid() && dst.l == nil && dst.sql == nil {
		dst.l, err = resolveInstanceBy(ctx, rt, dst.ref, "", false, "")
		if errors.Is(err, platform.ErrNotFound) && checkSQLName(dst.ref, "<destination>") == nil {
			missing := err
			if dst.sql, err = locateSQL(ctx, rt, dst.ref); errors.Is(err, platform.ErrNotFound) {
				err = fmt.Errorf("%w, and no Cloud SQL instance of that name", missing)
			}
		}
		if err != nil {
			return err
		}
	}
	if src.ip.IsValid() {
		if src.l, err = instanceAt(ctx, rt, src.ip, dst.l); err != nil {
			return err
		}
	}
	if dst.ip.IsValid() && !slices.Contains(metadataServers, dst.ip.String()) {
		if dst.l, err = instanceAt(ctx, rt, dst.ip, src.l); err != nil {
			return err
		}
	}
	if src.l == nil && dst.l == nil {
		return fmt.Errorf("%w: neither %s nor %s is an instance of the selected GCP accounts, and firewall rules apply to instances", platform.ErrNotFound, src.ref, dst.ref)
	}
	for _, e := range []*checkEnd{src, dst} {
		if e.l == nil {
			continue
		}
		nics := e.nics()
		if len(nics) == 0 {
			return fmt.Errorf("%w: instance %s has no network interface", platform.ErrNotSupported, e.l.label())
		}
		e.use(nics[0])
	}
	return nil
}

// ------------------------------------------------------------ the check

func (o *firewallCheck) note(format string, args ...any) {
	if s := fmt.Sprintf(format, args...); !slices.Contains(o.Notes, s) {
		o.Notes = append(o.Notes, s)
	}
}

// evaluateAt evaluates the rules of one end for traffic of direction dir
// with the other end far. own is the internal address of the interface.
func (o *firewallCheck) evaluateAt(ctx context.Context, e *checkEnd, dir string, q portQuery, own netip.Addr, far farEnd) error {
	n, err := readNICFirewalls(ctx, e.l, e.nic, e.i, dir, &q, ownEnd{addrs: []netip.Addr{own}})
	if err != nil {
		return err
	}
	s := checkStep{Direction: strings.ToLower(dir), Instance: e.l.name(), Interface: n.Name, Network: n.Network, PoliciesRead: n.PoliciesRead}
	var actions []string
	var decided *effectiveRule
	s.Rules, decided, actions = decide(n.stages, far)
	word := map[string]string{actionAllow: verdictAllowed, actionDeny: verdictDenied}
	s.Verdict = verdictUnknown
	if len(actions) == 1 {
		s.Verdict = cmp.Or(word[actions[0]], verdictUnknown)
	}
	at := strings.ToLower(dir) + " of " + e.l.name()
	for _, p := range n.problems {
		o.note("%s", p)
	}
	if len(n.problems) > 0 && s.Verdict != verdictUnknown {
		o.note("%s: %s by the rules that were read", at, s.Verdict)
		s.Verdict = verdictUnknown
	}
	certain := s.Verdict != verdictUnknown
	for _, r := range s.Rules {
		if r.Result != ruleMayMatch {
			continue
		}
		doubt := "whether it matches here is not known"
		if len(actions) == 1 && decided != nil {
			doubt += "; where it does not, " + ruleRef(decided) + " decides, and the verdict is the same"
		}
		certain = false
		o.note("%s: %s", ruleDoubt(&r.effectiveRule), doubt)
	}
	if decided != nil && decided.Action == actionInspect {
		o.note("%s", inspectNote(decided))
	}
	if certain {
		s.DecidedBy = decided
	}
	o.Steps = append(o.Steps, s)
	return nil
}

// checkConnection works out whether the connection from src to dst on q gets
// through.
func checkConnection(ctx context.Context, src, dst *checkEnd, q portQuery) (firewallCheck, error) {
	o := firewallCheck{Port: q.String(), Verdict: verdictAllowed, Steps: []checkStep{}, Notes: []string{}}
	v6 := src.ip.Is6() || dst.ip.Is6()
	both := src.l != nil && dst.l != nil
	// An external address is where the other end is reached, but for a source
	// whose destination is an internal address: that connection is an
	// internal one.
	outside := dst.external() || src.external() && !dst.hasInside(v6)
	if both && !outside {
		// The interfaces that share a network.
	pairs:
		for _, i := range src.nics() {
			for _, j := range dst.nics() {
				if sameNetwork(src.l.inst.NetworkInterfaces[i].Network, dst.l.inst.NetworkInterfaces[j].Network) {
					src.use(i)
					dst.use(j)
					break pairs
				}
			}
		}
	}
	// The address of an end as its own rules see it, and as the other end
	// does.
	addrs := func(e *checkEnd) (own, seen netip.Addr, err error) {
		switch {
		case e.l != nil:
			in, ex := nicAddrs(e.nic, v6)
			if !in.IsValid() {
				family := "IPv4"
				if v6 {
					family = "IPv6"
				}
				return own, seen, app.UsageErrf("%s of instance %s has no %s address", nicName(e.nic, e.i), e.l.name(), family)
			}
			if e.inside(e.nic) {
				in = e.ip
			}
			if outside {
				return in, ex, nil
			}
			return in, in, nil
		case e.sql != nil:
			v := sqlInstanceFromAPI(e.sql.inst)
			ips := append(slices.Clone(v.PrivateIPs), v.PublicIPs...)
			if len(ips) == 0 {
				return own, seen, fmt.Errorf("%w: Cloud SQL instance %s has no IP address", platform.ErrNotSupported, v.Name)
			}
			if len(v.PrivateIPs) == 0 {
				o.note("Cloud SQL instance %s has a public address only: its authorized networks, which polyctl does not check, decide too", v.Name)
			}
			a, err := netip.ParseAddr(ips[0])
			return a, a, err
		}
		return e.ip, e.ip, nil
	}
	srcOwn, srcSeen, err := addrs(src)
	if err != nil {
		return o, err
	}
	dstOwn, dstSeen, err := addrs(dst)
	if err != nil {
		return o, err
	}
	o.Source, o.Destination = src.view(srcSeen), dst.view(dstSeen)

	if both && src.l.inst.SelfLink == dst.l.inst.SelfLink {
		o.note("an instance always reaches itself: no firewall rule applies")
		return o, nil
	}
	if slices.Contains(metadataServers, dst.ip.String()) {
		o.note("%s is the metadata server, which every instance reaches: no firewall rule applies", dst.ip)
		return o, nil
	}

	far := farEnd{addr: srcSeen, known: !inVPC(srcSeen)}
	if src.l != nil {
		far.known = true
		if err := o.evaluateAt(ctx, src, dirEgress, q, srcOwn, farEnd{addr: dstSeen}); err != nil {
			return o, err
		}
		if !inVPC(dstSeen) && q == (portQuery{proto: "tcp", port: 25}) && o.Steps[0].Verdict == verdictAllowed {
			o.Steps[0].Verdict, o.Steps[0].DecidedBy = verdictUnknown, nil
			o.note("%s", smtpNote)
		}
	}
	if dst.l != nil {
		switch {
		case !both:
		case outside:
			if !srcSeen.IsValid() {
				o.note("%s has no external address: Cloud NAT or a proxy sends for it, from an address polyctl does not know", src.l.name())
			}
		case sameNetwork(src.nic.Network, dst.nic.Network) && !slices.Contains(ownEndOf(src.l.inst, src.nic).addrs, srcOwn):
			o.note("%s is of an alias IP range of %s: rules that match by network tag or service account do not match it", srcOwn, src.l.name())
		case sameNetwork(src.nic.Network, dst.nic.Network):
			if src.l.inst.Tags != nil {
				far.tags = src.l.inst.Tags.Items
			}
			for _, sa := range src.l.inst.ServiceAccounts {
				if sa != nil {
					far.accounts = append(far.accounts, sa.Email)
				}
			}
		default:
			o.note("%s is on network %s and %s on network %s: their internal addresses reach each other only where the networks are connected, by VPC peering or VPN",
				src.l.name(), lastSegment(src.nic.Network), dst.l.name(), lastSegment(dst.nic.Network))
		}
		if err := o.evaluateAt(ctx, dst, dirIngress, q, dstOwn, far); err != nil {
			return o, err
		}
	}
	for _, e := range []*checkEnd{src, dst} {
		if e.l == nil {
			if e.sql == nil && inVPC(e.ip) {
				o.note("%s is not an instance polyctl finds in that network: only the rules at the other end were checked", e.ip)
			}
		} else if n := len(e.l.inst.NetworkInterfaces); n > 1 && !e.ip.IsValid() && (!both || !sameNetwork(src.nic.Network, dst.nic.Network)) {
			o.note("%s has %d network interfaces: the rules of %s were checked", e.l.name(), n, nicName(e.nic, e.i))
		}
	}

	for _, s := range o.Steps {
		if s.Verdict == verdictDenied {
			o.Verdict = verdictDenied
			break
		}
		if s.Verdict == verdictUnknown {
			o.Verdict = verdictUnknown
		}
	}
	return o, nil
}

// ------------------------------------------------------------ output

// decidedText says which rule decided a step.
func decidedText(s checkStep) string {
	r := s.DecidedBy
	switch {
	case r == nil && s.Verdict != verdictUnknown:
		return s.Verdict + ", by one of the rules below: see the note"
	case r == nil:
		return s.Verdict
	case r.Stage == stageImplied && s.Direction == strings.ToLower(dirEgress):
		return s.Verdict + ": no rule matches, and egress without a rule is allowed"
	case r.Stage == stageImplied:
		return s.Verdict + ": no rule matches, and ingress without a rule is denied"
	}
	return s.Verdict + " by " + ruleRef(r)
}

func renderCheck(rt *app.Runtime, o firewallCheck) error {
	title := fmt.Sprintf("%s from %s to %s", o.Port, o.Source, o.Destination)
	if err := rt.RenderTitled(title, o, func() output.Grid {
		end := func(v checkEndView) string {
			var parts []string
			if v.Name != "" {
				parts = append(parts, v.Name)
			}
			parts = append(parts, cmp.Or(v.Address, "address not known"))
			if v.Network != "" {
				parts = append(parts, "network "+v.Network)
			}
			if v.Kind == "cloud_sql" {
				parts = append(parts, "Cloud SQL")
			}
			return strings.Join(parts, ", ")
		}
		g := output.KV("verdict", o.Verdict, "source", end(o.Source), "destination", end(o.Destination))
		for _, s := range o.Steps {
			g.Rows = append(g.Rows, []string{s.Direction + " of " + s.Instance, decidedText(s)})
		}
		for _, n := range o.Notes {
			g.Rows = append(g.Rows, []string{"note", n})
		}
		return g
	}); err != nil {
		return err
	}
	if f := rt.Format(); f != output.Table && f != "" || len(o.Steps) == 0 {
		return nil
	}
	fmt.Fprint(rt.Stdout, "\nThe rules that match, in the order Google Cloud evaluates them:\n")
	return output.RenderGrid(rt.Stdout, "", checkGrid(o))
}

// checkGrid is the table of the rules of every step.
func checkGrid(o firewallCheck) output.Grid {
	g := output.Grid{Headers: []string{"AT", "STAGE", "POLICY", "PRIORITY", "RULE", "ACTION", "PROTOCOLS", "SOURCES", "DESTINATIONS", "RESULT"},
		Optional: []string{"POLICY"}}
	for _, s := range o.Steps {
		for _, r := range s.Rules {
			// The ranges of the instance's own end, without their word.
			_, near, _ := strings.Cut(r.nearText, " ")
			near = strings.ReplaceAll(cmp.Or(near, "any"), " or ", ", ")
			from, to := strings.Join(r.Sources, ", "), near
			if s.Direction == strings.ToLower(dirEgress) {
				from, to = near, strings.Join(r.Destinations, ", ")
			}
			action := r.Action
			if action == actionInspect {
				action = "inspect"
			}
			g.Rows = append(g.Rows, []string{s.Direction + " of " + s.Instance, stageLabel(r.Stage), dash(r.Policy), strconv.FormatInt(r.Priority, 10), dash(r.Name),
				action, strings.Join(r.Protocols, " "), from, to, strings.ReplaceAll(r.Result, "_", " ")})
		}
	}
	return g
}

// ------------------------------------------------------------ command

// askEnd asks for an end of the connection: an instance of the inventory, an
// address that is typed, or for the destination a Cloud SQL instance.
func askEnd(ctx context.Context, rt *app.Runtime, arg string) (*checkEnd, error) {
	const instance, database, address = "instance", "cloud-sql", "address"
	title := "Source of the traffic"
	opts := []prompt.Option{{Label: "An instance", Value: instance}}
	if arg == "<destination>" {
		title = "Destination of the traffic"
		opts = append(opts, prompt.Option{Label: "A Cloud SQL instance", Value: database})
	}
	opts = append(opts, prompt.Option{Label: "An IP address (typed)...", Value: address})
	v, err := rt.Choose(app.Choice{Title: title, Options: opts, Default: instance, Arg: arg, Required: true})
	if err != nil {
		return nil, err
	}
	switch v {
	case database:
		l, err := sqlArg(ctx, rt, nil, "Cloud SQL instance", nil)
		if err != nil {
			return nil, err
		}
		return &checkEnd{ref: l.inst.Name, sql: l}, nil
	case address:
		if v, err = rt.AskInput(arg, "IP address", "", func(s string) error {
			if _, err := netip.ParseAddr(strings.TrimSpace(s)); err != nil {
				return errors.New("an IP address such as 203.0.113.5 is required")
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return parseEnd(v), nil
	}
	p := instancePick(rt, arg, "", "GCP instance", false, nil)
	p.KeepProfile = true
	if v, err = rt.PickResource(ctx, p); err != nil {
		return nil, err
	}
	return parseEnd(v), nil
}

func firewallCheckCmd(rt *app.Runtime) *cobra.Command {
	var port string
	cmd := &cobra.Command{
		Use:   "check <source> <destination>",
		Short: "Say whether a connection is allowed, and by which rule",
		Long: help(docFirewall,
			`Say whether the firewall lets one connection through, and which rule
decides: the egress rules of the source, then the ingress rules of the
destination. It reads only.`,
			`The two ends:
  <source>       an instance (name or id) or an IP address
  <destination>  the same, or the name of a Cloud SQL instance
  At least one of them is an instance: firewall rules apply to instances.
  The rules at an end that is not an instance are not checked.`,
			`The verdict:
  allowed  both ends let the connection through
  denied   a rule of one end denies it, or nothing allows it in
  unknown  it depends on what polyctl cannot tell; the notes say what`,
			`Only firewall rules and policies are looked at, not routes or what runs on
the instances. A rule changed a moment ago takes a while to apply, and a
connection that is open stays open.`,
			`In scripts:
  Both ends and --port are required. The exit code is 0 for every
  verdict: read "verdict" of -o json.`),
		Example: `  # may app-prod reach the database, and may app-dev?
  polyctl gcp compute firewall check app-prod db-1 --port tcp:5432
  polyctl gcp compute firewall check app-dev db-1 --port tcp:5432

  # may an address on the internet reach a server, as one word
  polyctl gcp compute firewall check 203.0.113.5 web-1 --port 443 \
    -o json | jq -r .verdict`,
		Args: app.ArgsOrInteractive(rt, 2, func(cmd *cobra.Command, args []string) error {
			return app.UsageErrf("<source> and <destination> are required")
		}),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if port == "" && !rt.Interactive() {
				return app.UsageErrf("--port is required (e.g. --port tcp:5432)")
			}
			ends := make([]*checkEnd, 2)
			for i, arg := range []string{"<source>", "<destination>"} {
				if len(args) > i {
					if ends[i] = parseEnd(args[i]); ends[i].ref == "" {
						return app.UsageErrf("%s is empty", arg)
					}
				}
			}
			var q portQuery
			var err error
			if port != "" {
				if q, err = parsePortQuery(port); err != nil {
					return err
				}
			}
			for i, arg := range []string{"<source>", "<destination>"} {
				if ends[i] == nil {
					if ends[i], err = askEnd(ctx, rt, arg); err != nil {
						return err
					}
				}
			}
			if port == "" {
				if port, err = rt.AskInput("--port", "Port (tcp:5432, udp:53, 443 for tcp, or icmp)", "", func(s string) error {
					_, err := parsePortQuery(s)
					return err
				}); err != nil {
					return err
				}
				if q, err = parsePortQuery(port); err != nil {
					return err
				}
			}
			if err := findEnds(ctx, rt, ends[0], ends[1]); err != nil {
				return err
			}
			o, err := checkConnection(ctx, ends[0], ends[1], q)
			if err != nil {
				return err
			}
			return renderCheck(rt, o)
		},
	}
	cmd.Flags().StringVar(&port, "port", "", "the port to check: tcp:5432, udp:53, 443 (tcp) or icmp")
	return cmd
}
