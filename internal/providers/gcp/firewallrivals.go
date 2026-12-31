package gcp

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// A firewall rule decides only where no rule with the other action comes
// first: the lower priority number does, and a deny rule at the same number.
// Before polyctl writes a rule it says how the rule stands to the others of
// its network, since two rules that look right one by one can block the very
// connection they were made for.

// asDenied and asAllowed turn the two lists of a rule into one another.
func asDenied(list []*compute.FirewallAllowed) []*compute.FirewallDenied {
	var out []*compute.FirewallDenied
	for _, a := range list {
		if a != nil {
			out = append(out, &compute.FirewallDenied{IPProtocol: a.IPProtocol, Ports: a.Ports})
		}
	}
	return out
}

func asAllowed(list []*compute.FirewallDenied) []*compute.FirewallAllowed {
	var out []*compute.FirewallAllowed
	for _, d := range list {
		if d != nil {
			out = append(out, &compute.FirewallAllowed{IPProtocol: d.IPProtocol, Ports: d.Ports})
		}
	}
	return out
}

// isDeny tells a deny rule.
func isDeny(fw *compute.Firewall) bool { return len(fw.Denied) > 0 }

// protocolsOf are the protocols and ports a rule allows, or denies.
func protocolsOf(fw *compute.Firewall) []*compute.FirewallAllowed {
	if isDeny(fw) {
		return asAllowed(fw.Denied)
	}
	return fw.Allowed
}

// actionWord is what a rule does: "allow" or "deny".
func actionWord(deny bool) string {
	if deny {
		return actionDeny
	}
	return actionAllow
}

// ruleEnd is one end of a rule: the ranges it names, whether it is every
// address, and whether it also matches by network tag or service account.
type ruleEnd struct {
	ranges     []netip.Prefix
	any, named bool
}

func endOf(ranges, tags, accounts []string) ruleEnd {
	e := ruleEnd{named: len(tags) > 0 || len(accounts) > 0}
	e.any = len(ranges) == 0 && !e.named
	for _, r := range ranges {
		if p, err := netip.ParsePrefix(r); err == nil {
			e.ranges = append(e.ranges, p.Masked())
		} else if a, err := netip.ParseAddr(r); err == nil {
			e.ranges = append(e.ranges, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return e
}

func sourceEnd(fw *compute.Firewall) ruleEnd {
	return endOf(fw.SourceRanges, fw.SourceTags, fw.SourceServiceAccounts)
}

func destinationEnd(fw *compute.Firewall) ruleEnd { return endOf(fw.DestinationRanges, nil, nil) }

// meets reports whether the two ends may have an address in common.
func (e ruleEnd) meets(o ruleEnd) bool {
	return e.any || o.any || e.named || o.named || slices.ContainsFunc(e.ranges, func(p netip.Prefix) bool {
		return slices.ContainsFunc(o.ranges, p.Overlaps)
	})
}

// covers reports whether every address of o is in e.
func (e ruleEnd) covers(o ruleEnd) bool {
	in := func(q netip.Prefix) bool {
		return slices.ContainsFunc(e.ranges, func(p netip.Prefix) bool { return p.Bits() <= q.Bits() && p.Contains(q.Addr()) })
	}
	if e.any || in(familyRoot(false)) && !slices.ContainsFunc(o.ranges, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		return true
	}
	return !o.any && !o.named && !slices.ContainsFunc(o.ranges, func(q netip.Prefix) bool { return !in(q) })
}

// sharesPort reports whether two rules match a protocol and port in common.
func sharesPort(a, b []*compute.FirewallAllowed) bool {
	return slices.ContainsFunc(a, func(x *compute.FirewallAllowed) bool {
		return slices.ContainsFunc(b, func(y *compute.FirewallAllowed) bool {
			px, py := protoName(x.IPProtocol), protoName(y.IPProtocol)
			if px != "all" && py != "all" && px != py {
				return false
			}
			if len(x.Ports) == 0 || len(y.Ports) == 0 {
				return true
			}
			rx, errx := platform.ParsePortSpec(strings.Join(x.Ports, ","))
			ry, erry := platform.ParsePortSpec(strings.Join(y.Ports, ","))
			return errx != nil || erry != nil || slices.ContainsFunc(rx, func(r platform.PortRange) bool {
				return slices.ContainsFunc(ry, func(o platform.PortRange) bool { return r.From <= o.To && o.From <= r.To })
			})
		})
	})
}

// everyInstance reports a rule without targets: it applies to every
// instance of the network.
func everyInstance(fw *compute.Firewall) bool {
	return len(fw.TargetTags) == 0 && len(fw.TargetServiceAccounts) == 0
}

// overlaps reports whether some traffic may match both rules, which are of
// one network and direction, at an instance both apply to.
func overlaps(a, b *compute.Firewall) bool {
	return sharesPort(protocolsOf(a), protocolsOf(b)) && sourceEnd(a).meets(sourceEnd(b)) && destinationEnd(a).meets(destinationEnd(b))
}

// sharesTarget reports whether the two rules have a target in common.
// Without one, both apply only to an instance that has a target of each:
// two tags, or a tag and a service account.
func sharesTarget(a, b *compute.Firewall) bool {
	common := func(x, y []string) bool {
		return slices.ContainsFunc(x, func(s string) bool { return slices.Contains(y, s) })
	}
	return everyInstance(a) || everyInstance(b) || common(a.TargetTags, b.TargetTags) || common(a.TargetServiceAccounts, b.TargetServiceAccounts)
}

// covers reports whether a matches everything b does.
func covers(a, b *compute.Firewall) bool {
	within := func(all, some []string) bool {
		return !slices.ContainsFunc(some, func(s string) bool { return !slices.Contains(all, s) })
	}
	targets := everyInstance(a) || !everyInstance(b) && within(a.TargetTags, b.TargetTags) && within(a.TargetServiceAccounts, b.TargetServiceAccounts)
	ports := !slices.ContainsFunc(protocolsOf(b), func(p *compute.FirewallAllowed) bool { return !coversAllowed(protocolsOf(a), p, false) })
	return targets && ports && sourceEnd(a).covers(sourceEnd(b)) && destinationEnd(a).covers(destinationEnd(b))
}

// ruleNames are the rules of a note, "a (priority 900), b (priority 950)",
// five at most.
func ruleNames(rules []*compute.Firewall) string {
	var parts []string
	for i, fw := range rules {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("%d more", len(rules)-i))
			break
		}
		parts = append(parts, fmt.Sprintf("%s (priority %d)", fw.Name, fw.Priority))
	}
	return strings.Join(parts, ", ")
}

// ruleStanding says how the rule fw, about to be written, stands to the
// enabled rules all of its network with the other action. A deny rule is
// told which allow rules it comes before and which come before it, those of
// other targets apart; an allow rule, the deny rule that leaves it without
// effect.
func ruleStanding(fw *compute.Firewall, all []*compute.Firewall) []string {
	var first, after, firstApart, afterApart []*compute.Firewall
	for _, o := range all {
		if o == nil || o.Disabled || o.Name == fw.Name || o.Direction != fw.Direction || lastSegment(o.Network) != lastSegment(fw.Network) ||
			isDeny(o) == isDeny(fw) || !overlaps(fw, o) {
			continue
		}
		same, apart := &after, &afterApart
		if o.Priority < fw.Priority || o.Priority == fw.Priority && isDeny(o) {
			same, apart = &first, &firstApart
		}
		if !sharesTarget(fw, o) {
			same = apart
		}
		*same = append(*same, o)
	}
	for _, l := range [][]*compute.Firewall{first, after, firstApart, afterApart} {
		slices.SortFunc(l, func(a, b *compute.Firewall) int {
			return cmp.Or(cmp.Compare(a.Priority, b.Priority), strings.Compare(a.Name, b.Name))
		})
	}
	if !isDeny(fw) {
		for _, d := range first {
			if !covers(d, fw) {
				continue
			}
			way := ""
			if d.Priority > 0 {
				way = fmt.Sprintf("; a --priority below %d puts it first", d.Priority)
			}
			return []string{fmt.Sprintf("warning: rule %s has no effect: deny rule %s comes first and matches everything it allows%s", fw.Name, ruleNames([]*compute.Firewall{d}), way)}
		}
		return nil
	}
	var out []string
	switch {
	case len(first) > 0:
		out = append(out, "still let through by an allow rule that comes first: "+ruleNames(first))
	case len(firstApart) == 0:
		out = append(out, "no allow rule of the network comes before it")
	}
	if len(firstApart) > 0 {
		out = append(out, "still let through at an instance that is also a target of an allow rule that comes first: "+ruleNames(firstApart))
	}
	if len(after) > 0 {
		out = append(out, "it wins over what these allow: "+ruleNames(after))
	}
	if len(afterApart) > 0 {
		out = append(out, "at an instance that is also a target of these, it wins over what they allow: "+ruleNames(afterApart))
	}
	return out
}

// sayStanding prints ruleStanding of a rule about to be written.
func (c *client) sayStanding(ctx context.Context, rt *app.Runtime, fw *compute.Firewall) {
	if fw.Disabled {
		return
	}
	all, err := c.listFirewalls(ctx)
	if err != nil {
		rt.Infof("warning: the other rules of network %s were not read, so polyctl cannot say which come first: %v", lastSegment(fw.Network), err)
		return
	}
	for _, line := range ruleStanding(fw, all) {
		if isDeny(fw) {
			line = "deny rule " + fw.Name + ": " + line
		}
		rt.Infof("%s", line)
	}
}

// confirmDeny asks before a deny rule is written: it can cut connections
// that work now. verb is "Create" or "Change"; false means it was declined.
// An allow rule, and one that is disabled, asks nothing.
func confirmDeny(ctx context.Context, rt *app.Runtime, fw *compute.Firewall, verb string) error {
	if !isDeny(fw) || fw.Disabled {
		return nil
	}
	s := &ruleSpec{deny: true, protocols: protocolsOf(fw), sources: fw.SourceRanges, dests: fw.DestinationRanges, targetTags: fw.TargetTags}
	ok, err := rt.Confirm(ctx, fmt.Sprintf("%s deny rule %s (%s %s, priority %d, network %s)?", verb, fw.Name,
		strings.ToLower(fw.Direction), s.summary(), fw.Priority, lastSegment(fw.Network)), false)
	if err != nil {
		return err
	}
	if !ok {
		return platform.Declinedf("firewall rule %s was not %sd", fw.Name, strings.ToLower(verb))
	}
	return nil
}
