package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// The ensure of a firewall rule only ever adds: ranges, target tags and
// protocols missing from an existing rule are added to what it has (a
// union), and nothing it has is removed. A rule on another network, with
// the other direction or action, or disabled is left alone and reported
// (exit code 1): polyctl does not move, turn or enable a rule somebody set
// up that way.

// lbHealthCheckPreset is the preset of `firewall ensure --preset`.
const lbHealthCheckPreset = "lb-health-check"

// lbHealthCheckRanges are the source ranges of Google Cloud load balancer
// health checks (published by Google, not configurable).
var lbHealthCheckRanges = []string{"35.191.0.0/16", "130.211.0.0/22"}

// defaultLBNetworkTag is the network tag the health check rule targets
// when defaults.gcp.lb_network_tag is not set.
const defaultLBNetworkTag = "lb-health-check"

// lbFirewallDescription is the description of a health check rule.
func lbFirewallDescription(network string) string {
	return "Allow health check and proxy traffic for load balancer on " + network
}

// fitName shortens a resource name longer than 63 characters: it is cut
// and ends with "-" and a 6 character hash of the full name, so that two
// long names stay distinct and the same name always gives the same result.
func fitName(name string) string {
	if len(name) <= 63 {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	base := strings.TrimRight(name[:63-7], "-")
	return base + "-" + hex.EncodeToString(sum[:])[:6]
}

// isForbidden reports a 403 that is a missing permission: not a disabled
// API, not a quota.
func isForbidden(err error) bool {
	var ge *googleapi.Error
	if !errors.As(err, &ge) || ge.Code != http.StatusForbidden {
		return false
	}
	reason := googleReason(err)
	return reason != "accessNotConfigured" && !isCapacity(reason) && !isCapacityMessage(ge.Message) &&
		!strings.Contains(ge.Message, "has not been used") && !strings.Contains(ge.Message, "is disabled")
}

// ------------------------------------------------------------ allowed

// protocolRanges returns the port ranges have allows for protocol, and
// whether an entry of it allows every port.
func protocolRanges(have []*compute.FirewallAllowed, proto string) (ranges []platform.PortRange, every, found bool) {
	for _, h := range have {
		if !strings.EqualFold(h.IPProtocol, proto) && !strings.EqualFold(h.IPProtocol, "all") {
			continue
		}
		found = true
		if len(h.Ports) == 0 {
			every = true
			continue
		}
		rs, err := platform.ParsePortSpec(strings.Join(h.Ports, ","))
		if err == nil {
			ranges = append(ranges, rs...)
		}
	}
	return ranges, every, found
}

// coversAllowed reports whether have allows everything want allows. With
// anyPort, any entry of the protocol is enough.
func coversAllowed(have []*compute.FirewallAllowed, want *compute.FirewallAllowed, anyPort bool) bool {
	ranges, every, found := protocolRanges(have, want.IPProtocol)
	switch {
	case every, found && anyPort:
		return true
	case !found, len(want.Ports) == 0:
		return false
	}
	wantRanges, err := platform.ParsePortSpec(strings.Join(want.Ports, ","))
	if err != nil {
		return false
	}
	for _, w := range wantRanges {
		if !slices.ContainsFunc(ranges, func(r platform.PortRange) bool { return r.Contains(w) }) {
			return false
		}
	}
	return true
}

// mergeAllowed returns have with the entries of add merged in: ports are
// added to the entry of their protocol, and an entry without ports makes
// its protocol allow every port. have is not modified.
func mergeAllowed(have, add []*compute.FirewallAllowed) []*compute.FirewallAllowed {
	out := make([]*compute.FirewallAllowed, 0, len(have)+len(add))
	for _, h := range have {
		cp := *h
		cp.Ports = slices.Clone(h.Ports)
		out = append(out, &cp)
	}
	for _, a := range add {
		i := slices.IndexFunc(out, func(e *compute.FirewallAllowed) bool { return strings.EqualFold(e.IPProtocol, a.IPProtocol) })
		if i < 0 {
			cp := *a
			cp.Ports = slices.Clone(a.Ports)
			out = append(out, &cp)
			continue
		}
		e := out[i]
		if len(a.Ports) == 0 || len(e.Ports) == 0 {
			e.Ports = nil
			continue
		}
		rs, err1 := platform.ParsePortSpec(strings.Join(e.Ports, ","))
		more, err2 := platform.ParsePortSpec(strings.Join(a.Ports, ","))
		if err1 != nil || err2 != nil {
			for _, p := range a.Ports {
				if !slices.Contains(e.Ports, p) {
					e.Ports = append(e.Ports, p)
				}
			}
			continue
		}
		e.Ports = portStrings(append(rs, more...))
	}
	return out
}

// ------------------------------------------------------------ ensure

// firewallEnsureSpec is the rule an ensure converges to.
type firewallEnsureSpec struct {
	Name      string
	Network   string
	Direction string
	// Protocols are what the rule allows, or denies with Deny.
	Deny      bool
	Protocols []*compute.FirewallAllowed
	// AnyPort: an existing entry of a protocol satisfies the entry of
	// Protocols of that protocol whatever its ports (the preset without
	// explicit ports only needs the rule to allow tcp).
	AnyPort bool
	// Ranges are the source ranges of an ingress rule, the destination
	// ranges of an egress one; Limits the ranges of the other list, which
	// limit the addresses of the instances the rule applies to.
	Ranges     []string
	Limits     []string
	TargetTags []string
	// Exact refuses to add ranges or protocols to a rule that applies to
	// more than Limits and TargetTags name: the addition would too.
	Exact bool
	// Priority is set on creation; an existing rule gets it only with
	// SetPriority.
	Priority    int64
	SetPriority bool
	// Description is set on creation; an existing rule gets it only with
	// SetDescription.
	Description    string
	SetDescription bool
	Wait           bool
	Timeout        time.Duration
	// SkipForbidden turns a missing permission into a skipped step (the
	// load balancer ensure goes on without the rule) instead of an error.
	SkipForbidden bool
}

// ends are the source and destination ranges of a rule of the direction
// of s, given the ranges of the other end and the limits.
func (s *firewallEnsureSpec) ends(ranges, limits []string) (sources, dests []string) {
	if s.Direction == dirEgress {
		return limits, ranges
	}
	return ranges, limits
}

// skipped is the step of a rule polyctl may not manage.
func (s *firewallEnsureSpec) skipped(err error) platform.Step {
	return platform.Step{Resource: "firewall/" + s.Name, Action: platform.Skipped,
		Desc: "no permission to manage firewall rules (compute.firewalls.*); create the rule by hand or the health checks fail: " + err.Error()}
}

// ensureFirewallStep observes the rule (read-only, also in a dry run) and
// returns the step that creates it, adds what it lacks, or reports it
// unchanged, and the rule as the step leaves it (nil when it writes
// nothing). A rule that cannot be converged without moving, turning or
// enabling it is an error.
func (c *client) ensureFirewallStep(ctx context.Context, s firewallEnsureSpec) (platform.Step, *compute.Firewall, error) {
	res := "firewall/" + s.Name
	fw, err := c.findFirewall(ctx, s.Name)
	if err != nil {
		if s.SkipForbidden && isForbidden(err) {
			return s.skipped(err), nil, nil
		}
		return platform.Step{}, nil, err
	}
	apply := func(desc string, write func(ctx context.Context) error) func(ctx context.Context) (platform.Change, error) {
		return func(ctx context.Context) (platform.Change, error) {
			wctx, cancel, conv := deadline(ctx, s.Timeout, res, "done")
			defer cancel()
			if err := write(wctx); err != nil {
				if s.SkipForbidden && isForbidden(err) {
					st := s.skipped(err)
					return platform.Change{Action: platform.Skipped, Detail: st.Desc}, nil
				}
				return platform.Change{}, conv(err)
			}
			if !s.Wait {
				return platform.Change{Detail: desc + " (requested)"}, nil
			}
			return platform.Change{}, nil
		}
	}
	ranges, _ := unionRanges(nil, s.Ranges)
	limits, _ := unionRanges(nil, s.Limits)
	if fw == nil {
		spec := &ruleSpec{direction: s.Direction, deny: s.Deny, protocols: s.Protocols, targetTags: s.TargetTags, priority: s.Priority}
		spec.sources, spec.dests = s.ends(ranges, limits)
		body := c.firewallBody(s.Name, s.Network, spec, s.Description)
		desc := spec.summary()
		return platform.Step{Resource: res, Action: platform.Created, Desc: desc, Attrs: ruleAttrs(spec.priority, spec.sources, spec.dests),
			Apply: apply(desc, func(ctx context.Context) error { return c.insertFirewall(ctx, body, s.Wait) })}, body, nil
	}
	if err := refuseEnsure(fw, s.Network, s.Direction, actionWord(s.Deny)); err != nil {
		return platform.Step{}, nil, err
	}
	have, haveLimits := fw.SourceRanges, fw.DestinationRanges
	if s.Direction == dirEgress {
		have, haveLimits = haveLimits, have
	}
	patch := &compute.Firewall{}
	var details []string
	union, added := unionRanges(have, ranges)
	if len(added) > 0 {
		details = append(details, fmt.Sprintf("+%s (now %s)", strings.Join(added, ", +"), output.Count(len(union), "range", "ranges")))
	}
	// A rule without limits already applies to every address of its
	// instances: adding one would narrow it, a removal in effect.
	limited, addedLimits := haveLimits, []string(nil)
	if len(haveLimits) > 0 {
		if limited, addedLimits = unionRanges(haveLimits, limits); len(addedLimits) > 0 {
			word := nearWord(s.Direction)
			details = append(details, fmt.Sprintf("+%s %s (now %s)", word, strings.Join(addedLimits, ", +"+word+" "), output.Count(len(limited), "range", "ranges")))
		}
	}
	sources, dests := s.ends(union, limited)
	if err := oneFamily(sources, dests); err != nil {
		return platform.Step{}, nil, err
	}
	addSources, addDests := s.ends(added, addedLimits)
	if len(addSources) > 0 {
		patch.SourceRanges = sources
	}
	if len(addDests) > 0 {
		patch.DestinationRanges = dests
	}
	// A rule without target tags or target service accounts already applies
	// to every instance of the network: adding a tag would narrow it to the
	// tagged instances, a removal in effect, so it is left as it is. A rule
	// that targets service accounts cannot take tags as well.
	if len(fw.TargetServiceAccounts) > 0 && len(s.TargetTags) > 0 {
		return platform.Step{}, nil, fmt.Errorf("firewall rule %s targets service accounts, not network tags: polyctl does not change its targets; fix it by hand, or pass another rule name", s.Name)
	}
	tags, addedTags := slices.Clone(fw.TargetTags), []string(nil)
	for _, t := range s.TargetTags {
		if !everyInstance(fw) && !slices.Contains(tags, t) {
			tags = append(tags, t)
			addedTags = append(addedTags, t)
		}
	}
	if len(addedTags) > 0 {
		patch.TargetTags = tags
		details = append(details, "+tag "+strings.Join(addedTags, ", +tag "))
	}
	var missing []*compute.FirewallAllowed
	protocols := protocolsOf(fw)
	for _, p := range s.Protocols {
		if !coversAllowed(protocols, p, s.AnyPort) {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		if merged := mergeAllowed(protocols, missing); s.Deny {
			patch.Denied = asDenied(merged)
		} else {
			patch.Allowed = merged
		}
		details = append(details, "+"+strings.ReplaceAll(allowedLabel(missing), " ", ", +"))
	}
	if s.Exact && len(added)+len(missing) > 0 {
		if len(s.Limits) > 0 && len(haveLimits) == 0 {
			word := nearWord(s.Direction)
			return platform.Step{}, nil, fmt.Errorf("firewall rule %s has no %s ranges, so what this adds would apply to every address of its instances, not only to %s: pass another rule name, or limit the rule first with `polyctl gcp compute firewall update %s --%s-range`",
				s.Name, word, strings.Join(limits, ", "), s.Name, word)
		}
		if len(s.TargetTags) > 0 && everyInstance(fw) {
			return platform.Step{}, nil, fmt.Errorf("firewall rule %s has no target tags, so what this adds would apply to every instance of network %s, not only to the ones tagged %s: pass another rule name, or limit the rule first with `polyctl gcp compute firewall update %s --target-tag`",
				s.Name, lastSegment(fw.Network), strings.Join(s.TargetTags, ", "), s.Name)
		}
	}
	if s.SetPriority && fw.Priority != s.Priority {
		patch.Priority = s.Priority
		patch.ForceSendFields = append(patch.ForceSendFields, "Priority")
		details = append(details, priorityChange(fw.Priority, s.Priority))
	}
	if s.SetDescription && fw.Description != s.Description {
		patch.Description = s.Description
		patch.ForceSendFields = append(patch.ForceSendFields, "Description")
		details = append(details, "description")
	}
	if len(details) == 0 {
		return platform.Step{Resource: res, Action: platform.Unchanged, Desc: (&ruleSpec{deny: s.Deny, protocols: protocols, sources: fw.SourceRanges, dests: fw.DestinationRanges, targetTags: fw.TargetTags, priority: fw.Priority}).summary(),
			Attrs: ruleAttrs(fw.Priority, sources, dests)}, nil, nil
	}
	after := mergedRule(fw, patch, nil)
	if after.Priority == fw.Priority {
		details = append(details, priorityChange(fw.Priority, after.Priority))
	}
	desc := strings.Join(details, "; ")
	return platform.Step{Resource: res, Action: platform.Updated, Desc: desc, Attrs: ruleAttrs(after.Priority, sources, dests),
		Apply: apply(desc, func(ctx context.Context) error {
			if err := c.firewallUnchanged(ctx, fw); err != nil {
				return err
			}
			return c.patchFirewall(ctx, s.Name, patch, s.Wait)
		})}, after, nil
}

// ruleAttrs carries the priority of a rule, as the change leaves it, and
// its ranges in the report.
func ruleAttrs(priority int64, sources, dests []string) map[string]string {
	attrs := map[string]string{"priority": strconv.FormatInt(priority, 10)}
	if len(sources) > 0 {
		attrs["source_ranges"] = strings.Join(sources, ",")
	}
	if len(dests) > 0 {
		attrs["destination_ranges"] = strings.Join(dests, ",")
	}
	return attrs
}

// LBFirewallOptions configure EnsureLBFirewall.
type LBFirewallOptions struct {
	// Network is the VPC network of the load balancer backends; Region
	// the region whose subnetworks may send health check and proxy
	// traffic (subnetworks are regional, so the rule widens as load
	// balancers in other regions run the ensure).
	Network string
	Region  string
	// Name is the rule name (default allow-lb-health-check-{network},
	// shortened with a hash when longer than 63 characters).
	Name string
	// TargetTag is the network tag the rule targets (default
	// lb-health-check).
	TargetTag string
	// Ports are the tcp ports to allow (default: every tcp port).
	Ports []string
	// Allowed replaces the allowed protocols entirely (--allow).
	Allowed []*compute.FirewallAllowed
	// Description is set on a rule created now (default
	// "Allow health check and proxy traffic for load balancer on {network}").
	Description string
	Wait        bool
	Timeout     time.Duration
	// SkipForbidden makes a missing permission a skipped step instead of
	// an error: a load balancer ensure goes on (a shared VPC host project
	// may manage the rules).
	SkipForbidden bool
}

// buildLBFirewallSourceRanges returns the source ranges a health check
// rule needs, sorted and without repeats: the health check ranges, the
// primary and secondary ranges of the network's subnetworks in the region,
// and its proxy-only subnetworks (already among the subnetworks; kept as a
// source of their own).
func buildLBFirewallSourceRanges(subnets []*compute.Subnetwork) []string {
	all := slices.Concat(lbHealthCheckRanges, vpcRanges(subnets), proxyOnlySubnets(subnets))
	out, _ := unionRanges(nil, all)
	return out
}

// EnsureLBFirewall observes the load balancer health check rule of a
// network and returns the step that creates it, adds the source ranges,
// target tag or tcp entry it lacks (never removing anything), or reports it
// unchanged. The observation runs at once (in a dry run too); the step
// writes when the plan runs. A rule that is disabled or not ingress is an
// error (exit code 1), left for a person to fix.
func (c *client) EnsureLBFirewall(ctx context.Context, o LBFirewallOptions) (platform.Step, error) {
	if o.Name == "" {
		o.Name = fitName("allow-lb-health-check-" + o.Network)
	}
	if o.TargetTag == "" {
		o.TargetTag = defaultLBNetworkTag
	}
	if o.Description == "" {
		o.Description = lbFirewallDescription(o.Network)
	}
	spec := firewallEnsureSpec{Name: o.Name, Network: o.Network, Direction: dirIngress, Priority: defaultFirewallPriority,
		TargetTags: []string{o.TargetTag}, Description: o.Description, Wait: o.Wait, Timeout: o.Timeout, SkipForbidden: o.SkipForbidden}
	switch {
	case len(o.Allowed) > 0:
		spec.Protocols = o.Allowed
	case len(o.Ports) > 0:
		spec.Protocols = []*compute.FirewallAllowed{{IPProtocol: "tcp", Ports: o.Ports}}
	default:
		spec.Protocols = []*compute.FirewallAllowed{{IPProtocol: "tcp"}}
		spec.AnyPort = true
	}
	subnets, err := c.subnetworksOf(ctx, o.Region, o.Network)
	if err != nil {
		if o.SkipForbidden && isForbidden(err) {
			return spec.skipped(err), nil
		}
		return platform.Step{}, err
	}
	spec.Ranges = buildLBFirewallSourceRanges(subnets)
	step, _, err := c.ensureFirewallStep(ctx, spec)
	return step, err
}

// ------------------------------------------------------------ instance tag

// setInstanceTags replaces the network tags of an instance; fingerprint
// must be the one of the tags as read.
func (c *client) setInstanceTags(ctx context.Context, zone, name string, items []string, fingerprint string, wait bool) error {
	op, err := c.compute.Instances.SetTags(c.project, zone, name, &compute.Tags{Items: items, Fingerprint: fingerprint}).Context(ctx).Do()
	if err != nil {
		return err
	}
	if !wait {
		return opError(op)
	}
	return c.waitZoneOp(ctx, zone, op)
}

// EnsureInstanceTag returns the step that adds a network tag to an
// instance (any status, TERMINATED included). Tags are replaced as a
// whole, so the existing ones are always sent along, with the fingerprint
// of the tags as read; a stale fingerprint (the tags changed in between)
// is re-read and retried once. stored is called with the instance read
// after the change.
func (c *client) EnsureInstanceTag(zone string, in *compute.Instance, tag string, wait bool, timeout time.Duration, stored func(*compute.Instance)) platform.Step {
	res := "instance/" + in.Name + "/tag"
	var have []string
	if in.Tags != nil {
		have = in.Tags.Items
	}
	if slices.Contains(have, tag) {
		return platform.Step{Resource: res, Action: platform.Unchanged, Desc: tag}
	}
	return platform.Step{Resource: res, Action: platform.Created, Desc: tag, Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, timeout, res, "done")
		defer cancel()
		cur := in
		for attempt := 0; ; attempt++ {
			var items []string
			fp := ""
			if cur.Tags != nil {
				items, fp = slices.Clone(cur.Tags.Items), cur.Tags.Fingerprint
			}
			if slices.Contains(items, tag) {
				return platform.Change{Action: platform.Unchanged, Detail: tag}, nil
			}
			err := c.setInstanceTags(wctx, zone, in.Name, append(items, tag), fp, wait)
			if err != nil && attempt == 0 && isFingerprintMismatch(err) {
				if cur, err = c.getInstance(wctx, zone, in.Name); err != nil {
					return platform.Change{}, conv(err)
				}
				continue
			}
			if err != nil {
				return platform.Change{}, conv(computeErr(err))
			}
			break
		}
		if stored != nil {
			if after, err := c.getInstance(ctx, zone, in.Name); err == nil {
				stored(after)
			}
		}
		if !wait {
			return platform.Change{Detail: tag + " (requested)"}, nil
		}
		return platform.Change{}, nil
	}}
}

// ------------------------------------------------------------ command

func firewallEnsureCmd(rt *app.Runtime) *cobra.Command {
	var rf ruleFlags
	var preset, region, instance, zone string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "ensure [<name>]",
		Short: "Create a firewall rule, or add to an existing one what it lacks",
		Long: help(docFirewall,
			`Make sure a VPC firewall rule allows (or denies) what you ask for. Only
what is missing is written, so the command can be run again and again.`,
			`What it changes:
  - A missing rule is created.
  - An existing rule gets the protocols, ranges and target tags it
    lacks. Nothing is ever removed: use "firewall update" for that.
  - --priority and --description change an existing rule only when
    you pass them.`,
			ruleHelp,
			`Load balancers:
  --preset lb-health-check makes the rule that the health checks and
  proxies of load balancers need. Its name, protocols and ranges are
  worked out for you, for the subnetworks of the network in --region.
  --instance <name|id> also puts the tag of the rule on that instance.`,
			`On a terminal:
  Without <name> and --preset, you choose a rule or name a new one, and
  what it lacks is asked for.`,
			`In scripts:
  <name>, --allow or --deny, and a range are required, unless you pass
  --preset. To write a deny rule, pass --yes too.`),
		Example: `  # SSH from the internal network, to the instances tagged ssh-internal
  polyctl gcp compute firewall ensure allow-ssh-internal --allow tcp:22 \
    --source-range 10.0.0.0/8 --target-tag ssh-internal

  # the rule load balancers need, and its tag on an instance; plan only
  polyctl gcp compute firewall ensure --preset lb-health-check \
    --instance web-1 --dry-run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			fl := cmd.Flags()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			name := ""
			if len(args) == 1 {
				name = args[0]
				if err := checkFirewallName(name); err != nil {
					return err
				}
			}
			var picked *client
			if name == "" && preset == "" && rt.Interactive() {
				if preset, name, picked, err = pickEnsureRule(ctx, rt); err != nil {
					return err
				}
			}
			switch preset {
			case "":
				return runFirewallEnsure(cmd, rt, &rf, name, picked, wait, timeout, region, instance, zone)
			case lbHealthCheckPreset:
			default:
				return app.UsageErrf("unknown --preset %q (the only preset is %s)", preset, lbHealthCheckPreset)
			}
			for _, f := range []string{"deny", "source-range", "destination-range", "direction", "priority"} {
				if fl.Changed(f) {
					return app.UsageErrf("--%s does not apply to --preset %s: the preset computes the ranges, is an ingress allow rule and has priority 1000", f, lbHealthCheckPreset)
				}
			}
			if zone != "" && instance == "" {
				return app.UsageErrf("--zone locates the --instance; pass --instance too")
			}
			if len(rf.targetTags) > 1 {
				return app.UsageErrf("--preset %s targets one network tag; pass --target-tag once", lbHealthCheckPreset)
			}
			var allowed []*compute.FirewallAllowed
			if fl.Changed("allow") {
				if allowed, err = parseAllow(rf.allow); err != nil {
					return err
				}
			}
			var c *client
			var profile string
			var located *locatedInstance
			if instance != "" {
				if located, err = resolveInstance(ctx, rt, instance, zone, false); err != nil {
					return err
				}
				c, profile = located.c, located.profile
			} else if c, profile, err = openEnsuring(ctx, rt, "firewall rule", lbHealthCheckPreset, presetRuleIn(rt, name, rf.network, region)); err != nil {
				// The profile that holds the rule of the preset, else the
				// one a new rule goes to.
				return err
			}
			placed := located != nil
			network := rf.network
			if network == "" && located != nil && len(located.inst.NetworkInterfaces) > 0 {
				network = lastSegment(located.inst.NetworkInterfaces[0].Network)
			}
			if network, err = defaultNetwork(rt, profile, network); err != nil {
				return err
			}
			if located != nil {
				var nets []string
				for _, nic := range located.inst.NetworkInterfaces {
					nets = append(nets, lastSegment(nic.Network))
				}
				if !slices.Contains(nets, network) {
					return app.UsageErrf("instance %s is not attached to network %s (its networks: %s): the tag would not let health checks reach it", located.name(), network, strings.Join(nets, ", "))
				}
			}
			if region == "" && located != nil {
				region = located.region()
			}
			if region == "" {
				if region, err = presetRegion(rt, profile, ""); err != nil {
					return err
				}
			}
			if region == "" && rt.Interactive() {
				// The subnetworks of the network tell the regions: in the
				// project a new rule goes to.
				if c, err = newProject(ctx, rt, c, "the firewall rule"); err != nil {
					return err
				}
				placed = true
				if region, err = pickHealthCheckRegion(ctx, rt, c, network); err != nil {
					return err
				}
			}
			if region == "" {
				return app.UsageErrf("--region is required with --preset %s (the region whose subnetworks the rule allows; or set defaults.gcp.zone)", lbHealthCheckPreset)
			}
			tag := ""
			if len(rf.targetTags) == 1 {
				tag = strings.TrimSpace(rf.targetTags[0])
				if tag == "" {
					return app.UsageErrf("--target-tag must not be empty")
				}
			}
			if tag, err = rt.Setting(profile, platform.GCP, "lb_network_tag", tag); err != nil {
				return err
			}
			if name, err = presetRuleName(rt, name, network, region); err != nil {
				return err
			}
			if !placed {
				// The project that holds the rule, else the one a new rule
				// goes to.
				if c, err = ensureProject(ctx, rt, c, profile, "firewall rule", name, firewallFound(name)); err != nil {
					return err
				}
			}
			if _, err := c.network(ctx, network); err != nil {
				return c.placed(err)
			}
			desc := ""
			if fl.Changed("description") {
				desc = rf.description
			}
			step, err := c.EnsureLBFirewall(ctx, LBFirewallOptions{Network: network, Region: region, Name: name, TargetTag: tag,
				Allowed: allowed, Description: desc, Wait: wait, Timeout: timeout})
			if err != nil {
				return err
			}
			var plan platform.Plan
			plan.Add(step)
			if located != nil {
				l := located
				plan.Add(c.EnsureInstanceTag(l.zone, l.inst, tag, wait, timeout, func(in *compute.Instance) { storeInstance(ctx, rt, l.c, l.profile, in) }))
			}
			return rt.Ensure(ctx, "gcp.compute.firewall.ensure", c.at(region), &plan)
		},
	}
	rf.register(cmd, true)
	fl := cmd.Flags()
	fl.Lookup("priority").Usage = "priority of a new rule, 0 to 65535 (default 1000); an existing rule keeps its own"
	fl.StringVar(&preset, "preset", "", "lb-health-check: the rule that load balancer health checks and proxies need")
	fl.StringVar(&region, "region", "", "with --preset: region whose subnetworks may connect (default: the region of --instance)")
	fl.StringVar(&instance, "instance", "", "with --preset: also put the tag of the rule on this instance, <name|id>")
	fl.StringVar(&zone, "zone", "", "zone of --instance; only an instance in this zone is used")
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// presetRegion is the region of --preset lb-health-check when --region
// (flag) is not given: the region of the profile's defaults.gcp.zone, ""
// when none is set.
func presetRegion(rt *app.Runtime, profile, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	z, err := rt.Setting(profile, platform.GCP, "zone", "")
	if err != nil || z == "" {
		return "", err
	}
	return regionOf(z), nil
}

// presetRuleName is the name of the rule of --preset lb-health-check on
// network in region: explicit when given, else naming.gcp_lb_firewall,
// shortened to fit.
func presetRuleName(rt *app.Runtime, explicit, network, region string) (string, error) {
	rendered, err := rt.ResourceName("gcp_lb_firewall", explicit, map[string]string{"network": network, "region": region})
	if err != nil {
		return "", app.UsageErrf("%v", err)
	}
	name := fitName(rendered)
	return name, checkFirewallName(name)
}

// presetRuleIn is the lookup of openEnsuring for --preset lb-health-check
// without --instance: whether a project has the rule the preset names in
// the profile looked in (its defaults.gcp.network and zone serve when the
// flags are not given). A profile where the region is not known holds no
// rule.
func presetRuleIn(rt *app.Runtime, explicit, networkFlag, regionFlag string) func(ctx context.Context, pc *client) (bool, error) {
	return func(ctx context.Context, pc *client) (bool, error) {
		profile, err := rt.ProfileFor(platform.GCP)
		if err != nil {
			return false, err
		}
		network, err := defaultNetwork(rt, profile, networkFlag)
		if err != nil {
			return false, err
		}
		region, err := presetRegion(rt, profile, regionFlag)
		if err != nil || region == "" {
			return false, err
		}
		name, err := presetRuleName(rt, explicit, network, region)
		if err != nil {
			return false, err
		}
		return firewallFound(name)(ctx, pc)
	}
}

// firewallFound tells whether a project has the firewall rule name, for
// ensureProject.
func firewallFound(name string) func(ctx context.Context, pc *client) (bool, error) {
	return func(ctx context.Context, pc *client) (bool, error) {
		fw, err := pc.findFirewall(ctx, name)
		return fw != nil, err
	}
}

// refuseEnsure reports what ensure does not do to the existing rule fw:
// move it to another network, change its direction or its action (allow or
// deny), each checked unless empty, or enable it.
func refuseEnsure(fw *compute.Firewall, network, direction, action string) error {
	switch {
	case network != "" && lastSegment(fw.Network) != network:
		return fmt.Errorf("firewall rule %s exists on network %s, not %s: polyctl does not move a rule to another network; delete it, or pass another rule name", fw.Name, lastSegment(fw.Network), network)
	case direction != "" && fw.Direction != direction:
		return fmt.Errorf("firewall rule %s is an %s rule, not %s: polyctl does not change the direction of a rule; fix or delete it by hand", fw.Name, fw.Direction, direction)
	case fw.Disabled:
		return fmt.Errorf("firewall rule %s is disabled: polyctl does not enable a rule somebody disabled; enable it by hand (or delete it) and run ensure again", fw.Name)
	case action != "" && action != actionWord(isDeny(fw)):
		return fmt.Errorf("firewall rule %s is %s rule: polyctl does not turn it into %s rule; delete it, or pass another rule name", fw.Name, aRule(isDeny(fw)), aRule(!isDeny(fw)))
	}
	return nil
}

// runFirewallEnsure is the ensure of a rule given in full (no preset);
// picked is the client of the project of a rule picked from the list.
func runFirewallEnsure(cmd *cobra.Command, rt *app.Runtime, rf *ruleFlags, name string, picked *client, wait bool, timeout time.Duration, region, instance, zone string) error {
	ctx := cmd.Context()
	fl := cmd.Flags()
	if name == "" {
		return app.UsageErrf("the rule name is required without --preset: firewall ensure <name> --allow ... --source-range ...")
	}
	if region != "" || instance != "" || zone != "" {
		return app.UsageErrf("--region, --instance and --zone apply to --preset %s", lbHealthCheckPreset)
	}
	if !rt.Interactive() {
		// Refused before anything is read.
		if _, err := rf.parseRule(); err != nil {
			return err
		}
	}
	var c *client
	var profile string
	var err error
	if picked != nil {
		c, profile, err = openGCP(ctx, rt)
	} else {
		// The profile that holds the rule, else the one a new rule goes to.
		c, profile, err = openEnsuring(ctx, rt, "firewall rule", name, firewallNamed(name))
	}
	if err != nil {
		return err
	}
	if picked != nil {
		// The rule picked from the list, in its project.
		c = picked
	} else if name != "" {
		if c, err = ensureProject(ctx, rt, c, profile, "firewall rule", name, firewallFound(name)); err != nil {
			return err
		}
	} else if c, err = newProject(ctx, rt, c, "the new firewall rule"); err != nil {
		return err
	}
	var have *compute.Firewall
	if rt.Interactive() {
		if have, err = c.findFirewall(ctx, name); err != nil {
			return err
		}
		if have != nil {
			// What ensure refuses is refused before anything is asked;
			// the network and direction only when the flags name them
			// (the existing rule's are used otherwise).
			dir := ""
			if fl.Changed("direction") {
				if dir, err = parseDirection(rf.direction); err != nil {
					return err
				}
			}
			action := ""
			if len(rf.allow)+len(rf.deny) > 0 {
				action = actionWord(len(rf.deny) > 0)
			}
			if err := refuseEnsure(have, lastSegment(rf.network), dir, action); err != nil {
				return err
			}
		}
	}
	network := rf.network
	if network == "" && have != nil {
		network = lastSegment(have.Network)
	}
	if network, err = ruleNetwork(ctx, rt, c, profile, network); err != nil {
		return err
	}
	if err := askRule(ctx, rt, c, rf, network, have); err != nil {
		return err
	}
	spec, err := rf.parseRule()
	if err != nil {
		return err
	}
	if _, err := c.network(ctx, network); err != nil {
		return c.placed(err)
	}
	ranges, limits := spec.sources, spec.dests
	if spec.direction == dirEgress {
		ranges, limits = limits, ranges
	}
	step, after, err := c.ensureFirewallStep(ctx, firewallEnsureSpec{Name: name, Network: network, Direction: spec.direction, Deny: spec.deny, Protocols: spec.protocols,
		Ranges: ranges, Limits: limits, TargetTags: spec.targetTags, Exact: true, Priority: rf.priority, SetPriority: fl.Changed("priority"),
		Description: rf.description, SetDescription: fl.Changed("description"), Wait: wait, Timeout: timeout})
	if err != nil {
		return err
	}
	if after != nil {
		c.sayStanding(ctx, rt, after)
		if !rt.DryRun() {
			verb := "Create"
			if step.Action == platform.Updated {
				verb = "Change"
			}
			if err := confirmDeny(ctx, rt, after, verb); err != nil {
				return err
			}
		}
	}
	var plan platform.Plan
	plan.Add(step)
	return rt.Ensure(ctx, "gcp.compute.firewall.ensure", c.at(""), &plan)
}
