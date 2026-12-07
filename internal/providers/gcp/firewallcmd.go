package gcp

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

func newFirewallCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "firewall",
		Short: "Manage VPC firewall rules",
		Long: help(docFirewall,
			`Manage VPC firewall rules: the rules that say who may connect to the
instances of a network, and where they may connect to.`,
			`Start here:
  polyctl gcp compute firewall list           list the rules
  polyctl gcp compute firewall get <name>     show one rule
  polyctl gcp compute firewall ensure <name>  create a rule, or add to it`,
			`A rule belongs to one project and one network. The rules are read from
Google Cloud every time.`),
	}
	cmd.AddCommand(firewallListCmd(rt), firewallGetCmd(rt), firewallCreateCmd(rt), firewallUpdateCmd(rt), firewallDeleteCmd(rt), firewallEnsureCmd(rt))
	return cmd
}

// defaultNetwork resolves --network for a write: the flag, else
// defaults.gcp.network, else "default".
func defaultNetwork(rt *app.Runtime, profile, flag string) (string, error) {
	n, err := rt.Setting(profile, platform.GCP, "network", flag)
	if err != nil {
		return "", err
	}
	if n == "" {
		n = "default"
	}
	return lastSegment(n), nil
}

// ruleNetwork is defaultNetwork for a command that has a client: with
// neither the flag nor defaults.gcp.network, a project without a network
// named default gets a pick in the interactive flow (builtinNetwork).
func ruleNetwork(ctx context.Context, rt *app.Runtime, c *client, profile, flag string) (string, error) {
	n, err := rt.Setting(profile, platform.GCP, "network", flag)
	if err != nil || n != "" {
		return lastSegment(n), err
	}
	return builtinNetwork(ctx, rt, c)
}

func firewallTarget(c *client, profile string) platform.Target {
	return platform.Target{Platform: platform.GCP, Profile: profile, Project: c.project}
}

func firewallListCmd(rt *app.Runtime) *cobra.Command {
	var network string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the VPC firewall rules of the enabled projects",
		Long: help(docFirewall,
			`List the VPC firewall rules of every enabled project, sorted by priority
in each project: the rule with the lower number wins.`,
			`--network keeps the rules of one network, named exactly.`),
		Example: `  polyctl gcp compute firewall list

  # the rules of one network, as JSON
  polyctl gcp compute firewall list --network default -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			c, profile, err := openGCP(cmd.Context(), rt)
			if err != nil {
				return err
			}
			network := lastSegment(network)
			// The rules of every enabled project (of --project alone),
			// each project's own by priority.
			type projectRule struct {
				project string
				fw      *compute.Firewall
			}
			list, err := sweepProjects(cmd.Context(), c, func(ctx context.Context, pc *client) ([]projectRule, error) {
				all, err := pc.listFirewalls(ctx)
				if err != nil {
					return nil, err
				}
				var own []projectRule
				for _, fw := range all {
					if network == "" || lastSegment(fw.Network) == network {
						own = append(own, projectRule{pc.project, fw})
					}
				}
				return own, nil
			})
			if err != nil {
				return err
			}
			sort.SliceStable(list, func(i, j int) bool {
				if list[i].project != list[j].project {
					return list[i].project < list[j].project
				}
				if list[i].fw.Priority != list[j].fw.Priority {
					return list[i].fw.Priority < list[j].fw.Priority
				}
				return list[i].fw.Name < list[j].fw.Name
			})
			rows := make([]firewallView, 0, len(list))
			for _, r := range list {
				v := firewallFromAPI(r.fw)
				v.Project = r.project
				rows = append(rows, v)
			}
			where := c.projectsLabel(cmd.Context())
			title, said := "", []string(nil)
			switch {
			case len(rows) > 0:
				title, said = c.listTitle(cmd.Context(), output.Count(len(rows), "firewall rule", "firewall rules"), profile)
			case network != "":
				rt.Infof("note: no firewall rules on network %s in %s (gcp/%s)", network, where, profile)
			default:
				rt.Infof("note: no firewall rules in %s (gcp/%s)", where, profile)
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", headerProject, headerNetwork, "DIR", "PRI", "ALLOW", "SOURCES", "TARGET-TAGS"}, Empty: "no firewall rules",
					Context: []string{headerProject, headerNetwork}, Said: said, Optional: []string{"TARGET-TAGS"}}
				for _, r := range list {
					fw := r.fw
					name := fw.Name
					if fw.Disabled {
						name += " (disabled)"
					}
					g.Rows = append(g.Rows, []string{name, r.project, lastSegment(fw.Network), fw.Direction, strconv.FormatInt(fw.Priority, 10),
						ruleLabel(fw), strconv.Itoa(rangeCount(fw)), strings.Join(fw.TargetTags, ",")})
				}
				return g
			})
		}),
	}
	cmd.Flags().StringVar(&network, "network", "", "only the rules of this VPC network (exact name)")
	return cmd
}

func firewallGrid(v firewallView) output.Grid {
	label := func(rs []ruleView) string {
		var parts []string
		for _, r := range rs {
			p := r.Protocol
			if len(r.Ports) > 0 {
				p += ":" + strings.Join(r.Ports, ",")
			}
			parts = append(parts, p)
		}
		return strings.Join(parts, " ")
	}
	g := output.KV("name", v.Name, "project", v.Project, "network", v.Network, "direction", v.Direction, "priority", strconv.FormatInt(v.Priority, 10))
	if len(v.Denied) > 0 {
		g.Rows = append(g.Rows, []string{"denied", label(v.Denied)})
	} else {
		g.Rows = append(g.Rows, []string{"allowed", label(v.Allowed)})
	}
	if v.Direction == dirEgress {
		g.Rows = append(g.Rows, []string{"destination ranges", strings.Join(v.DestinationRanges, ", ")})
	} else {
		g.Rows = append(g.Rows, []string{"source ranges", strings.Join(v.SourceRanges, ", ")})
	}
	if len(v.SourceTags) > 0 {
		g.Rows = append(g.Rows, []string{"source tags", strings.Join(v.SourceTags, ", ")})
	}
	tags := strings.Join(v.TargetTags, ", ")
	if tags == "" {
		tags = "(every instance of the network)"
	}
	g.Rows = append(g.Rows, []string{"target tags", tags}, []string{"disabled", strconv.FormatBool(v.Disabled)},
		[]string{"description", v.Description}, []string{"created", v.CreationTimestamp})
	return g
}

func firewallGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Show one VPC firewall rule",
		Long: help(docFirewall,
			`Show one VPC firewall rule: its network, direction, priority, allowed
protocols, ranges and target tags.`,
			ruleArgHelp),
		Example: `  polyctl gcp compute firewall get allow-ssh-internal

  # as JSON
  polyctl gcp compute firewall get allow-ssh-internal -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, profile, err := openFirewallArg(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			c, name, err := firewallArg(cmd.Context(), rt, c, profile, args)
			if err != nil {
				return err
			}
			fw, err := c.getFirewall(cmd.Context(), name)
			if err != nil {
				return fmt.Errorf("%w (gcp/%s)", err, profile)
			}
			v := firewallFromAPI(fw)
			v.Project = c.project
			return rt.Render(v, func() output.Grid { return firewallGrid(v) })
		},
	}
}

// ruleFlags are the rule settings of create, update and ensure.
type ruleFlags struct {
	network      string
	allow        []string
	sourceRanges []string
	destRanges   []string
	targetTags   []string
	direction    string
	priority     int64
	description  string
}

func (f *ruleFlags) register(cmd *cobra.Command, withNetworkDefault bool) {
	fl := cmd.Flags()
	network := "VPC network of the rule"
	if withNetworkDefault {
		network += " (default: defaults.gcp.network, else default)"
	}
	fl.StringVar(&f.network, "network", "", network)
	fl.StringArrayVar(&f.allow, "allow", nil, "what to allow, <protocol>[:<ports>], such as tcp:80,443 or icmp (repeatable)")
	app.FlagValue(fl, "allow", "protocol[:ports]")
	fl.StringArrayVar(&f.sourceRanges, "source-range", nil, "source CIDR of an ingress rule (repeatable)")
	app.FlagValue(fl, "source-range", "cidr")
	fl.StringArrayVar(&f.destRanges, "destination-range", nil, "destination CIDR of an egress rule (repeatable)")
	app.FlagValue(fl, "destination-range", "cidr")
	fl.StringArrayVar(&f.targetTags, "target-tag", nil, "network tag of the instances the rule applies to (repeatable; without it: all)")
	app.FlagValue(fl, "target-tag", "tag")
	fl.StringVar(&f.direction, "direction", "ingress", "direction of the rule: ingress|egress")
	fl.Int64Var(&f.priority, "priority", defaultFirewallPriority, "priority of the rule, 0 to 65535; the lower number wins")
	fl.StringVar(&f.description, "description", "", "description of the rule")
}

// ruleSpec is a validated rule of create and ensure.
type ruleSpec struct {
	direction  string
	allowed    []*compute.FirewallAllowed
	sources    []string
	dests      []string
	targetTags []string
}

// parseRule validates the rule flags. An ingress rule needs a source
// range: the API would silently open a rule without one to 0.0.0.0/0. An
// egress rule takes destination ranges (it needs one for the same reason)
// and no source range.
func (f *ruleFlags) parseRule() (*ruleSpec, error) {
	if len(f.allow) == 0 {
		return nil, app.UsageErrf("--allow is required (e.g. --allow tcp:22)")
	}
	dir, err := parseDirection(f.direction)
	if err != nil {
		return nil, err
	}
	if err := checkPriority(f.priority); err != nil {
		return nil, err
	}
	s := &ruleSpec{direction: dir}
	if s.allowed, err = parseAllow(f.allow); err != nil {
		return nil, err
	}
	if s.sources, err = parseCIDRs("source-range", f.sourceRanges); err != nil {
		return nil, err
	}
	if s.dests, err = parseCIDRs("destination-range", f.destRanges); err != nil {
		return nil, err
	}
	switch dir {
	case dirIngress:
		if len(s.dests) > 0 {
			return nil, app.UsageErrf("--destination-range applies to egress rules; an ingress rule takes --source-range")
		}
		if len(s.sources) == 0 {
			return nil, app.UsageErrf("an ingress rule needs --source-range: without one Compute Engine opens the rule to 0.0.0.0/0 (pass --source-range 0.0.0.0/0 to mean that)")
		}
	case dirEgress:
		if len(s.sources) > 0 {
			return nil, app.UsageErrf("--source-range applies to ingress rules; an egress rule takes --destination-range")
		}
		if len(s.dests) == 0 {
			return nil, app.UsageErrf("an egress rule needs --destination-range: without one Compute Engine applies the rule to 0.0.0.0/0 (pass --destination-range 0.0.0.0/0 to mean that)")
		}
	}
	for _, t := range f.targetTags {
		if strings.TrimSpace(t) == "" {
			return nil, app.UsageErrf("--target-tag must not be empty")
		}
	}
	s.targetTags = dedupe(f.targetTags)
	return s, nil
}

// ruleDesc summarises a rule for a change report.
func ruleDesc(network string, s *ruleSpec) string {
	parts := []string{strings.ToLower(s.direction), allowedLabel(s.allowed)}
	if s.direction == dirEgress {
		parts = append(parts, plural(len(s.dests), "destination range"))
	} else {
		parts = append(parts, plural(len(s.sources), "source range"))
	}
	if len(s.targetTags) > 0 {
		parts = append(parts, "tag "+strings.Join(s.targetTags, ","))
	} else {
		parts = append(parts, "every instance")
	}
	return strings.Join(parts, ", ") + ", network " + network
}

// firewallBody is the rule a create sends.
func (c *client) firewallBody(name, network string, s *ruleSpec, priority int64, description string) *compute.Firewall {
	return &compute.Firewall{Name: name, Network: c.networkPath(network), Direction: s.direction, Priority: priority,
		Description: description, Allowed: s.allowed, SourceRanges: s.sources, DestinationRanges: s.dests, TargetTags: s.targetTags,
		ForceSendFields: []string{"Priority"}}
}

func firewallCreateCmd(rt *app.Runtime) *cobra.Command {
	var rf ruleFlags
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a VPC firewall rule",
		Long: help(docFirewall,
			`Create a VPC firewall rule in the project --project names, else in the
only enabled project (several: a list on a terminal, exit code 5 in
scripts).`,
			`A name that a rule of the project already has is refused: "firewall
ensure" adds to an existing rule, "firewall update" changes it.`,
			ruleHelp,
			`An ingress rule needs --source-range: pass 0.0.0.0/0 to mean everyone.
The network is --network, else defaults.gcp.network, else "default".`,
			`On a terminal:
  A missing name, --allow or range is asked for.`,
			`In scripts:
  The name, --allow and a range are required (exit code 2 without
  them).`),
		Example: `  # SSH from the internal network, to the instances tagged ssh-internal
  polyctl gcp compute firewall create allow-ssh-internal --allow tcp:22 \
    --source-range 10.0.0.0/8 --target-tag ssh-internal

  # HTTP and HTTPS from everywhere; show the plan, create nothing
  polyctl gcp compute firewall create allow-web --allow tcp:80,443 \
    --source-range 0.0.0.0/0 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if name != "" {
				if err := checkFirewallName(name); err != nil {
					return err
				}
			}
			if !rt.Interactive() {
				// Refused before anything is read.
				if _, err := rf.parseRule(); err != nil {
					return err
				}
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			if c, err = newProject(ctx, rt, c, "the new firewall rule"); err != nil {
				return err
			}
			network, err := ruleNetwork(ctx, rt, c, profile, rf.network)
			if err != nil {
				return err
			}
			if name == "" {
				if name, err = askFirewallName(ctx, rt, c); err != nil {
					return err
				}
			}
			if err := askRule(ctx, rt, c, &rf, network, nil); err != nil {
				return err
			}
			spec, err := rf.parseRule()
			if err != nil {
				return err
			}
			existing, err := c.findFirewall(ctx, name)
			if err != nil {
				return err
			}
			if existing != nil {
				return fmt.Errorf("firewall rule %s already exists in project %s (network %s, gcp/%s): use `polyctl gcp compute firewall ensure` to converge it, or `update` to change it", name, c.project, lastSegment(existing.Network), profile)
			}
			if _, err := c.network(ctx, network); err != nil {
				return fmt.Errorf("%w (gcp/%s)", err, profile)
			}
			change := platform.Change{Resource: "firewall/" + name, Action: platform.Created, Detail: ruleDesc(network, spec)}
			if done, err := rt.WouldWrite(firewallTarget(c, profile), change); done || err != nil {
				return err
			}
			wctx, cancel, conv := deadline(ctx, timeout, change.Resource, "created")
			defer cancel()
			if err := c.insertFirewall(wctx, c.firewallBody(name, network, spec, rf.priority, rf.description), wait); err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("created firewall rule %s on network %s in project %s via gcp/%s", name, network, c.project, profile)
			return rt.RenderReport(platform.Report{Target: firewallTarget(c, profile), Changes: []platform.Change{change}})
		},
	}
	rf.register(cmd, true)
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

func firewallUpdateCmd(rt *app.Runtime) *cobra.Command {
	var rf ruleFlags
	var addSources []string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "update <name>",
		Short: "Change fields of a VPC firewall rule",
		Long: help(docFirewall,
			`Change fields of a VPC firewall rule. What you do not name stays as it
is.`,
			`What it changes:
  - --allow, --source-range, --destination-range and --target-tag
    replace the whole list of the rule; --target-tag "" clears it, and
    the rule applies to every instance of the network.
  - --add-source-range adds ranges to the ones the rule has.
  - --description and --priority set that field.`,
			`The network and the direction of a rule cannot be changed: delete the
rule and create it again.`,
			ruleArgHelp,
			`On a terminal:
  Without one of these flags, you choose what to change and enter the
  new value.`,
			`In scripts:
  One of these flags is required (exit code 2 without one).`),
		Example: `  # also allow port 2222
  polyctl gcp compute firewall update allow-ssh-internal --allow tcp:22,2222

  # add a range to the ones the rule has
  polyctl gcp compute firewall update allow-ssh-internal \
    --add-source-range 10.20.0.0/24`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			fl := cmd.Flags()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			for _, f := range []string{"network", "direction"} {
				if fl.Changed(f) {
					return app.UsageErrf("the %s of a firewall rule cannot be changed with polyctl: delete the rule and create it again", f)
				}
			}
			changed := false
			for _, f := range []string{"allow", "source-range", "add-source-range", "destination-range", "target-tag", "description", "priority"} {
				changed = changed || fl.Changed(f)
			}
			if !changed && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --allow, --source-range, --add-source-range, --destination-range, --target-tag, --description or --priority")
			}
			// asked is the field the interactive flow asked for when no field
			// flag was given.
			asked := ""
			set := func(f string) bool { return fl.Changed(f) || f == asked }
			if fl.Changed("source-range") && fl.Changed("add-source-range") {
				return app.UsageErrf("--source-range replaces the source ranges and --add-source-range adds to them: pass one of them")
			}
			var allowed []*compute.FirewallAllowed
			if fl.Changed("allow") {
				if allowed, err = parseAllow(rf.allow); err != nil {
					return err
				}
			}
			sources, err := parseCIDRs("source-range", rf.sourceRanges)
			if err != nil {
				return err
			}
			adds, err := parseCIDRs("add-source-range", addSources)
			if err != nil {
				return err
			}
			dests, err := parseCIDRs("destination-range", rf.destRanges)
			if err != nil {
				return err
			}
			if fl.Changed("source-range") && len(sources) == 0 || fl.Changed("destination-range") && len(dests) == 0 {
				return app.UsageErrf("the ranges of a rule cannot be emptied: Compute Engine would then apply the rule to 0.0.0.0/0")
			}
			if fl.Changed("priority") {
				if err := checkPriority(rf.priority); err != nil {
					return err
				}
			}
			clearTags := false
			var tags []string
			if fl.Changed("target-tag") {
				for _, t := range rf.targetTags {
					if strings.TrimSpace(t) != "" {
						tags = append(tags, strings.TrimSpace(t))
					}
				}
				tags = dedupe(tags)
				clearTags = len(tags) == 0
				if clearTags && len(rf.targetTags) > 1 {
					return app.UsageErrf("--target-tag \"\" clears the target tags and takes no other value")
				}
			}
			c, profile, err := openFirewallArg(ctx, rt, args)
			if err != nil {
				return err
			}
			c, name, err := firewallArg(ctx, rt, c, profile, args)
			if err != nil {
				return err
			}
			fw, err := c.getFirewall(ctx, name)
			if err != nil {
				return fmt.Errorf("%w (gcp/%s)", err, profile)
			}
			switch {
			case fw.Direction == dirEgress && (fl.Changed("source-range") || fl.Changed("add-source-range")):
				return app.UsageErrf("firewall rule %s is an egress rule: it takes --destination-range, not source ranges", name)
			case fw.Direction != dirEgress && fl.Changed("destination-range"):
				return app.UsageErrf("firewall rule %s is an ingress rule: it takes --source-range or --add-source-range, not --destination-range", name)
			case len(fw.Denied) > 0 && allowed != nil:
				return fmt.Errorf("firewall rule %s is a deny rule: polyctl manages the allowed protocols of allow rules only", name)
			}
			if !changed {
				if asked, err = askFirewallUpdate(ctx, rt, c, fw, &rf, &addSources); err != nil {
					return err
				}
				switch asked {
				case "allow":
					allowed, err = parseAllow(rf.allow)
				case "add-source-range":
					adds, err = parseCIDRs("add-source-range", addSources)
				case "destination-range":
					dests, err = parseCIDRs("destination-range", rf.destRanges)
				case "target-tag":
					tags = dedupe(rf.targetTags)
				}
				if err != nil {
					return err
				}
			}
			patch := &compute.Firewall{}
			var details []string
			if allowed != nil && allowedKey(allowed) != allowedKey(fw.Allowed) {
				patch.Allowed = allowed
				details = append(details, fmt.Sprintf("allow %s -> %s", allowedLabel(fw.Allowed), allowedLabel(allowed)))
			}
			if set("source-range") && !sameSet(sources, fw.SourceRanges) {
				patch.SourceRanges = sources
				details = append(details, fmt.Sprintf("source ranges %s -> %s", strings.Join(fw.SourceRanges, ","), strings.Join(sources, ",")))
			}
			if len(adds) > 0 {
				union, added := unionRanges(fw.SourceRanges, adds)
				if len(added) > 0 {
					patch.SourceRanges = union
					details = append(details, fmt.Sprintf("+%s (now %s)", strings.Join(added, ", +"), plural(len(union), "range")))
				}
			}
			if set("destination-range") && !sameSet(dests, fw.DestinationRanges) {
				patch.DestinationRanges = dests
				details = append(details, fmt.Sprintf("destination ranges %s -> %s", strings.Join(fw.DestinationRanges, ","), strings.Join(dests, ",")))
			}
			if set("target-tag") && !(clearTags && len(fw.TargetTags) == 0) && (clearTags || !sameSet(tags, fw.TargetTags)) {
				patch.TargetTags = tags
				to := strings.Join(tags, ",")
				if clearTags {
					to = "(every instance of the network)"
				}
				details = append(details, fmt.Sprintf("target tags %s -> %s", strings.Join(fw.TargetTags, ","), to))
			} else {
				clearTags = false
			}
			if set("description") && rf.description != fw.Description {
				patch.Description = rf.description
				patch.ForceSendFields = append(patch.ForceSendFields, "Description")
				details = append(details, "description")
			}
			if set("priority") && rf.priority != fw.Priority {
				patch.Priority = rf.priority
				patch.ForceSendFields = append(patch.ForceSendFields, "Priority")
				details = append(details, fmt.Sprintf("priority %d -> %d", fw.Priority, rf.priority))
			}
			target := firewallTarget(c, profile)
			res := "firewall/" + name
			if len(details) == 0 {
				rt.Infof("firewall rule %s already is as requested; nothing sent", name)
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: res, Action: platform.Unchanged, Detail: "already as requested"}}})
			}
			change := platform.Change{Resource: res, Action: platform.Updated, Detail: strings.Join(details, "; "),
				Attrs: map[string]string{}}
			if patch.SourceRanges != nil {
				change.Attrs["source_ranges"] = strings.Join(patch.SourceRanges, ",")
			}
			if len(change.Attrs) == 0 {
				change.Attrs = nil
			}
			if clearTags {
				rt.Infof("warning: without target tags rule %s applies to every instance of network %s", name, lastSegment(fw.Network))
			}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			wctx, cancel, conv := deadline(ctx, timeout, res, "updated")
			defer cancel()
			if clearTags {
				err = c.replaceFirewall(wctx, name, mergedRule(fw, patch), wait)
			} else {
				err = c.patchFirewall(wctx, name, patch, wait)
			}
			if err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("updated firewall rule %s in project %s via gcp/%s", name, c.project, profile)
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	rf.register(cmd, false)
	// The network and the direction of a rule cannot be changed: the two
	// flags are there to say so, and the help does not list them.
	_ = cmd.Flags().MarkHidden("network")
	_ = cmd.Flags().MarkHidden("direction")
	// What you do not name stays as it is: the flags say what they change,
	// and --priority shows no default, since none is applied.
	prio := cmd.Flags().Lookup("priority")
	prio.Usage, prio.DefValue = "new priority of the rule, 0 to 65535; the lower number wins", "0"
	cmd.Flags().Lookup("target-tag").Usage = "network tag that replaces the tags of the rule (repeatable); \"\" clears them"
	cmd.Flags().Lookup("description").Usage = "new description of the rule"
	cmd.Flags().StringArrayVar(&addSources, "add-source-range", nil, "add a source CIDR to the ones the rule has (repeatable)")
	app.FlagValue(cmd.Flags(), "add-source-range", "cidr")
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// mergedRule is the whole rule a PUT sends: the rule as read with the
// fields of patch applied (TargetTags always taken from patch, so that it
// can be cleared). The network and direction are sent unchanged.
func mergedRule(fw, patch *compute.Firewall) *compute.Firewall {
	out := *fw
	out.TargetTags = patch.TargetTags
	if patch.Allowed != nil {
		out.Allowed = patch.Allowed
	}
	if patch.SourceRanges != nil {
		out.SourceRanges = patch.SourceRanges
	}
	if patch.DestinationRanges != nil {
		out.DestinationRanges = patch.DestinationRanges
	}
	for _, f := range patch.ForceSendFields {
		switch f {
		case "Description":
			out.Description = patch.Description
		case "Priority":
			out.Priority = patch.Priority
		}
	}
	out.ForceSendFields = []string{"Priority", "Disabled"}
	return &out
}

func firewallDeleteCmd(rt *app.Runtime) *cobra.Command {
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a VPC firewall rule",
		Long: help(docFirewall,
			`Delete a VPC firewall rule. This cannot be undone: to get the rule back,
create it again.`,
			ruleArgHelp,
			confirmHelp(`  The rule is shown with its network, ranges and target tags, and you
  confirm the deletion.`)),
		Example: `  polyctl gcp compute firewall delete allow-ssh-internal

  # in a script: no question
  polyctl gcp compute firewall delete allow-ssh-internal --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			c, profile, err := openFirewallArg(ctx, rt, args)
			if err != nil {
				return err
			}
			c, name, err := firewallArg(ctx, rt, c, profile, args)
			if err != nil {
				return err
			}
			fw, err := c.getFirewall(ctx, name)
			if err != nil {
				return fmt.Errorf("%w (gcp/%s)", err, profile)
			}
			tags := strings.Join(fw.TargetTags, ",")
			if tags == "" {
				tags = "(every instance of the network)"
			}
			ranges := fw.SourceRanges
			if fw.Direction == dirEgress {
				ranges = fw.DestinationRanges
			}
			rt.Infof("firewall rule %s (gcp/%s, project %s)", name, profile, c.project)
			rt.Infof("  network       %s", lastSegment(fw.Network))
			rt.Infof("  direction     %s, priority %d", fw.Direction, fw.Priority)
			rt.Infof("  rule          %s", ruleLabel(fw))
			rt.Infof("  ranges        %s", strings.Join(ranges, ", "))
			rt.Infof("  target tags   %s", tags)
			change := platform.Change{Resource: "firewall/" + name, Action: platform.Deleted, Detail: "network " + lastSegment(fw.Network)}
			if done, err := rt.WouldWrite(firewallTarget(c, profile), change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete firewall rule %s (network %s, project %s)?", name, lastSegment(fw.Network), c.project), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; firewall rule %s was not deleted", platform.ErrNothingToDo, name)
			}
			wctx, cancel, conv := deadline(ctx, timeout, change.Resource, "deleted")
			defer cancel()
			if err := c.deleteFirewall(wctx, name, wait); err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("deleted firewall rule %s in project %s via gcp/%s", name, c.project, profile)
			return rt.RenderReport(platform.Report{Target: firewallTarget(c, profile), Changes: []platform.Change{change}})
		},
	}
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}
