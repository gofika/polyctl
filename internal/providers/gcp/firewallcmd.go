package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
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
  polyctl gcp compute firewall ensure <name>  create a rule, or add to it
  polyctl gcp compute firewall check <source> <destination>
                                              is a connection allowed`,
			`A rule belongs to one project and one network. The rules are read from
Google Cloud every time.`),
	}
	cmd.AddCommand(firewallListCmd(rt), firewallGetCmd(rt), firewallCreateCmd(rt), firewallUpdateCmd(rt), firewallDeleteCmd(rt), firewallEnsureCmd(rt),
		firewallCheckCmd(rt))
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
			counted := output.CountOrNo(len(rows), "firewall rule", "firewall rules", "firewall rules")
			if len(rows) == 0 && network != "" {
				counted += " on network " + network
			}
			title, said := c.listTitle(cmd.Context(), counted, profile)
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"NAME", headerProject, headerNetwork, "DIR", "PRI", "ACTION", "SOURCES", "DESTINATIONS", "TARGET-TAGS"}, Empty: "no firewall rules",
					Context: []string{headerProject, headerNetwork}, Said: said, Optional: []string{"DESTINATIONS", "TARGET-TAGS"}}
				for _, r := range list {
					fw := r.fw
					name := fw.Name
					if fw.Disabled {
						name += " (disabled)"
					}
					g.Rows = append(g.Rows, []string{name, r.project, lastSegment(fw.Network), fw.Direction, strconv.FormatInt(fw.Priority, 10),
						ruleLabel(fw), countCell(fw.SourceRanges), countCell(fw.DestinationRanges), strings.Join(fw.TargetTags, ",")})
				}
				return g
			})
		}),
	}
	cmd.Flags().StringVar(&network, "network", "", "only the rules of this VPC network (exact name)")
	return cmd
}

// ruleTargets are the instances a rule applies to, and the word for them.
func ruleTargets(tags, accounts []string) (word, targets string) {
	switch {
	case len(tags) > 0:
		return "target tags", strings.Join(tags, ", ")
	case len(accounts) > 0:
		return "target service accounts", strings.Join(accounts, ", ")
	}
	return "target tags", "(every instance of the network)"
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
	// The ranges of the other end always, the ones that limit the addresses
	// of the instances themselves only when the rule has some.
	if v.Direction != dirEgress || len(v.SourceRanges) > 0 {
		g.Rows = append(g.Rows, []string{"source ranges", strings.Join(v.SourceRanges, ", ")})
	}
	if v.Direction == dirEgress || len(v.DestinationRanges) > 0 {
		g.Rows = append(g.Rows, []string{"destination ranges", strings.Join(v.DestinationRanges, ", ")})
	}
	if len(v.SourceTags) > 0 {
		g.Rows = append(g.Rows, []string{"source tags", strings.Join(v.SourceTags, ", ")})
	}
	if len(v.SourceServiceAccounts) > 0 {
		g.Rows = append(g.Rows, []string{"source service accounts", strings.Join(v.SourceServiceAccounts, ", ")})
	}
	word, targets := ruleTargets(v.TargetTags, v.TargetServiceAccounts)
	g.Rows = append(g.Rows, []string{word, targets}, []string{"disabled", strconv.FormatBool(v.Disabled)},
		[]string{"description", v.Description}, []string{"created", v.CreationTimestamp})
	return g
}

func firewallGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Show one VPC firewall rule",
		Long: help(docFirewall,
			`Show one VPC firewall rule: its network, direction, priority, allowed or
denied protocols, ranges and target tags.`,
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
				return c.placed(err)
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
	deny         []string
	sourceRanges []string
	destRanges   []string
	targetTags   []string
	direction    string
	priority     int64
	description  string

	flags *pflag.FlagSet
	// directionSet says that direction was settled without the flag: by
	// an answer, or by the rule that is there.
	directionSet bool
}

func (f *ruleFlags) register(cmd *cobra.Command, withNetworkDefault bool) {
	fl := cmd.Flags()
	f.flags = fl
	network := "VPC network of the rule"
	if withNetworkDefault {
		network += " (default: defaults.gcp.network, else default)"
	}
	fl.StringVar(&f.network, "network", "", network)
	fl.StringArrayVar(&f.allow, "allow", nil, "what to allow, <protocol>[:<ports>], such as tcp:80,443 or icmp (repeatable)")
	app.FlagValue(fl, "allow", "protocol[:ports]")
	fl.StringArrayVar(&f.deny, "deny", nil, "what to deny instead, such as tcp:5432 or all (repeatable)")
	app.FlagValue(fl, "deny", "protocol[:ports]")
	fl.StringArrayVar(&f.sourceRanges, "source-range", nil, "CIDR the traffic comes from (repeatable; needed for ingress, optional for egress)")
	app.FlagValue(fl, "source-range", "cidr")
	fl.StringArrayVar(&f.destRanges, "destination-range", nil, "CIDR the traffic goes to (repeatable; needed for egress, optional for ingress)")
	app.FlagValue(fl, "destination-range", "cidr")
	fl.StringArrayVar(&f.targetTags, "target-tag", nil, "network tag of the instances the rule applies to (repeatable; without it: all)")
	app.FlagValue(fl, "target-tag", "tag")
	fl.StringVar(&f.direction, "direction", "ingress", "direction of the rule: ingress|egress")
	fl.Int64Var(&f.priority, "priority", defaultFirewallPriority, "priority of the rule, 0 to 65535; the lower number wins")
	fl.StringVar(&f.description, "description", "", "description of the rule")
}

// ruleSpec is a validated rule of create and ensure.
type ruleSpec struct {
	direction string
	// protocols are what the rule allows, or denies with deny.
	deny       bool
	protocols  []*compute.FirewallAllowed
	sources    []string
	dests      []string
	targetTags []string
	priority   int64
}

// parseProtocols reads --allow or --deny; without either, the list is nil.
func (f *ruleFlags) parseProtocols() (deny bool, list []*compute.FirewallAllowed, err error) {
	if len(f.allow) > 0 && len(f.deny) > 0 {
		return false, nil, app.UsageErrf("a rule allows or denies: pass --allow or --deny, and make two rules for both")
	}
	if len(f.deny) > 0 {
		list, err = parseProtocols("deny", f.deny)
		return true, list, err
	}
	list, err = parseProtocols("allow", f.allow)
	return false, list, err
}

// checkDirection refuses --destination-range without --direction: next to
// --source-range it is right in both directions, and the default would make
// an ingress rule of what was meant to limit where the instances connect to.
func (f *ruleFlags) checkDirection() error {
	if len(f.destRanges) > 0 && !f.directionSet && !f.flags.Changed("direction") {
		return app.UsageErrf("--destination-range needs --direction: egress for the traffic the instances send, ingress for the traffic they receive")
	}
	return nil
}

// oneFamily refuses a rule with IPv4 and IPv6 ranges in its two lists:
// Compute Engine takes one IP version when both ends are given.
func oneFamily(sources, dests []string) error {
	if len(sources) == 0 || len(dests) == 0 {
		return nil
	}
	all := slices.Concat(sources, dests)
	v6 := func(cidr string) bool { return strings.Contains(cidr, ":") }
	if slices.ContainsFunc(all, func(s string) bool { return v6(s) != v6(all[0]) }) {
		return app.UsageErrf("a rule with source and destination ranges takes IPv4 or IPv6 ranges, not both: make one rule for each (source %s, destination %s)",
			strings.Join(sources, ", "), strings.Join(dests, ", "))
	}
	return nil
}

// parseRule validates the rule flags. An ingress rule needs a source
// range, an egress rule a destination range: the API would silently apply
// a rule without one to 0.0.0.0/0. The ranges of the other list limit the
// addresses of the instances themselves that the rule applies to.
func (f *ruleFlags) parseRule() (*ruleSpec, error) {
	if len(f.allow) == 0 && len(f.deny) == 0 {
		return nil, app.UsageErrf("--allow or --deny is required (e.g. --allow tcp:22)")
	}
	dir, err := parseDirection(f.direction)
	if err != nil {
		return nil, err
	}
	if err := checkPriority(f.priority); err != nil {
		return nil, err
	}
	s := &ruleSpec{direction: dir, priority: f.priority}
	if s.deny, s.protocols, err = f.parseProtocols(); err != nil {
		return nil, err
	}
	if s.sources, err = parseCIDRs("source-range", f.sourceRanges); err != nil {
		return nil, err
	}
	if s.dests, err = parseCIDRs("destination-range", f.destRanges); err != nil {
		return nil, err
	}
	if err := f.checkDirection(); err != nil {
		return nil, err
	}
	switch {
	case dir == dirIngress && len(s.sources) == 0:
		return nil, app.UsageErrf("an ingress rule needs --source-range: without one Compute Engine opens the rule to 0.0.0.0/0 (pass --source-range 0.0.0.0/0 to mean that)")
	case dir == dirEgress && len(s.dests) == 0:
		return nil, app.UsageErrf("an egress rule needs --destination-range: without one Compute Engine applies the rule to 0.0.0.0/0 (pass --destination-range 0.0.0.0/0 to mean that)")
	}
	if err := oneFamily(s.sources, s.dests); err != nil {
		return nil, err
	}
	for _, t := range f.targetTags {
		if strings.TrimSpace(t) == "" {
			return nil, app.UsageErrf("--target-tag must not be empty")
		}
	}
	s.targetTags = dedupe(f.targetTags)
	return s, nil
}

// ruleDesc summarises a rule for a change report: "egress, tcp:5432, from
// 10.0.0.5/32, to 10.0.0.9/32, every instance, priority 1000, network
// default".
func ruleDesc(network string, s *ruleSpec) string {
	return strings.ToLower(s.direction) + ", " + s.summary() + ", network " + network
}

// summary is what the rule matches, its protocols, ranges and targets, and
// its priority.
func (s *ruleSpec) summary() string {
	parts := []string{allowedLabel(s.protocols)}
	if s.deny {
		parts[0] = "deny " + parts[0]
	}
	if len(s.sources) > 0 {
		parts = append(parts, rangesLabel("from", "source range", s.sources))
	}
	if len(s.dests) > 0 {
		parts = append(parts, rangesLabel("to", "destination range", s.dests))
	}
	if len(s.targetTags) > 0 {
		parts = append(parts, "tag "+strings.Join(s.targetTags, ","))
	} else {
		parts = append(parts, "every instance")
	}
	return strings.Join(append(parts, priorityLabel(s.priority)), ", ")
}

// priorityLabel is a priority as the reports show it, 0 included.
func priorityLabel(p int64) string { return fmt.Sprintf("priority %d", p) }

// priorityChange is the priority of a rule before and after a change.
func priorityChange(from, to int64) string {
	if from == to {
		return priorityLabel(from) + " (unchanged)"
	}
	return fmt.Sprintf("%s -> %d", priorityLabel(from), to)
}

// rangesLabel names up to three ranges ("from 10.0.0.5/32") and counts more
// ("5 source ranges").
func rangesLabel(preposition, word string, ranges []string) string {
	if len(ranges) > 3 {
		return output.Count(len(ranges), word, word+"s")
	}
	return preposition + " " + strings.Join(ranges, " ")
}

// firewallBody is the rule a create sends.
func (c *client) firewallBody(name, network string, s *ruleSpec, description string) *compute.Firewall {
	fw := &compute.Firewall{Name: name, Network: c.networkPath(network), Direction: s.direction, Priority: s.priority,
		Description: description, SourceRanges: s.sources, DestinationRanges: s.dests, TargetTags: s.targetTags,
		ForceSendFields: []string{"Priority"}}
	if s.deny {
		fw.Denied = asDenied(s.protocols)
	} else {
		fw.Allowed = s.protocols
	}
	return fw
}

func firewallCreateCmd(rt *app.Runtime) *cobra.Command {
	var rf ruleFlags
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a VPC firewall rule",
		Long: help(docFirewall,
			`Create a VPC firewall rule. A name that is taken is refused: "firewall
ensure" adds to an existing rule, "firewall update" changes it.`,
			ruleHelp,
			`0.0.0.0/0 means everyone. The project is --project, else the only enabled
one; the network is --network, else defaults.gcp.network, else "default".`,
			`On a terminal:
  A missing name, --allow, --deny or range is asked for.`,
			`In scripts:
  The name, --allow or --deny, and a range are required. A deny rule
  also needs --yes.`),
		Example: `  # SSH from the internal network, to the instances tagged ssh-internal
  polyctl gcp compute firewall create allow-ssh-internal --allow tcp:22 \
    --source-range 10.0.0.0/8 --target-tag ssh-internal

  # HTTP and HTTPS from everywhere; show the plan, create nothing
  polyctl gcp compute firewall create allow-web --allow tcp:80,443 \
    --source-range 0.0.0.0/0 --dry-run

  # one server may connect to one database, no other instance may
  polyctl gcp compute firewall create app-to-db --direction egress \
    --allow tcp:5432 --source-range 10.0.0.5 --destination-range 10.0.0.9 \
    --priority 900
  polyctl gcp compute firewall create no-db --direction egress \
    --deny tcp:5432 --destination-range 10.0.0.9`,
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
				if len(rf.deny) > 0 && !rt.DryRun() {
					if err := rt.CanConfirm("create deny rule " + name); err != nil {
						return err
					}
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
				return fmt.Errorf("firewall rule %s already exists in %s (network %s): use `polyctl gcp compute firewall ensure` to converge it, or `update` to change it", name, c.at(""), lastSegment(existing.Network))
			}
			if _, err := c.network(ctx, network); err != nil {
				return c.placed(err)
			}
			change := platform.Change{Resource: "firewall/" + name, Action: platform.Created, Detail: ruleDesc(network, spec),
				Attrs: ruleAttrs(spec.priority, spec.sources, spec.dests)}
			body := c.firewallBody(name, network, spec, rf.description)
			c.sayStanding(ctx, rt, body)
			if done, err := rt.WouldWrite(c.at(""), change); done || err != nil {
				return err
			}
			if err := confirmDeny(ctx, rt, body, "Create"); err != nil {
				return err
			}
			wctx, cancel, conv := deadline(ctx, timeout, change.Resource, "created")
			defer cancel()
			if err := c.insertFirewall(wctx, body, wait); err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("created firewall rule %s on network %s%s", name, network, rt.Via(c.at("")))
			return rt.RenderReport(platform.Report{Target: c.at(""), Changes: []platform.Change{change}})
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
  - --allow (--deny of a deny rule), --source-range,
    --destination-range and --target-tag replace the whole list.
  - "" clears a list that only limits the rule: --target-tag "" is every
    instance of the network, --source-range "" of an egress rule every
    address its instances send from.
  - --add-source-range adds ranges to the ones the rule has.
  - --description and --priority set that field.`,
			`The network, the direction and allow or deny cannot be changed: delete
the rule and create it again.`,
			ruleArgHelp,
			`On a terminal:
  Without one of these flags, you choose what to change and enter the
  new value.`,
			`In scripts:
  One of these flags is required, and --yes for a deny rule.`),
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
			for _, f := range []string{"allow", "deny", "source-range", "add-source-range", "destination-range", "target-tag", "description", "priority"} {
				changed = changed || fl.Changed(f)
			}
			if !changed && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --allow, --deny, --source-range, --add-source-range, --destination-range, --target-tag, --description or --priority")
			}
			// asked is the field the interactive flow asked for when no field
			// flag was given.
			asked := ""
			set := func(f string) bool { return fl.Changed(f) || f == asked }
			if fl.Changed("source-range") && fl.Changed("add-source-range") {
				return app.UsageErrf("--source-range replaces the source ranges and --add-source-range adds to them: pass one of them")
			}
			deny, protocols, err := rf.parseProtocols()
			if err != nil {
				return err
			}
			sources, clearSources, err := parseRangeList("source-range", rf.sourceRanges)
			if err != nil {
				return err
			}
			adds, err := parseCIDRs("add-source-range", addSources)
			if err != nil {
				return err
			}
			dests, clearDests, err := parseRangeList("destination-range", rf.destRanges)
			if err != nil {
				return err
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
				return c.placed(err)
			}
			switch {
			case clearSources && fw.Direction != dirEgress, clearDests && fw.Direction == dirEgress:
				return app.UsageErrf("firewall rule %s is an %s rule, whose %s ranges cannot be emptied: Compute Engine would then apply it to 0.0.0.0/0",
					name, strings.ToLower(fw.Direction), farWord(fw.Direction))
			case len(adds) > 0 && fw.Direction == dirEgress && len(fw.SourceRanges) == 0:
				return app.UsageErrf("firewall rule %s applies to every address its instances send from, so there is no list to add to: --source-range limits it to the ranges you name", name)
			case protocols != nil && deny != isDeny(fw):
				return fmt.Errorf("firewall rule %s is %s rule, and Compute Engine cannot change what a rule does: delete it and create it again", name, aRule(isDeny(fw)))
			}
			if !changed {
				if asked, err = askFirewallUpdate(ctx, rt, c, fw, &rf, &addSources); err != nil {
					return err
				}
				switch asked {
				case "allow", "deny":
					_, protocols, err = rf.parseProtocols()
				case "add-source-range":
					adds, err = parseCIDRs("add-source-range", addSources)
				case "source-range":
					sources, err = parseCIDRs("source-range", rf.sourceRanges)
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
			var details, cleared []string
			if have := protocolsOf(fw); protocols != nil && allowedKey(protocols) != allowedKey(have) {
				if isDeny(fw) {
					patch.Denied = asDenied(protocols)
				} else {
					patch.Allowed = protocols
				}
				details = append(details, fmt.Sprintf("%s %s -> %s", actionWord(isDeny(fw)), allowedLabel(have), allowedLabel(protocols)))
			}
			// ranges sets one list of ranges; emptied, the rule applies to
			// every address of its instances.
			ranges := func(flag, word string, have, want []string, field *[]string) {
				if !set(flag) || sameSet(want, have) {
					return
				}
				from, to := cmp.Or(strings.Join(have, ","), everyAddress), cmp.Or(strings.Join(want, ","), everyAddress)
				if *field = want; len(want) == 0 {
					cleared = append(cleared, flag)
				}
				details = append(details, fmt.Sprintf("%s ranges %s -> %s", word, from, to))
			}
			ranges("source-range", "source", fw.SourceRanges, sources, &patch.SourceRanges)
			if len(adds) > 0 {
				union, added := unionRanges(fw.SourceRanges, adds)
				if len(added) > 0 {
					patch.SourceRanges = union
					details = append(details, fmt.Sprintf("+%s (now %s)", strings.Join(added, ", +"), output.Count(len(union), "range", "ranges")))
				}
			}
			ranges("destination-range", "destination", fw.DestinationRanges, dests, &patch.DestinationRanges)
			if set("target-tag") && !(clearTags && len(fw.TargetTags) == 0) && (clearTags || !sameSet(tags, fw.TargetTags)) {
				patch.TargetTags = tags
				to := strings.Join(tags, ",")
				if clearTags {
					to = "(every instance of the network)"
					cleared = append(cleared, "target-tag")
				}
				details = append(details, fmt.Sprintf("target tags %s -> %s", strings.Join(fw.TargetTags, ","), to))
			}
			if set("description") && rf.description != fw.Description {
				patch.Description = rf.description
				patch.ForceSendFields = append(patch.ForceSendFields, "Description")
				details = append(details, "description")
			}
			if set("priority") && rf.priority != fw.Priority {
				patch.Priority = rf.priority
				patch.ForceSendFields = append(patch.ForceSendFields, "Priority")
				details = append(details, priorityChange(fw.Priority, rf.priority))
			}
			target := c.at("")
			res := "firewall/" + name
			if len(details) == 0 {
				rt.Infof("firewall rule %s%s: already as requested, nothing sent", name, rt.Via(target))
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: res, Action: platform.Unchanged, Detail: "already as requested, " + priorityLabel(fw.Priority), Attrs: ruleAttrs(fw.Priority, nil, nil)}}})
			}
			after := mergedRule(fw, patch, cleared)
			if err := oneFamily(after.SourceRanges, after.DestinationRanges); err != nil {
				return err
			}
			// A new description changes nothing of what the rule does.
			acts := !slices.Equal(details, []string{"description"})
			if after.Priority == fw.Priority {
				details = append(details, priorityChange(fw.Priority, after.Priority))
			}
			change := platform.Change{Resource: res, Action: platform.Updated, Detail: strings.Join(details, "; "),
				Attrs: ruleAttrs(after.Priority, patch.SourceRanges, patch.DestinationRanges)}
			for _, flag := range cleared {
				if flag == "target-tag" {
					rt.Infof("warning: without target tags rule %s applies to every instance of network %s", name, lastSegment(fw.Network))
				} else {
					rt.Infof("warning: without %s ranges rule %s applies to every address of its instances", strings.TrimSuffix(flag, "-range"), name)
				}
			}
			if acts {
				c.sayStanding(ctx, rt, after)
			}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			if acts {
				if err := confirmDeny(ctx, rt, after, "Change"); err != nil {
					return err
				}
			}
			// Lists are worked out from the rule as it was read.
			if acts {
				if err := c.firewallUnchanged(ctx, fw); err != nil {
					return err
				}
			}
			wctx, cancel, conv := deadline(ctx, timeout, res, "updated")
			defer cancel()
			if len(cleared) > 0 {
				err = c.replaceFirewall(wctx, name, after, wait)
			} else {
				err = c.patchFirewall(wctx, name, patch, wait)
			}
			if err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("updated firewall rule %s: %s%s", name, change.Detail, rt.Via(target))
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

// aRule is "a deny" or "an allow", for a message.
func aRule(deny bool) string {
	if deny {
		return "a deny"
	}
	return "an allow"
}

// everyAddress stands for an empty list of ranges that limits a rule.
const everyAddress = "(every address)"

// farWord names the ranges of the other end of a rule, the ones it needs.
func farWord(direction string) string {
	if direction == dirEgress {
		return "destination"
	}
	return "source"
}

// nearWord names the ranges of the instances' own end, which limit a rule.
func nearWord(direction string) string {
	if direction == dirEgress {
		return "source"
	}
	return "destination"
}

// parseRangeList reads a range flag of update, where "" alone clears the
// list.
func parseRangeList(flag string, values []string) (ranges []string, clear bool, err error) {
	if len(values) == 1 && strings.TrimSpace(values[0]) == "" {
		return nil, true, nil
	}
	ranges, err = parseCIDRs(flag, values)
	return ranges, false, err
}

// mergedRule is the whole rule after an update, as a PUT sends it: the rule
// as read with the fields of patch applied and the lists of the flags
// cleared names emptied. The network and direction are sent unchanged.
func mergedRule(fw, patch *compute.Firewall, cleared []string) *compute.Firewall {
	out := *fw
	if patch.TargetTags != nil {
		out.TargetTags = patch.TargetTags
	}
	if patch.Allowed != nil {
		out.Allowed = patch.Allowed
	}
	if patch.Denied != nil {
		out.Denied = patch.Denied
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
	for _, flag := range cleared {
		switch flag {
		case "target-tag":
			out.TargetTags = nil
		case "source-range":
			out.SourceRanges = nil
		case "destination-range":
			out.DestinationRanges = nil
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
				return c.placed(err)
			}
			_, targets := ruleTargets(fw.TargetTags, fw.TargetServiceAccounts)
			rt.Infof("firewall rule %s%s", name, rt.Via(c.at("")))
			rt.Infof("  network       %s", lastSegment(fw.Network))
			rt.Infof("  direction     %s, priority %d", fw.Direction, fw.Priority)
			rt.Infof("  rule          %s", ruleLabel(fw))
			rt.Infof("  ranges        %s", ruleRanges(fw))
			rt.Infof("  targets       %s", targets)
			change := platform.Change{Resource: "firewall/" + name, Action: platform.Deleted, Detail: "network " + lastSegment(fw.Network)}
			if done, err := rt.WouldWrite(c.at(""), change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete firewall rule %s (network %s)?", name, lastSegment(fw.Network)), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("firewall rule %s was not deleted", name)
			}
			wctx, cancel, conv := deadline(ctx, timeout, change.Resource, "deleted")
			defer cancel()
			if err := c.deleteFirewall(wctx, name, wait); err != nil {
				return conv(err)
			}
			if !wait {
				change.Detail += " (requested)"
			}
			rt.Infof("deleted firewall rule %s%s", name, rt.Via(c.at("")))
			return rt.RenderReport(platform.Report{Target: c.at(""), Changes: []platform.Change{change}})
		},
	}
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}
