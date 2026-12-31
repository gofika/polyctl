package gcp

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/prompt"
)

// The interactive questions of the firewall commands.

// iapRange is the source range of Identity-Aware Proxy TCP forwarding,
// offered for SSH and RDP rules.
const iapRange = "35.235.240.0/20"

// firewallOptionLabel: "allow-ssh  default  INGRESS  prio 1000  tcp:22
// 10.0.0.0/8  tags ssh  project p1  disabled"; a rule without ranges shows
// "-" in their cell. The project cell is there only with project (a list
// of the rules of several projects).
func firewallOptionLabel(fw *compute.Firewall, project string) string {
	tags := "every instance"
	if len(fw.TargetTags) > 0 {
		tags = "tags " + strings.Join(fw.TargetTags, ",")
	}
	dis := ""
	if fw.Disabled {
		dis = "disabled"
	}
	cells := []string{fw.Name, lastSegment(fw.Network), fw.Direction, "prio " + strconv.FormatInt(fw.Priority, 10), ruleLabel(fw),
		ruleRanges(fw), tags}
	if project != "" {
		cells = append(cells, "project "+project)
	}
	return prompt.Cells(append(cells, dis)...)
}

// firewallOptions lists the rules of the project as options, sorted by
// network and name; keep (nil: all) keeps the usable ones. withProject
// adds the project to the labels.
func firewallOptions(ctx context.Context, c *client, withProject bool, keep func(*compute.Firewall) bool) ([]prompt.Option, error) {
	project := ""
	if withProject {
		project = c.project
	}
	all, err := c.listFirewalls(ctx)
	if err != nil {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool {
		if a, b := lastSegment(all[i].Network), lastSegment(all[j].Network); a != b {
			return a < b
		}
		return all[i].Name < all[j].Name
	})
	var opts []prompt.Option
	for _, fw := range all {
		if keep == nil || keep(fw) {
			opts = append(opts, prompt.Option{Label: firewallOptionLabel(fw, project), Value: fw.Name})
		}
	}
	return opts, nil
}

// firewallArg settles the rule of firewall get, update and delete and the
// client of its project. A <name> is looked for in every enabled project
// (locateProject: a pick in the interactive flow and exit code 5 otherwise
// when several hold it). Without it the interactive flow offers the rules
// of those projects; none is nothing to do.
func firewallArg(ctx context.Context, rt *app.Runtime, c *client, profile string, args []string) (*client, string, error) {
	if len(args) > 0 {
		name := args[0]
		pc, err := locateProject(ctx, rt, c, profile, "firewall rule", name, firewallNamed(name))
		return pc, name, err
	}
	if !rt.Interactive() {
		return nil, "", app.UsageErrf("<name> is required")
	}
	opts, clients, err := firewallProjectOptions(ctx, c, nil)
	if err != nil {
		return nil, "", err
	}
	v, err := rt.Choose(app.Choice{Title: "Firewall rule", Options: opts, Arg: "<name>", What: "firewall rule in gcp/" + profile})
	if err != nil {
		return nil, "", err
	}
	pc, name := pickedFirewall(clients, v)
	return pc, name, nil
}

// firewallNamed tells whether a project has the firewall rule name.
func firewallNamed(name string) func(ctx context.Context, pc *client) (bool, error) {
	return func(ctx context.Context, pc *client) (bool, error) {
		_, err := pc.getFirewall(ctx, name)
		return notFoundIs(err)
	}
}

// openFirewallArg is openGCP for a command on the firewall rule of args:
// in the profile that holds it (openHolder).
func openFirewallArg(ctx context.Context, rt *app.Runtime, args []string) (*client, string, error) {
	name := app.Arg(args, 0)
	return openHolder(ctx, rt, "firewall rule", name, firewallNamed(name))
}

// firewallProjectOptions lists the rules of every enabled project as
// options (firewallOptions, keep: nil keeps all), with the clients of the
// projects. With several projects, the labels name the project and the
// value of an option is "<index of its client>/<name>" (pickedFirewall),
// since two projects may hold a rule of one name.
func firewallProjectOptions(ctx context.Context, c *client, keep func(*compute.Firewall) bool) ([]prompt.Option, []*client, error) {
	projects, err := c.sweep(ctx)
	if err != nil {
		return nil, nil, err
	}
	several := len(projects) > 1
	type projectOptions struct {
		pc   *client
		opts []prompt.Option
	}
	perProject, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]projectOptions, error) {
		po, err := firewallOptions(ctx, pc, several, keep)
		if err != nil {
			return nil, err
		}
		return []projectOptions{{pc, po}}, nil
	})
	if err != nil {
		return nil, nil, err
	}
	if len(perProject) == 0 {
		// Every project was skipped: there is nothing to offer.
		perProject = []projectOptions{{pc: c.inProject(projects[0])}}
	}
	var opts []prompt.Option
	var clients []*client
	for _, p := range perProject {
		for _, o := range p.opts {
			if several {
				o.Value = strconv.Itoa(len(clients)) + "/" + o.Value
			}
			opts = append(opts, o)
		}
		clients = append(clients, p.pc)
	}
	return opts, clients, nil
}

// pickedFirewall is the client and the rule name of the value of an option
// of firewallProjectOptions.
func pickedFirewall(clients []*client, v string) (*client, string) {
	if len(clients) == 1 {
		return clients[0], v
	}
	i, name, _ := strings.Cut(v, "/")
	n, _ := strconv.Atoi(i)
	return clients[n], name
}

// askFirewallName asks the name of a new rule, checked as it is typed
// against the name rules and the rules of the projects of clients.
func askFirewallName(ctx context.Context, rt *app.Runtime, clients ...*client) (string, error) {
	return rt.AskInput("<name>", "Name of the new firewall rule", "", func(s string) error {
		s = strings.TrimSpace(s)
		if err := checkFirewallName(s); err != nil {
			return err
		}
		for _, c := range clients {
			fw, err := c.findFirewall(ctx, s)
			if err != nil {
				return err
			}
			if fw == nil {
				continue
			}
			return fmt.Errorf("firewall rule %s already exists in %s (network %s): use ensure or update to change it", s, c.at(""), lastSegment(fw.Network))
		}
		return nil
	})
}

// commonAllows are the --allow values offered by askAllow.
var commonAllows = []prompt.Option{
	{Label: "tcp:22  SSH", Value: "tcp:22"},
	{Label: "tcp:80  HTTP", Value: "tcp:80"},
	{Label: "tcp:443  HTTPS", Value: "tcp:443"},
	{Label: "tcp:3389  RDP", Value: "tcp:3389"},
	{Label: "icmp  ping", Value: "icmp"},
	{Label: "all  every protocol and port", Value: "all"},
}

// chooseWithOther is a multiple choice among opts plus "Other (typed)...",
// whose value is asked (otherTitle) and checked with validate. optional
// lets the user tick nothing (the result is then empty); otherwise ticking
// nothing is "nothing to do".
func chooseWithOther(rt *app.Runtime, title, arg string, opts []prompt.Option, otherLabel, otherTitle string, validate func(string) error, optional bool) ([]string, error) {
	opts = append(append([]prompt.Option(nil), opts...), prompt.Option{Label: otherLabel, Value: otherValue})
	var vs []string
	var err error
	if optional {
		if !rt.Interactive() {
			return nil, app.UsageErrf("%s is required", arg)
		}
		vs, err = rt.Pick().MultiSelect(title, opts)
	} else {
		vs, err = rt.ChooseMany(app.Choice{Title: title, Options: opts, Arg: arg, Required: true})
	}
	if err != nil {
		return nil, err
	}
	if i := slices.Index(vs, otherValue); i >= 0 {
		v, err := rt.AskInput(arg, otherTitle, "", func(s string) error { return validate(strings.TrimSpace(s)) })
		if err != nil {
			return nil, err
		}
		vs[i] = v
	}
	return vs, nil
}

// askProtocols asks the values of --allow or --deny: the common ones
// (multiple choice, none preselected; those in have left out) and "Other
// (typed)...", one value checked as it is typed. With have (an existing
// rule) ticking nothing keeps the rule's protocols.
func askProtocols(rt *app.Runtime, title string, deny bool, have []string) ([]string, error) {
	flag := actionWord(deny)
	var opts []prompt.Option
	for _, o := range commonAllows {
		if !slices.Contains(have, o.Value) {
			opts = append(opts, o)
		}
	}
	return chooseWithOther(rt, title, "--"+flag, opts, "Other (typed, such as udp:53 or tcp:8000-8100)...",
		"Protocol and ports (tcp|udp|icmp|all, optionally :<ports>)", func(s string) error {
			_, err := parseProtocols(flag, []string{s})
			return err
		}, have != nil)
}

// askAction asks what a new rule does and in which direction, one question
// for both, and fills in rf.direction. --direction, or a source range given
// without it (which is of an ingress rule), leaves the action alone to ask.
func askAction(rt *app.Runtime, rf *ruleFlags) (deny bool, err error) {
	var opts []prompt.Option
	fixed := rf.directionSet || rf.flags.Changed("direction") || len(rf.sourceRanges) > 0
	for _, o := range []struct{ value, label, what string }{
		{"allow ingress", "Allow incoming traffic", "from source ranges to the instances"},
		{"allow egress", "Allow outgoing traffic", "from the instances to destination ranges"},
		{"deny ingress", "Deny incoming traffic", "from source ranges to the instances"},
		{"deny egress", "Deny outgoing traffic", "from the instances to destination ranges"},
	} {
		if !fixed || strings.HasSuffix(o.value, " "+rf.direction) {
			opts = append(opts, prompt.Option{Label: prompt.Cells(o.label, o.what), Value: o.value})
		}
	}
	v, err := rt.Choose(app.Choice{Title: "What the rule does", Options: opts, Default: opts[0].Value, Arg: "--allow", Required: true})
	if err != nil {
		return false, err
	}
	action, dir, _ := strings.Cut(v, " ")
	rf.direction, rf.directionSet = dir, true
	return action == actionDeny, nil
}

// remoteLogin reports allow values that open SSH or RDP.
func remoteLogin(allow []string) bool {
	for _, a := range allow {
		a = strings.ToLower(a)
		if a == "all" || a == "tcp" || strings.Contains(a, "22") || strings.Contains(a, "3389") || strings.Contains(a, "ssh") || strings.Contains(a, "rdp") {
			return true
		}
	}
	return false
}

// rangeQuestion is what askRanges asks.
type rangeQuestion struct {
	title, network, direction string
	// allow are the protocols of the rule: SSH and RDP rules are offered
	// the IAP range.
	allow []string
	// have are the ranges of an existing rule: they are left out, and
	// ticking nothing keeps them.
	have []string
	// limit asks for the ranges that limit the addresses of the instances
	// themselves (--source-range of an egress rule): ticking nothing sets
	// no limit.
	limit bool
}

// askRanges asks the --source-range (ingress) or --destination-range
// (egress) values of a rule: the primary and secondary ranges of the
// network's subnetworks, the IAP TCP forwarding range for an SSH or RDP
// rule (ingress), 0.0.0.0/0 (never preselected) and "Other (typed)...", a
// CIDR checked as it is typed.
func askRanges(ctx context.Context, rt *app.Runtime, c *client, q rangeQuestion) ([]string, error) {
	flag := farWord(q.direction) + "-range"
	if q.limit {
		flag = nearWord(q.direction) + "-range"
	}
	subs, err := c.listSubnets(ctx, "", q.network)
	if err != nil {
		return nil, err
	}
	sort.Slice(subs, func(i, j int) bool { return subs[i].Name < subs[j].Name })
	var opts []prompt.Option
	seen := map[string]bool{}
	for _, h := range q.have {
		seen[h] = true
	}
	// The cells: the range, what it is, its region.
	add := func(cidr, what, region string) {
		if cidr != "" && !seen[cidr] {
			seen[cidr] = true
			opts = append(opts, prompt.Option{Label: prompt.Cells(cidr, what, region), Value: cidr})
		}
	}
	for _, s := range subs {
		region := s.Region
		if region == "" {
			region = regionFromURL(s.SelfLink)
		}
		add(s.IpCidrRange, "subnet "+s.Name, lastSegment(region))
		for _, r := range s.SecondaryIpRanges {
			add(r.IpCidrRange, fmt.Sprintf("secondary range %s of subnet %s", r.RangeName, s.Name), lastSegment(region))
		}
	}
	if !q.limit {
		if q.direction != dirEgress && remoteLogin(q.allow) {
			add(iapRange, "IAP TCP forwarding", "")
		}
		add("0.0.0.0/0", "anywhere", "")
	}
	return chooseWithOther(rt, q.title, "--"+flag, opts, "Other (typed CIDR)...", "CIDR (such as 203.0.113.0/24)", func(s string) error {
		_, err := parseCIDRs(flag, []string{s})
		return err
	}, q.limit || q.have != nil)
}

// allowValues are the allowed protocols of a rule as --allow values.
func allowValues(list []*compute.FirewallAllowed) []string {
	var out []string
	for _, a := range list {
		v := a.IPProtocol
		if len(a.Ports) > 0 {
			v += ":" + strings.Join(a.Ports, ",")
		}
		out = append(out, v)
	}
	return out
}

// askRule fills in, in the interactive flow, what the user left out of a
// rule: what it does (askAction), its --allow or --deny and its ranges. For
// a new rule (have nil) all are required. For the existing rule ensure adds to, the protocols and ranges
// to add are asked, the current ones shown, and ticking nothing keeps
// them. An egress rule whose destinations were asked is also asked which
// source ranges limit it (none: no limit).
func askRule(ctx context.Context, rt *app.Runtime, c *client, rf *ruleFlags, network string, have *compute.Firewall) error {
	if !rt.Interactive() {
		return nil
	}
	if _, _, err := rf.parseProtocols(); err != nil {
		return err
	}
	dir, err := parseDirection(rf.direction)
	if err != nil {
		return err
	}
	rf.direction = strings.ToLower(dir)
	deny := len(rf.deny) > 0
	if have == nil {
		if err := rf.checkDirection(); err != nil {
			return err
		}
		if len(rf.allow)+len(rf.deny) == 0 {
			if deny, err = askAction(rt, rf); err != nil {
				return err
			}
			if dir, err = parseDirection(rf.direction); err != nil {
				return err
			}
		}
	}
	var haveProtocols, haveRanges []string
	protocolTitle, rangeWord := protocolsTitle(deny), "Source ranges"
	if have != nil {
		dir, deny = have.Direction, isDeny(have)
		rf.direction, rf.directionSet = strings.ToLower(dir), true
		haveProtocols, haveRanges = allowValues(protocolsOf(have)), have.SourceRanges
		if dir == dirEgress {
			haveRanges = have.DestinationRanges
		}
		if haveProtocols == nil {
			haveProtocols = []string{}
		}
		if haveRanges == nil {
			haveRanges = []string{}
		}
		protocolTitle = "Protocols to add to " + actionWord(deny) + " rule " + have.Name + " (now " + strings.Join(haveProtocols, " ") + "; none: keep)"
	}
	if dir == dirEgress {
		rangeWord = "Destination ranges"
	}
	protocols := &rf.allow
	if deny {
		protocols = &rf.deny
	}
	if len(*protocols) == 0 {
		if *protocols, err = askProtocols(rt, protocolTitle, deny, haveProtocols); err != nil {
			return err
		}
		if len(*protocols) == 0 {
			*protocols = haveProtocols
		}
	}
	ranges := &rf.sourceRanges
	if dir == dirEgress {
		ranges = &rf.destRanges
	}
	if len(*ranges) > 0 {
		return nil
	}
	title := rangeWord + " of the rule on network " + network
	if have != nil {
		title = rangeWord + " to add to rule " + have.Name + " (now " + strings.Join(haveRanges, ", ") + "; none: keep)"
	}
	q := rangeQuestion{title: title, network: network, direction: dir, allow: *protocols, have: haveRanges}
	if *ranges, err = askRanges(ctx, rt, c, q); err != nil {
		return err
	}
	if len(*ranges) == 0 {
		*ranges = haveRanges
	}
	if have == nil && dir == dirEgress && len(rf.sourceRanges) == 0 {
		q.title, q.limit = "Source ranges of the rule (none: every address its instances send from)", true
		rf.sourceRanges, err = askRanges(ctx, rt, c, q)
	}
	return err
}

// protocolsTitle titles the question for the protocols of a rule.
func protocolsTitle(deny bool) string {
	if deny {
		return "Denied protocols and ports"
	}
	return "Allowed protocols and ports"
}

// pickHealthCheckRegion asks, in the interactive flow, the --region of
// firewall ensure --preset lb-health-check: the regions where network has
// subnetworks, the only one preselected.
func pickHealthCheckRegion(ctx context.Context, rt *app.Runtime, c *client, network string) (string, error) {
	subs, err := c.listSubnets(ctx, "", network)
	if err != nil {
		return "", err
	}
	count := map[string]int{}
	for _, s := range subs {
		r := s.Region
		if r == "" {
			r = regionFromURL(s.SelfLink)
		}
		count[lastSegment(r)]++
	}
	var regions []string
	for r := range count {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	var opts []prompt.Option
	for _, r := range regions {
		opts = append(opts, prompt.Option{Label: prompt.Cells(r, output.Count(count[r], "subnet", "subnets")), Value: r})
	}
	def := ""
	if len(opts) == 1 {
		def = opts[0].Value
	}
	return rt.Choose(app.Choice{Title: "Region whose subnetworks the health check rule allows", Options: opts, Default: def,
		Arg: "--region", Required: true, What: "region with a subnetwork of network " + network,
		Missing: func() error {
			return app.UsageErrf("--region is required with --preset %s (the region whose subnetworks the rule allows; or set defaults.gcp.zone)", lbHealthCheckPreset)
		}})
}

// pickEnsureRule asks, in the interactive flow, which rule firewall ensure
// works on when neither <name> nor --preset is given: the health check
// rule of --preset lb-health-check, an existing rule of an enabled project
// (enabled rules without service account targets: ensure refuses the
// others), or a new rule, whose name is asked and must be new in every
// enabled project. It returns the preset or the name, and for an existing
// rule the client of its project (nil otherwise).
func pickEnsureRule(ctx context.Context, rt *app.Runtime) (preset, name string, pc *client, err error) {
	c, _, err := openGCP(ctx, rt)
	if err != nil {
		return "", "", nil, err
	}
	opts, clients, err := firewallProjectOptions(ctx, c, func(fw *compute.Firewall) bool {
		return !fw.Disabled && len(fw.TargetServiceAccounts) == 0
	})
	if err != nil {
		return "", "", nil, err
	}
	const presetValue = "\x00preset"
	const createdValue = "\x00new/"
	opts = append([]prompt.Option{{Label: "Health check rule for load balancers (--preset " + lbHealthCheckPreset + ")", Value: presetValue}}, opts...)
	v, err := rt.Choose(app.Choice{Title: "Firewall rule to ensure", Options: opts, Arg: "<name>",
		CreateLabel: "Create a new rule...", CreateAsks: true, Create: func() (string, error) {
			name, err := askFirewallName(ctx, rt, clients...)
			return createdValue + name, err
		}})
	if err != nil {
		return "", "", nil, err
	}
	switch {
	case v == presetValue:
		return lbHealthCheckPreset, "", nil, nil
	case strings.HasPrefix(v, createdValue):
		return "", strings.TrimPrefix(v, createdValue), nil, nil
	}
	pc, name = pickedFirewall(clients, v)
	return "", name, pc, nil
}

// askFirewallUpdate asks, in the interactive flow, what firewall update
// changes when no field flag was given, and its new value: the protocols
// it allows or denies (the ticked ones replace the current ones), ranges to add (source ranges of an ingress rule, destination
// ranges of an egress rule, the current ones left out), the ranges that
// limit the addresses of its instances (the other list), the target tags,
// the description or the priority, each shown with its current value. It
// fills in rf (and adds) and returns the flag answered.
func askFirewallUpdate(ctx context.Context, rt *app.Runtime, c *client, fw *compute.Firewall, rf *ruleFlags, adds *[]string) (string, error) {
	deny := isDeny(fw)
	have := allowValues(protocolsOf(fw))
	ranges, rangeWord := fw.SourceRanges, "Source ranges"
	limits, limitFlag, limitWord := fw.DestinationRanges, "destination-range", "Destination ranges"
	if fw.Direction == dirEgress {
		ranges, rangeWord = fw.DestinationRanges, "Destination ranges"
		limits, limitFlag, limitWord = fw.SourceRanges, "source-range", "Source ranges"
	}
	const addRanges, setLimits = "add ranges", "limits"
	opts := []prompt.Option{
		{Label: prompt.Cells(protocolsTitle(deny), "now "+joinOrNone(have, " ")), Value: actionWord(deny)},
		{Label: prompt.Cells("Add "+strings.ToLower(rangeWord), "now "+joinOrNone(ranges, ", ")), Value: addRanges},
		{Label: prompt.Cells(limitWord, "now "+cmp.Or(strings.Join(limits, ", "), everyAddress)), Value: setLimits},
		{Label: prompt.Cells("Target tags", "now "+joinOrNone(fw.TargetTags, ", ")), Value: "target-tag"},
		{Label: prompt.Cells("Description", "now "+orNone(fw.Description)), Value: "description"},
		{Label: prompt.Cells("Priority", "now "+strconv.FormatInt(fw.Priority, 10)), Value: "priority"},
	}
	key, err := rt.Pick().Select("What to change on rule "+fw.Name, opts, "")
	if err != nil {
		return "", err
	}
	network := lastSegment(fw.Network)
	switch key {
	case actionAllow, actionDeny:
		protocols := &rf.allow
		if deny {
			protocols = &rf.deny
		}
		*protocols, err = askProtocols(rt, protocolsTitle(deny)+" of rule "+fw.Name+" (they replace "+joinOrNone(have, " ")+")", deny, nil)
	case addRanges:
		var added []string
		added, err = askRanges(ctx, rt, c, rangeQuestion{title: rangeWord + " to add to rule " + fw.Name + " (now " + joinOrNone(ranges, ", ") + ")",
			network: network, direction: fw.Direction, allow: have, have: ranges})
		if err == nil && len(added) == 0 {
			err = app.NothingToDof("no range was selected")
		}
		if fw.Direction == dirEgress {
			key, rf.destRanges = "destination-range", slices.Concat(ranges, added)
		} else {
			key, *adds = "add-source-range", added
		}
	case setLimits:
		var v string
		v, err = rt.AskInput("--"+limitFlag, limitWord+" of rule "+fw.Name+", separated by commas", strings.Join(limits, ","), func(s string) error {
			if len(splitTags(s)) == 0 {
				return fmt.Errorf("type at least one CIDR (--%s \"\" makes the rule apply to every address of its instances)", limitFlag)
			}
			_, err := parseCIDRs(limitFlag, splitTags(s))
			return err
		})
		if key = limitFlag; fw.Direction == dirEgress {
			rf.sourceRanges = splitTags(v)
		} else {
			rf.destRanges = splitTags(v)
		}
	case "target-tag":
		var v string
		v, err = rt.AskInput("--target-tag", "Target tags of rule "+fw.Name+", separated by commas", strings.Join(fw.TargetTags, ","), func(s string) error {
			if len(splitTags(s)) == 0 {
				return fmt.Errorf("type at least one tag (--target-tag \"\" makes the rule apply to every instance)")
			}
			return nil
		})
		rf.targetTags = splitTags(v)
	case "description":
		rf.description, err = rt.AskInput("--description", "Description of rule "+fw.Name, fw.Description, nil)
	case "priority":
		var v string
		v, err = rt.AskInput("--priority", "Priority of rule "+fw.Name+" (0-65535, lower numbers win)", strconv.FormatInt(fw.Priority, 10), func(s string) error {
			p, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			if err != nil || p < 0 || p > 65535 {
				return fmt.Errorf("a whole number from 0 to 65535 is required")
			}
			return nil
		})
		if err == nil {
			rf.priority, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	return key, err
}

// splitTags splits typed target tags or ranges at commas and spaces.
func splitTags(s string) []string {
	return dedupe(strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }))
}

// joinOrNone joins values with sep, or says "none".
func joinOrNone(values []string, sep string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, sep)
}
