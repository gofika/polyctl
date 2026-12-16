package aliyun

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// newSecurityGroupCmd is `aliyun ecs security-group`: list, get, create,
// delete, ensure and the ingress rules (rule add, rule remove).
func newSecurityGroupCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "security-group",
		Short: "Manage ECS security groups and their ingress rules",
		Long: help(docSG,
			`Manage ECS security groups: the rules that say who may connect to your
instances. polyctl manages ingress rules only.`,
			`Start here:
  polyctl aliyun ecs security-group list           list the groups
  polyctl aliyun ecs security-group get <name>     show a group and its rules
  polyctl aliyun ecs security-group ensure <name>  create a group, add rules`,
			`A group belongs to one region and one VPC, and is named by its id
(sg-...) or its name. A name that several groups have is asked about on
a terminal. In scripts it is exit code 5: pass --vpc or the id.`,
			sgRuleHelp),
	}
	rule := &cobra.Command{Use: "rule", Short: "Add and remove the ingress rules of a security group",
		Long: help(docSG,
			`Add and remove the ingress rules of a security group.`,
			sgRuleHelp)}
	rule.AddCommand(sgRuleAddCmd(rt), sgRuleRemoveCmd(rt))
	cmd.AddCommand(sgListCmd(rt), sgGetCmd(rt), sgCreateCmd(rt), sgDeleteCmd(rt), sgEnsureCmd(rt), rule)
	return cmd
}

// ecsScope is the account and region an ECS command works in.
type ecsScope struct {
	c       *client
	profile string
	region  string
	// rt turns an ambiguous name into a pick in the interactive flow (see
	// pickAmong); nil never asks.
	rt *app.Runtime
}

// pickAmong resolves an ambiguous name: in the interactive flow the user
// picks one of found (labelled by label, chosen by id); otherwise amb is
// returned (exit code 5). It is app.OneOfBy for a scope that may have no
// runtime.
func pickAmong[T any](s *ecsScope, amb *app.AmbiguousError, found []T, id, label func(T) string) (*T, error) {
	if s == nil || s.rt == nil {
		return nil, amb
	}
	x, err := app.OneOfBy(s.rt, amb, found, id, label)
	if err != nil {
		return nil, err
	}
	return &x, nil
}

func (s *ecsScope) target() platform.Target {
	return platform.Target{Platform: platform.Aliyun, Profile: s.profile, Region: s.region}
}

func (s *ecsScope) where() string { return "aliyun/" + s.profile + "/" + s.region }

// openECSScope opens the selected profile in region (its own by default).
func openECSScope(ctx context.Context, rt *app.Runtime, region string) (*ecsScope, error) {
	c, p, err := openClient(rt, ctx)
	if err != nil {
		return nil, err
	}
	if c, err = oneAccount(ctx, rt, c, "this command"); err != nil {
		return nil, err
	}
	return &ecsScope{c: c, profile: p.Name, region: c.regionOr(region), rt: rt}, nil
}

// openInstance opens the scope of the instance ref names (an id or a
// name), in its profile, account and region (the inventory, else a live
// lookup across every profile and enabled account), and returns it. A
// --region other than the instance's is a usage error.
func openInstance(ctx context.Context, rt *app.Runtime, region, ref string) (*ecsScope, *Instance, error) {
	res, err := resolveRow(ctx, rt, platform.ResInstance, ref)
	if err != nil {
		return nil, nil, err
	}
	var cached Instance
	_ = res.Decode(&cached)
	instRegion := cached.Region
	if instRegion == "" {
		instRegion = regionOfRow(res)
	}
	if region != "" && instRegion != "" && region != instRegion {
		return nil, nil, app.UsageErrf("--region %s differs from the region of instance %s (%s)", region, ref, instRegion)
	}
	c, err := openRow(rt, ctx, res)
	if err != nil {
		return nil, nil, err
	}
	s := &ecsScope{c: c, profile: res.Profile, region: c.regionOr(instRegion), rt: rt}
	inst, err := c.describeInstance(ctx, s.region, res.ID)
	if err != nil {
		return nil, nil, err
	}
	return s, inst, nil
}

// openSGInDefaultVPC opens the scope of an ensure of the security group
// name in the VPC polyctl names for the region (naming.aliyun_vpc), and
// returns the id of that VPC: the profile and the account whose default
// VPC holds the group, else those that hold the default VPC
// (openDefaultVPC), where the group is created. No account is asked for
// first.
func openSGInDefaultVPC(ctx context.Context, rt *app.Runtime, region, name string) (*ecsScope, string, error) {
	inDefault := func(ctx context.Context, s *ecsScope) (vpcInfo, error) {
		ref, err := defaultVPCName(rt, s.region)
		if err != nil {
			return vpcInfo{}, err
		}
		return resolveVPC(ctx, s, ref)
	}
	s, err := openFinding(ctx, rt, region, "security group", name, func(ctx context.Context, s *ecsScope) error {
		v, err := inDefault(ctx, s)
		if err != nil {
			return err
		}
		g, err := findSG(ctx, s, name, v.ID)
		if err == nil && g == nil {
			err = fmt.Errorf("%w: security group %q in %s", platform.ErrNotFound, name, v.ID)
		}
		return err
	})
	if err == nil {
		// A login of one account is not asked by openFinding: its
		// default VPC may be missing.
		var v vpcInfo
		if v, err = inDefault(ctx, s); err == nil {
			return s, v.ID, nil
		}
	}
	if !errors.Is(err, platform.ErrNotFound) {
		return nil, "", err
	}
	s, v, err := openDefaultVPC(ctx, rt, region, func(where string) error {
		return app.UsageErrf("no VPC for security group %q: the default VPC %s (naming.aliyun_vpc) does not exist; pass --vpc <id|name> or --instance <name|id>", name, where)
	})
	return s, v.ID, err
}

// openSGArg opens the scope of a command on the security group named by
// args[0] (in the VPC vpc names when given): in the profile and the
// account that hold it, found in the inventory, else live (openArg).
// Without args, it is picked on a terminal from the groups of every
// enabled account of every selected profile.
func openSGArg(ctx context.Context, rt *app.Runtime, region string, args []string, vpc string) (*ecsScope, []string, error) {
	return openArg(ctx, rt, region, "security group", args, func(ctx context.Context, s *ecsScope, ref string) error {
		_, err := resolveSG(ctx, s, ref, "")
		return err
	}, sgPick("<sg>", vpc), platform.ResSecurityGroup)
}

// resolveVPC returns the VPC ref names (an id or a name) in the scope's
// region: a missing one is not found (exit code 4), a name several VPCs
// hold is ambiguous (exit code 5).
func resolveVPC(ctx context.Context, s *ecsScope, ref string) (vpcInfo, error) {
	found, err := s.c.findVPCs(ctx, s.region, ref)
	if err != nil {
		return vpcInfo{}, err
	}
	switch len(found) {
	case 0:
		return vpcInfo{}, fmt.Errorf("%w: VPC %q in %s", platform.ErrNotFound, ref, s.where())
	case 1:
		return found[0], nil
	}
	var ids []string
	for _, v := range found {
		ids = append(ids, v.ID)
	}
	amb := &app.AmbiguousError{What: fmt.Sprintf("VPC %q in %s", ref, s.where()), Candidates: ids, Hint: "pass the VPC id (vpc-...)"}
	v, err := pickAmong(s, amb, found, func(v vpcInfo) string { return v.ID }, vpcLabel)
	if err != nil {
		return vpcInfo{}, err
	}
	return *v, nil
}

// lookupVPCFilter resolves the --vpc of a lookup ("" = every VPC).
func lookupVPCFilter(ctx context.Context, s *ecsScope, ref, flag string) (string, error) {
	if flag == "" || looksLikeGroupID(ref) {
		return "", nil
	}
	v, err := resolveVPC(ctx, s, flag)
	if err != nil {
		return "", err
	}
	return v.ID, nil
}

// findSG returns the group ref names in the scope, nil when there is none.
func findSG(ctx context.Context, s *ecsScope, ref, vpc string) (*securityGroup, error) {
	if strings.TrimSpace(ref) == "" {
		return nil, app.UsageErrf("the security group name or id is empty")
	}
	found, err := s.c.findSecurityGroups(ctx, s.region, ref, vpc)
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, nil
	case 1:
		return &found[0], nil
	}
	var names []string
	for _, sg := range found {
		names = append(names, sg.ID+" ("+sg.VPC+")")
	}
	hint := "Alibaba Cloud lets several groups share a name; pass the security group id"
	if vpc == "" {
		hint += " or --vpc <vpc>"
	}
	amb := &app.AmbiguousError{What: fmt.Sprintf("security group %q in %s", ref, s.where()), Candidates: names, Hint: hint}
	return pickAmong(s, amb, found, func(g securityGroup) string { return g.ID }, sgLabel)
}

// resolveSG returns the group ref names; a missing one is not found.
func resolveSG(ctx context.Context, s *ecsScope, ref, vpcFlag string) (*securityGroup, error) {
	vpc, err := lookupVPCFilter(ctx, s, ref, vpcFlag)
	if err != nil {
		return nil, err
	}
	sg, err := findSG(ctx, s, ref, vpc)
	if err != nil {
		return nil, err
	}
	if sg == nil {
		in := s.where()
		if vpc != "" {
			in += " (" + vpc + ")"
		}
		return nil, fmt.Errorf("%w: security group %q in %s", platform.ErrNotFound, ref, in)
	}
	return sg, nil
}

// checkSGName refuses a name that would be read as an id, or that is
// longer than Alibaba Cloud accepts.
func checkSGName(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return app.UsageErrf("the security group name is empty")
	case strings.HasPrefix(name, "sg-"):
		return app.UsageErrf("security group name %q: names may not start with sg- (that is how ids are written)", name)
	case len([]rune(name)) > sgNameMaxLength:
		return app.UsageErrf("security group name %q is longer than %d characters", name, sgNameMaxLength)
	}
	return nil
}

// storeSG records a group in the inventory.
func storeSG(ctx context.Context, rt *app.Runtime, s *ecsScope, sg securityGroup) {
	if sg.ID == "" {
		return
	}
	account, ok := storeAccount(ctx, rt, s.profile)
	if !ok {
		return
	}
	sg.Account = account
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.Aliyun, Profile: s.profile, Type: platform.ResSecurityGroup}, sg.resource(), cfg.TTLFor(platform.ResSecurityGroup))
}

// refreshSG reads a group again (its rule count changed) and stores it.
func refreshSG(ctx context.Context, rt *app.Runtime, s *ecsScope, id string) {
	found, err := s.c.findSecurityGroups(ctx, s.region, id, "")
	if err != nil || len(found) != 1 {
		rt.Verbosef("re-read security group %s: %v", id, err)
		return
	}
	storeSG(ctx, rt, s, found[0])
}

// dropSG removes a group from the inventory.
func dropSG(ctx context.Context, rt *app.Runtime, profile, id string) {
	if db, err := rt.DB(); err == nil {
		_ = db.Delete(ctx, inventory.Set{Platform: platform.Aliyun, Profile: profile, Type: platform.ResSecurityGroup}, platform.ResSecurityGroup, id)
	}
}

// parseRules parses the --rule values, dropping repeated ones.
func parseRules(specs []string, required bool) ([]platform.IngressRule, error) {
	if len(specs) == 0 && required {
		return nil, app.UsageErrf("at least one --rule is required (format %s)", platform.RuleFormat)
	}
	return platform.ParseIngressRules(specs)
}

// once runs a batch call for the first step that needs it; the other steps
// of the batch share its result.
type once struct {
	done bool
	err  error
}

func (o *once) do(ctx context.Context, fn func(ctx context.Context) error) error {
	if !o.done {
		o.done = true
		o.err = fn(ctx)
	}
	return o.err
}

// addRuleSteps adds the rule rows of ensure and rule add: present rules
// are unchanged; the missing ones are added in one AuthorizeSecurityGroup
// call (all or nothing) to the group groupID returns (the id of a group an
// earlier step created, which created reports).
func addRuleSteps(plan *platform.Plan, rt *app.Runtime, s *ecsScope, resource string, groupID func() string, created func() bool,
	missing, present []platform.IngressRule, priority int, desc string) {
	for _, r := range present {
		plan.Add(platform.Step{Resource: resource, Action: platform.Unchanged, Desc: aliRuleString(r)})
	}
	batch := &once{}
	for _, r := range missing {
		plan.Add(platform.Step{Resource: resource, Action: platform.Created, Desc: aliRuleString(r), Apply: func(ctx context.Context) (platform.Change, error) {
			err := batch.do(ctx, func(ctx context.Context) error {
				id := groupID()
				err := s.c.authorizeIngress(ctx, s.region, id, missing, priority, desc, created())
				refreshSG(ctx, rt, s, id)
				return err
			})
			if err != nil {
				return platform.Change{}, err
			}
			return platform.Change{Detail: aliRuleString(r)}, nil
		}})
	}
}

// sgDetail is the output of `security-group get`.
type sgDetail struct {
	Name        string   `json:"name" yaml:"name"`
	ID          string   `json:"id" yaml:"id"`
	VPC         string   `json:"vpc_id" yaml:"vpc_id"`
	Region      string   `json:"region" yaml:"region"`
	Type        string   `json:"type" yaml:"type"`
	Description string   `json:"description" yaml:"description"`
	Profile     string   `json:"profile" yaml:"profile"`
	Rules       []sgRule `json:"rules" yaml:"rules"`
}

func sgDetailGrid(d sgDetail) output.Grid {
	g := output.Grid{Rows: [][]string{
		{"NAME", d.Name, "ID", d.ID},
		{"VPC", d.VPC, "REGION", d.Region},
		{"TYPE", d.Type, "PROFILE", d.Profile},
		{"DESCRIPTION", d.Description},
		{"INGRESS"},
	}}
	if len(d.Rules) == 0 {
		g.Rows = append(g.Rows, []string{"  (none)"})
		return g
	}
	g.Rows = append(g.Rows, []string{"  PROTO", "PORT", "SOURCE", "POLICY", "PRIORITY", "ID", "DESCRIPTION"})
	for _, r := range d.Rules {
		g.Rows = append(g.Rows, []string{"  " + r.Protocol, r.Port, r.Source, r.Policy, strconv.Itoa(r.Priority), r.ID, r.Description})
	}
	return g
}

// sgListGrid is the table of security-group list. said names the context
// columns whose value the title says already (--vpc).
func sgListGrid(sgs []securityGroup, said ...string) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "ID", "VPC", "RULES", "DESCRIPTION"}, Empty: "no security groups",
		Context: []string{"VPC"}, Said: said, Optional: []string{"NAME", "DESCRIPTION"}}
	for _, sg := range sgs {
		g.Rows = append(g.Rows, []string{sg.Name, sg.ID, sg.VPC, strconv.Itoa(sg.RuleCount), sg.Description})
	}
	return g
}

// ---------------------------------------------------------------- list

func sgListCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the security groups of a region",
		Long: help(docSG,
			`List the security groups of the region of your login, or of --region.
RULES counts the rules of both directions.`,
			inventoryHelp("groups"),
			`--vpc <id> keeps the groups of one VPC.`),
		Example: `  polyctl aliyun ecs security-group list

  # the groups of one VPC, as JSON
  polyctl aliyun ecs security-group list --vpc vpc-0abc -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if vpc != "" && !looksLikeVPCID(vpc) {
				// The list is served from the inventory, which knows VPC ids
				// only: a name would silently match nothing.
				return app.UsageErrf("--vpc %q: list takes a VPC id (vpc-...)", vpc)
			}
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			rows, cached, regions, err := regionalRows(ctx, rt, prof, region, platform.ResSecurityGroup, func(ctx context.Context, c *client, region string) ([]platform.Resource, error) {
				return c.securityGroupResources(ctx, region)
			})
			if err != nil {
				return err
			}
			sgs := []securityGroup{}
			for _, r := range rows {
				var sg securityGroup
				if err := r.Decode(&sg); err != nil {
					return fmt.Errorf("decode cached security group %s: %w", r.ID, err)
				}
				if vpc != "" && sg.VPC != vpc {
					continue
				}
				sgs = append(sgs, sg)
			}
			slices.SortFunc(sgs, func(a, b securityGroup) int {
				if c := strings.Compare(a.Account, b.Account); c != 0 {
					return c
				}
				if c := strings.Compare(a.Name, b.Name); c != 0 {
					return c
				}
				return strings.Compare(a.ID, b.ID)
			})
			where := "aliyun/" + prof + "/" + regionsLabel(regions)
			var said []string
			if vpc != "" {
				where += " (" + vpc + ")"
				said = []string{"VPC"}
			}
			title := fmt.Sprintf("%s in %s%s", output.Count(len(sgs), "security group", "security groups"), where, output.CacheNote(cached))
			if len(sgs) == 0 {
				title = fmt.Sprintf("no security groups in %s%s", where, output.CacheNote(cached))
			}
			view := viewOf(ctx, rt, prof)
			return rt.RenderTitled(title, sgs, func() output.Grid {
				accounts := make([]string, len(sgs))
				for i, sg := range sgs {
					accounts[i] = sg.Account
				}
				return view.withAccounts(sgListGrid(sgs, said...), accounts)
			})
		}),
	}
	cmd.Flags().StringVar(&vpc, "vpc", "", "only the groups of this VPC, by its id")
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// ----------------------------------------------------------------- get

func sgGetCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region string
	cmd := &cobra.Command{
		Use:   "get <name|id>",
		Short: "Show a security group and its ingress rules",
		Long: help(docSG,
			`Show a security group and its ingress rules, each with its id.`,
			sgArgHelp("<name|id>")),
		Example: `  polyctl aliyun ecs security-group get web

  # by id, as JSON
  polyctl aliyun ecs security-group get sg-0123456789abcdef -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			s, args, err := openSGArg(ctx, rt, region, args, vpc)
			if err != nil {
				return err
			}
			sg, err := resolveSG(ctx, s, args[0], vpc)
			if err != nil {
				return err
			}
			rules, err := s.c.securityGroupRules(ctx, s.region, sg.ID)
			if err != nil {
				return err
			}
			storeSG(ctx, rt, s, *sg)
			if rules == nil {
				rules = []sgRule{}
			}
			d := sgDetail{Name: sg.Name, ID: sg.ID, VPC: sg.VPC, Region: s.region, Type: sg.Type, Description: sg.Description, Profile: s.profile, Rules: rules}
			return rt.Render(d, func() output.Grid { return sgDetailGrid(d) })
		},
	}
	cmd.Flags().StringVar(&vpc, "vpc", "", sgVPCFlag)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// -------------------------------------------------------- create/ensure

// sgCreateStep is the step that creates the group; it stores the new id in
// groupID and sets created.
func sgCreateStep(rt *app.Runtime, s *ecsScope, name, vpc, desc string, groupID *string, created *bool) platform.Step {
	return platform.Step{Resource: "security-group/" + name, Action: platform.Created, Desc: vpc,
		Apply: func(ctx context.Context) (platform.Change, error) {
			id, err := s.c.createSecurityGroup(ctx, s.region, name, vpc, desc)
			if err != nil {
				return platform.Change{}, err
			}
			*groupID, *created = id, true
			refreshSG(ctx, rt, s, id)
			return platform.Change{ID: id, Detail: id + " " + vpc}, nil
		}}
}

func sgCreateCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region, desc string
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a security group in a VPC",
		Long: help(docSG,
			`Create the security group <name> in a VPC. Add its rules with
"security-group rule add", or let "security-group ensure" do both.`,
			`The group goes to the account of its VPC. A name that a group of the
VPC already has is refused.`,
			`On a terminal:
  A missing --vpc is chosen from the VPCs of every enabled account, and
  a missing name is asked for.`,
			`In scripts:
  <name> and --vpc are required (exit code 2 without them).`),
		Example: `  polyctl aliyun ecs security-group create web --vpc cn-hongkong-vpc

  # with a description; show the plan, create nothing
  polyctl aliyun ecs security-group create web --vpc vpc-0abc \
    --description "web servers" --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			if name != "" {
				if err := checkSGName(name); err != nil {
					return err
				}
			}
			if vpc == "" && !rt.Interactive() {
				return app.UsageErrf("--vpc is required: a security group belongs to a VPC (pass its id or name)")
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// The group goes to the account of its VPC.
			s, v, err := openVPCOrPick(ctx, rt, region, vpc, "--vpc", nil)
			if err != nil {
				return err
			}
			if name == "" {
				// A new name, checked as it is typed against the rules and
				// the groups of the VPC.
				groups, err := s.c.listSecurityGroups(ctx, s.region, v.ID, "", "")
				if err != nil {
					return err
				}
				if name, err = rt.AskInput("<name>", "Name of the new security group (VPC "+v.ID+")", "", func(n string) error {
					n = strings.TrimSpace(n)
					if err := checkSGName(n); err != nil {
						return inline(err)
					}
					for _, g := range groups {
						if g.Name == n {
							return fmt.Errorf("VPC %s already has a security group %q (%s)", v.ID, n, g.ID)
						}
					}
					return nil
				}); err != nil {
					return err
				}
			}
			if found, err := s.c.findSecurityGroups(ctx, s.region, name, v.ID); err != nil {
				return err
			} else if len(found) > 0 {
				return fmt.Errorf("security group %q already exists in %s (%s, %s): use `polyctl aliyun ecs security-group ensure %s` to reuse it", name, v.ID, found[0].ID, s.where(), name)
			}
			var groupID string
			var created bool
			var plan platform.Plan
			plan.Add(sgCreateStep(rt, s, name, v.ID, desc, &groupID, &created))
			return rt.Ensure(ctx, "aliyun.ecs.security-group.create", s.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&vpc, "vpc", "", "VPC of the group, <name|id>")
	cmd.Flags().StringVar(&desc, "description", "", "description of the group")
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

func sgEnsureCmd(rt *app.Runtime) *cobra.Command {
	var vpcFlag, region, desc, instance string
	var specs []string
	var priority int
	cmd := &cobra.Command{
		Use:   "ensure <name>",
		Short: "Make sure a security group exists, has rules and holds an instance",
		Long: help(docSG,
			`Make sure the security group <name> exists, has the --rule ingress rules
and, with --instance, that the instance is in it. Only what is missing
is written, so the command can be run again and again.`,
			`What it changes:
  - A missing group is created; an existing one is used as it is.
  - Rules that are missing are added. No rule is ever removed: use
    "security-group rule remove" for that.
  - --instance <name|id> adds the instance to the group; it keeps the
    groups it already has.`,
			`The VPC is that of --instance, else --vpc, else the VPC polyctl names
for the region, <region>-vpc, which must exist. The group is looked
for, and created, in the account of that VPC; a group given by id in
the account that holds it.`,
			`On a terminal:
  A missing name is chosen from the groups of every enabled account,
  or typed for a new group; a missing <region>-vpc is chosen from the
  VPCs of every enabled account.`,
			sgRuleHelp),
		Example: `  # a group for a web server, with the instance in it
  polyctl aliyun ecs security-group ensure web --instance site-a \
    --rule tcp:http:0.0.0.0/0 --rule tcp:https:0.0.0.0/0

  # a group in a VPC, open for SSH from one address; show the plan only
  polyctl aliyun ecs security-group ensure office-ssh --vpc vpc-0abc \
    --rule tcp:ssh:203.0.113.7 --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			// picked is the scope of a group picked on a terminal.
			var picked *ecsScope
			if name == "" {
				if rt.Flags.Offline {
					return app.ErrOffline
				}
				var err error
				if picked, name, err = sgEnsureArg(ctx, rt, region); err != nil {
					return err
				}
			}
			byID := looksLikeGroupID(name)
			if !byID {
				if err := checkSGName(name); err != nil {
					return err
				}
			}
			rules, err := parseRules(specs, false)
			if err != nil {
				return err
			}
			if err := checkPriority(priority); err != nil {
				return err
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			var s *ecsScope
			var inst *Instance
			var vpc string
			if instance != "" {
				if s, inst, err = openInstance(ctx, rt, region, instance); err != nil {
					return err
				}
				if inst.VpcID == "" {
					return fmt.Errorf("instance %s is in no VPC; polyctl only manages VPC security groups", instance)
				}
				if vpcFlag != "" {
					v, err := resolveVPC(ctx, s, vpcFlag)
					if err != nil {
						return err
					}
					if v.ID != inst.VpcID {
						return app.UsageErrf("--vpc %s differs from the VPC of instance %s (%s): a security group can only hold instances of its own VPC", vpcFlag, instance, inst.VpcID)
					}
				}
				vpc = inst.VpcID
			} else if byID && vpcFlag == "" {
				// A group given by id already has its VPC: the default VPC
				// is not looked up (it may not exist, or be another VPC).
				// The group finds its profile and account.
				if s = picked; s == nil {
					if s, err = openFinding(ctx, rt, region, "security group", name, func(ctx context.Context, s *ecsScope) error {
						_, err := resolveSG(ctx, s, name, "")
						return err
					}, platform.ResSecurityGroup); err != nil {
						return err
					}
				}
			} else if vpcFlag != "" {
				// The group is looked for, or created, in the account of
				// the VPC.
				var v vpcInfo
				if s, v, err = openVPC(ctx, rt, region, vpcFlag); err != nil {
					return err
				}
				vpc = v.ID
			} else {
				if s, vpc, err = openSGInDefaultVPC(ctx, rt, region, name); err != nil {
					return err
				}
			}

			var sg *securityGroup
			if byID {
				if sg, err = findSG(ctx, s, name, ""); err != nil {
					return err
				}
				if sg == nil {
					return fmt.Errorf("%w: security group %q in %s", platform.ErrNotFound, name, s.where())
				}
				if vpc == "" {
					vpc = sg.VPC
				}
				if sg.VPC != vpc {
					return fmt.Errorf("security group %s is in VPC %s, not in %s; a security group cannot move to another VPC: ensure a group by name to create one there", sg.ID, sg.VPC, vpc)
				}
			} else if sg, err = findSG(ctx, s, name, vpc); err != nil {
				return err
			}

			label := name
			if sg != nil && byID && sg.Name != "" {
				label = sg.Name
			}
			resource := "security-group/" + label
			var groupID string
			var created bool
			var plan platform.Plan
			missing := rules
			var present []platform.IngressRule
			if sg != nil {
				groupID = sg.ID
				if desc != "" && desc != sg.Description {
					rt.Infof("note: security group %s keeps its description %q", sg.ID, sg.Description)
				}
				storeSG(ctx, rt, s, *sg)
				plan.Add(platform.Step{Resource: resource, Action: platform.Unchanged, ID: sg.ID, Desc: sg.ID + " " + sg.VPC})
				if len(rules) > 0 {
					have, err := s.c.securityGroupRules(ctx, s.region, sg.ID)
					if err != nil {
						return err
					}
					missing, present = splitRules(have, rules)
				}
			} else {
				plan.Add(sgCreateStep(rt, s, name, vpc, desc, &groupID, &created))
			}
			addRuleSteps(&plan, rt, s, resource+"/rule", func() string { return groupID }, func() bool { return created }, missing, present, priority, "")
			if inst != nil {
				instRes := "instance/" + instanceLabel(inst)
				if sg != nil && slices.Contains(inst.SecurityGroupIDs, sg.ID) {
					plan.Add(platform.Step{Resource: instRes, Action: platform.Unchanged, ID: inst.ID, Desc: "already in " + sg.ID})
				} else {
					sgLabel := platform.Pending
					if sg != nil {
						sgLabel = sg.ID
					}
					plan.Add(platform.Step{Resource: instRes, Action: platform.Updated, ID: inst.ID, Desc: fmt.Sprintf("join %s to %s", sgLabel, inst.ID),
						Apply: func(ctx context.Context) (platform.Change, error) {
							if err := s.c.joinSecurityGroup(ctx, s.region, inst.ID, groupID); err != nil {
								if platform.HasErrorCode(err, errInstanceMismatch) {
									return platform.Change{}, fmt.Errorf("instance %s and security group %s are not in the same VPC: %w", inst.ID, groupID, err)
								}
								return platform.Change{}, err
							}
							refreshInstance(rt, ctx, s.c, s.profile, s.region, inst.ID)
							return platform.Change{Detail: fmt.Sprintf("joined %s to %s", groupID, inst.ID)}, nil
						}})
				}
			}
			return rt.Ensure(ctx, "aliyun.ecs.security-group.ensure", s.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&vpcFlag, "vpc", "", "VPC of the group, <name|id> (default: the VPC of --instance, else <region>-vpc)")
	cmd.Flags().StringArrayVar(&specs, "rule", nil, sgRuleFlag)
	app.FlagValue(cmd.Flags(), "rule", "protocol:port:source")
	cmd.Flags().IntVar(&priority, "priority", sgPriorityDefault, sgPriorityFlag)
	cmd.Flags().StringVar(&desc, "description", "", "description of a new group")
	cmd.Flags().StringVar(&instance, "instance", "", "add this instance, <name|id>, to the group; the group is in its VPC")
	cmd.Flags().StringVar(&region, "region", "", "region id (default: the region of your login, or of --instance)")
	return cmd
}

// instanceLabel names an instance in reports: its name, else its id.
func instanceLabel(in *Instance) string {
	if in.Name != "" {
		return in.Name
	}
	return in.ID
}

// -------------------------------------------------------------- delete

func sgDeleteCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region string
	cmd := &cobra.Command{
		Use:   "delete <name|id>",
		Short: "Delete a security group",
		Long: help(docSG,
			`Delete a security group, with its rules.`,
			sgArgHelp("<name|id>"),
			confirmHelp(`  The group is shown with its VPC and the number of its rules, and
  you confirm the deletion.`),
			`A group that instances are still in, or that a rule of another group
names, is not deleted: take the instances out or remove that rule first.`),
		Example: `  polyctl aliyun ecs security-group delete web

  # in a script: the group of one VPC, without the question
  polyctl aliyun ecs security-group delete web --vpc cn-hongkong-vpc --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			action := "delete security group " + app.Arg(args, 0)
			// The non-interactive flow without --yes is refused before the
			// account is opened. A dry run deletes nothing.
			if !rt.DryRun() {
				if err := rt.CanConfirm(action); err != nil {
					return err
				}
			}
			s, args, err := openSGArg(ctx, rt, region, args, vpc)
			if err != nil {
				return err
			}
			sg, err := resolveSG(ctx, s, args[0], vpc)
			if err != nil {
				return err
			}
			rt.Infof("security group %s in %s", orDash(sg.Name), s.where())
			rt.Infof("  id     %s", sg.ID)
			rt.Infof("  vpc    %s", sg.VPC)
			rt.Infof("  rules  %d", sg.RuleCount)
			change := platform.Change{Resource: "security-group/" + orID(sg.Name, sg.ID), Action: platform.Deleted, ID: sg.ID}
			if done, err := rt.WouldWrite(s.target(), change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete security group %s (%s)?", orDash(sg.Name), sg.ID), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; security group %s was not deleted", platform.ErrNothingToDo, sg.ID)
			}
			if err := s.c.deleteSecurityGroup(ctx, s.region, sg.ID); err != nil {
				switch {
				case platform.HasErrorCode(err, errSGNotFound, errSGIDNotFound):
					change.Action, change.Detail = platform.Unchanged, "already deleted"
				case platform.HasErrorCode(err, errSGDependency):
					return fmt.Errorf("security group %s is still in use: %w (%s)", sg.ID, err, dependencyHint(err))
				default:
					return err
				}
			}
			dropSG(ctx, rt, s.profile, sg.ID)
			return rt.RenderReport(platform.Report{Target: s.target(), Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&vpc, "vpc", "", sgVPCFlag)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// dependencyHint tells the two DependencyViolation answers of
// DeleteSecurityGroup apart by their message.
func dependencyHint(err error) string {
	if strings.Contains(strings.ToLower(err.Error()), "instance") {
		return "instances are still in the group: move them to another group first"
	}
	return "a rule of another security group references it: remove that rule first"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func orID(name, id string) string {
	if name == "" {
		return id
	}
	return name
}

// ---------------------------------------------------------------- rules

func sgRuleAddCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region, desc string
	var specs []string
	var priority int
	cmd := &cobra.Command{
		Use:   "add <sg>",
		Short: "Add ingress rules to a security group",
		Long: help(docSG,
			`Add ingress rules to a security group. A rule the group already has,
whatever its priority or description, is reported unchanged.`,
			sgRuleHelp,
			sgArgHelp("<sg>"),
			`On a terminal:
  Without --rule, you tick the common rules the group lacks (ssh,
  http, https and icmp from anywhere) or type your own.`,
			`In scripts:
  --rule is required (exit code 2 without it).`),
		Example: `  polyctl aliyun ecs security-group rule add web --rule tcp:https:0.0.0.0/0

  # a port range from a private network, with a description
  polyctl aliyun ecs security-group rule add web \
    --rule tcp:8000-8999:10.0.0.0/8 --description internal`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			rules, err := parseRules(specs, !rt.Interactive())
			if err != nil {
				return err
			}
			if err := checkPriority(priority); err != nil {
				return err
			}
			s, args, err := openSGArg(ctx, rt, region, args, vpc)
			if err != nil {
				return err
			}
			sg, err := resolveSG(ctx, s, args[0], vpc)
			if err != nil {
				return err
			}
			have, err := s.c.securityGroupRules(ctx, s.region, sg.ID)
			if err != nil {
				return err
			}
			if len(rules) == 0 {
				// The interactive flow asks for the rules.
				typed, err := askRules(rt, have)
				if err != nil {
					return err
				}
				if rules, err = parseRules(typed, true); err != nil {
					return err
				}
			}
			missing, present := splitRules(have, rules)
			var plan platform.Plan
			addRuleSteps(&plan, rt, s, "security-group/"+orID(sg.Name, sg.ID)+"/rule", func() string { return sg.ID }, func() bool { return false }, missing, present, priority, desc)
			return rt.Ensure(ctx, "aliyun.ecs.security-group.rule.add", s.target(), &plan)
		},
	}
	cmd.Flags().StringArrayVar(&specs, "rule", nil, sgRuleFlag)
	app.FlagValue(cmd.Flags(), "rule", "protocol:port:source")
	cmd.Flags().StringVar(&desc, "description", "", "description of every rule added")
	cmd.Flags().IntVar(&priority, "priority", sgPriorityDefault, sgPriorityFlag)
	cmd.Flags().StringVar(&vpc, "vpc", "", sgVPCFlag)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

func sgRuleRemoveCmd(rt *app.Runtime) *cobra.Command {
	var vpc, region string
	var specs, ids []string
	cmd := &cobra.Command{
		Use:   "remove <sg>",
		Short: "Remove ingress rules from a security group",
		Long: help(docSG,
			`Remove ingress rules from a security group. Name them with --rule, or
with --rule-id by the sgr-... ids "security-group get" shows. A rule
the group does not have is reported unchanged.`,
			sgRuleHelp,
			sgArgHelp("<sg>"),
			`On a terminal:
  Without --rule or --rule-id, you tick the rules to remove in a list.
  The rules are shown and you confirm the removal.`,
			`In scripts:
  --rule or --rule-id is required, and --yes (exit code 2 without
  them).`),
		Example: `  polyctl aliyun ecs security-group rule remove web \
    --rule tcp:8000-8999:10.0.0.0/8

  # in a script: by rule id, without the question
  polyctl aliyun ecs security-group rule remove sg-0123456789abcdef \
    --rule-id sgr-0123456789abcdef --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(specs) > 0 && len(ids) > 0 {
				return app.UsageErrf("--rule and --rule-id are mutually exclusive")
			}
			if len(specs) == 0 && len(ids) == 0 && !rt.Interactive() {
				return app.UsageErrf("pass the rules to remove with --rule <rule> (format %s) or --rule-id <sgr-id>", platform.RuleFormat)
			}
			rules, err := parseRules(specs, false)
			if err != nil {
				return err
			}
			for _, id := range ids {
				if strings.TrimSpace(id) == "" {
					return app.UsageErrf("--rule-id is empty")
				}
			}
			s, args, err := openSGArg(ctx, rt, region, args, vpc)
			if err != nil {
				return err
			}
			sg, err := resolveSG(ctx, s, args[0], vpc)
			if err != nil {
				return err
			}
			have, err := s.c.securityGroupRules(ctx, s.region, sg.ID)
			if err != nil {
				return err
			}
			if len(specs) == 0 && len(ids) == 0 {
				// The interactive flow offers the rules of the group.
				if ids, err = pickRuleIDs(rt, sg, have); err != nil {
					return err
				}
			}
			resource := "security-group/" + orID(sg.Name, sg.ID) + "/rule"

			// Each row removes the stored rules of one --rule or one
			// --rule-id; the removals run in one call.
			type row struct {
				desc string
				ids  []string
			}
			var rows []row
			var absent []string
			if len(rules) > 0 {
				for _, r := range rules {
					m := matchingRules(have, r)
					if len(m) == 0 {
						absent = append(absent, aliRuleString(r))
						continue
					}
					var rids []string
					for _, h := range m {
						rids = append(rids, h.ID)
					}
					rows = append(rows, row{desc: aliRuleString(r) + " (" + strings.Join(rids, ", ") + ")", ids: rids})
				}
			} else {
				seen := map[string]bool{}
				for _, id := range ids {
					if seen[id] {
						continue
					}
					seen[id] = true
					i := slices.IndexFunc(have, func(h sgRule) bool { return h.ID == id })
					if i < 0 {
						absent = append(absent, id)
						continue
					}
					rows = append(rows, row{desc: have[i].String() + " (" + id + ")", ids: []string{id}})
				}
			}
			var plan platform.Plan
			for _, a := range absent {
				plan.Add(platform.Step{Resource: resource, Action: platform.Unchanged, Desc: a + " (not present)"})
			}
			var all []string
			for _, r := range rows {
				for _, id := range r.ids {
					if !slices.Contains(all, id) {
						all = append(all, id)
					}
				}
			}
			gone := map[string]bool{}
			batch := &once{}
			for _, r := range rows {
				plan.Add(platform.Step{Resource: resource, Action: platform.Deleted, Desc: r.desc, Apply: func(ctx context.Context) (platform.Change, error) {
					err := batch.do(ctx, func(ctx context.Context) error {
						defer refreshSG(ctx, rt, s, sg.ID)
						return revokeRules(ctx, s, sg.ID, all, gone)
					})
					if err != nil {
						return platform.Change{}, err
					}
					for _, id := range r.ids {
						if !gone[id] {
							return platform.Change{Detail: r.desc}, nil
						}
					}
					return platform.Change{Action: platform.Unchanged, Detail: r.desc + " (already removed)"}, nil
				}})
			}
			if len(rows) > 0 && !rt.DryRun() {
				rt.Infof("security group %s (%s) in %s: rules to remove", orDash(sg.Name), sg.ID, s.where())
				for _, r := range rows {
					rt.Infof("  %s", r.desc)
				}
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Remove %d rule(s) from security group %s?", len(all), sg.ID), false)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%w: cancelled; no rule of security group %s was removed", platform.ErrNothingToDo, sg.ID)
				}
			}
			return rt.Ensure(ctx, "aliyun.ecs.security-group.rule.remove", s.target(), &plan)
		},
	}
	cmd.Flags().StringArrayVar(&specs, "rule", nil, sgRuleFlag)
	app.FlagValue(cmd.Flags(), "rule", "protocol:port:source")
	cmd.Flags().StringArrayVar(&ids, "rule-id", nil, "id of a rule to remove, sgr-... (repeatable)")
	app.FlagValue(cmd.Flags(), "rule-id", "id")
	cmd.Flags().StringVar(&vpc, "vpc", "", sgVPCFlag)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// revokeRules removes rules by id in one call. A rule removed meanwhile
// makes ECS refuse the batch (InvalidParam.SecurityGroupRuleId): the rules
// are then removed one by one, and those already gone are recorded in gone.
func revokeRules(ctx context.Context, s *ecsScope, sgID string, ids []string, gone map[string]bool) error {
	err := s.c.revokeIngress(ctx, s.region, sgID, ids)
	if err == nil || !platform.HasErrorCode(err, errRuleIDNotFound) {
		return err
	}
	for _, id := range ids {
		err := s.c.revokeIngress(ctx, s.region, sgID, []string{id})
		switch {
		case err == nil:
		case platform.HasErrorCode(err, errRuleIDNotFound):
			gone[id] = true
		default:
			return err
		}
	}
	return nil
}
