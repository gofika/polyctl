package aws

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// elbv2Cmd is `aws elbv2`: load balancers, target groups and listeners.
func elbv2Cmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "elbv2",
		Short: "Manage load balancers, their target groups and listeners",
		Long: help(docELB,
			`Manage Network and Application Load Balancers, the target groups they
forward to and their listeners.`,
			`Start here:
  polyctl aws elbv2 load-balancer list           list the load balancers
  polyctl aws elbv2 load-balancer get <name>     show one, with its targets
  polyctl aws elbv2 load-balancer ensure <name>  put one before an instance`,
			lbRefHelp+` A name that several load
balancers have is asked about on a terminal. In scripts it is exit
code 5: pass the ARN, --profile or --region.`,
			`A target group is looked for in your default region, or in --region.
A listener is named by its ARN, or by its load balancer and port.`),
	}
	lb := &cobra.Command{
		Use:   "load-balancer",
		Short: "Create, inspect, change and delete load balancers",
		Long: help(docLoadBalancers,
			`Create, inspect, change and delete Network and Application Load
Balancers.`,
			`"ensure" puts a Network Load Balancer in front of an EC2 instance in one
command: it creates the target groups, the load balancer and the
listeners that are missing.`,
			lbRefHelp),
	}
	lb.AddCommand(lbListCmd(rt), lbGetCmd(rt), lbCreateCmd(rt), lbUpdateCmd(rt), lbDeleteCmd(rt), lbEnsureCmd(rt))
	tg := &cobra.Command{
		Use:   "target-group",
		Short: "Manage target groups and the targets registered in them",
		Long: help(docTargetGroups,
			`Create, inspect and delete target groups, register and deregister
their targets, and change their health check.`,
			`A target group is named by its name or its ARN. A name is looked for
in your default region, or in --region.`),
	}
	tg.AddCommand(tgListCmd(rt), tgGetCmd(rt), tgCreateCmd(rt), tgUpdateCmd(rt), tgDeleteCmd(rt))
	ls := &cobra.Command{
		Use:   "listener",
		Short: "Manage the listeners of a load balancer",
		Long: help(docTargetGroups,
			`List, create, change and delete the listeners of a load balancer. A
listener forwards the traffic of one port to a target group.`,
			`A listener is named by its ARN, or by its load balancer and port, such
as site-lb:443.`),
	}
	ls.AddCommand(listenerListCmd(rt), listenerGetCmd(rt), listenerCreateCmd(rt), listenerUpdateCmd(rt), listenerDeleteCmd(rt))
	cmd.AddCommand(lb, tg, ls)
	return cmd
}

// ------------------------------------------------------------ scopes

// lbScope is the account and region an elbv2 command works in.
type lbScope struct {
	c       *client
	profile string
	region  string
}

func (s *lbScope) target() platform.Target {
	return s.c.reportAt(context.Background(), s.profile, s.region)
}

func (s *lbScope) where() string { return s.target().String() }

// openELBScope opens the account and region of a command: the region of an
// ARN ref (another --region is a usage error), else --region, else the
// profile's. The account of an ARN is the one it names (unless --account
// is given), in the login of --profile or else the login that reaches it
// (profileReaching); an account the login does not reach is not found.
// Otherwise it is the client of the login (or of the account of
// --account), which the callers move to one account (lbScope.newAccount,
// lbScope.findAccount).
func openELBScope(ctx context.Context, rt *app.Runtime, region, ref string) (*lbScope, error) {
	if rt.Flags.Offline {
		return nil, app.ErrOffline
	}
	profile, account := "", ""
	if a, ok := parseELBARN(ref); ok {
		if region != "" && region != a.Region {
			return nil, app.UsageErrf("--region %s differs from the region of %s (%s)", region, ref, a.Region)
		}
		region = a.Region
		if rt.PinnedAccount() == "" && a.Account != "" {
			if rt.Flags.Profile == "" {
				profile = profileOfAccount(ctx, rt, a.Account)
			}
			if profile == "" {
				var err error
				if profile, err = profileReaching(ctx, rt, a.Account); err != nil {
					return nil, err
				}
			}
			account = a.Account
		}
	}
	if profile == "" {
		var err error
		if profile, err = rt.ProfileFor(platform.AWS); err != nil {
			return nil, err
		}
	}
	if account != "" {
		sc, err := scopeOf(ctx, rt, profile, account)
		if err != nil {
			return nil, err
		}
		return &lbScope{c: sc.c, profile: profile, region: sc.c.regionOr(region)}, nil
	}
	c, err := openProfile(ctx, rt, profile)
	if err != nil {
		return nil, err
	}
	return &lbScope{c: c, profile: profile, region: c.regionOr(region)}, nil
}

// profileOfAccount returns the AWS login that reaches the account id, when
// exactly one of the selected ones does: by its config and memo, else by
// its cached load balancers.
func profileOfAccount(ctx context.Context, rt *app.Runtime, account string) string {
	accounts, err := awsAccounts(rt)
	if err != nil {
		return ""
	}
	var hits []string
	for _, a := range accounts {
		if l, err := loginOf(ctx, rt, a.Profile); err == nil && l.Reaches(account) {
			hits = append(hits, a.Profile)
		}
	}
	if len(hits) == 1 {
		return hits[0]
	}
	if len(hits) > 1 || len(accounts) < 2 {
		return ""
	}
	db, err := rt.DB()
	if err != nil {
		return ""
	}
	for _, a := range accounts {
		rows, err := db.List(ctx, inventory.Query{Platform: platform.AWS, Profile: a.Profile, Type: platform.ResLoadBalancer})
		if err != nil {
			return ""
		}
		for _, r := range rows {
			if arn, ok := parseELBARN(r.ID); ok && arn.Account == account {
				hits = append(hits, a.Profile)
				break
			}
		}
	}
	if len(hits) != 1 {
		return ""
	}
	return hits[0]
}

// lbCandidate is a load balancer found for a command.
type lbCandidate struct {
	s  *lbScope
	lb platform.LoadBalancer
}

// resolveLB finds the load balancer ref names: a name, an ARN or a DNS
// name. For an ARN, the account it names is asked directly; with --region,
// the profile that holds the name (its inventory, else every profile asked
// in that region) and then its accounts.
// Otherwise the inventory says which accounts hold it (the stale load
// balancer sets are synced once when none does); each hit is checked live.
// When nothing is found that way, every selected account is asked live in
// its region (the region of a DNS name when it holds one), and an account
// that cannot be asked is a warning. Several matches are ambiguous.
func resolveLB(ctx context.Context, rt *app.Runtime, ref, region string) (*lbScope, *platform.LoadBalancer, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, nil, app.UsageErrf("the load balancer name, ARN or DNS name is empty")
	}
	if rt.Flags.Offline {
		return nil, nil, app.ErrOffline
	}
	find := func(s *lbScope) (*platform.LoadBalancer, error) {
		if looksLikeDNSName(ref) {
			return s.c.FindLoadBalancerByDNS(ctx, s.region, ref)
		}
		return s.c.FindLoadBalancer(ctx, s.region, ref)
	}
	if region != "" || isELBARN(ref, "loadbalancer") {
		if !isELBARN(ref, "loadbalancer") {
			// The profile that holds the name: its inventory says so, else
			// every profile is asked in that region.
			if _, err := rt.ProfileFinding(ctx, platform.AWS, "load balancer", ref, heldInProfile(rt, func(ctx context.Context, ac *client) (bool, error) {
				lb, err := find(&lbScope{c: ac, region: ac.regionOr(region)})
				return lb != nil, err
			}), platform.ResLoadBalancer); err != nil {
				return nil, nil, err
			}
		}
		s, err := openELBScope(ctx, rt, region, ref)
		if err != nil {
			return nil, nil, err
		}
		if !isELBARN(ref, "loadbalancer") && s.c.multi() {
			if err := s.findAccount(ctx, rt, region, "load balancer", ref, func(ctx context.Context, ac *client, region string) (bool, error) {
				lb, err := find(&lbScope{c: ac, profile: s.profile, region: region})
				return lb != nil, err
			}); err != nil {
				return nil, nil, err
			}
		}
		lb, err := find(s)
		if err != nil {
			return nil, nil, err
		}
		if lb == nil {
			return nil, nil, fmt.Errorf("%w: load balancer %q in %s", platform.ErrNotFound, ref, s.where())
		}
		return s, lb, nil
	}
	logins, err := awsAccounts(rt)
	if err != nil {
		return nil, nil, err
	}
	hits, err := lbInventoryHits(ctx, rt, logins, ref)
	if err != nil {
		return nil, nil, err
	}
	scopes, err := scopesOf(ctx, rt, logins)
	if err != nil {
		return nil, nil, err
	}
	var found []lbCandidate
	var failure error
	asked := map[string]bool{}
	ask := func(sc scope, region string) {
		s := &lbScope{c: sc.c, profile: sc.profile}
		if sc.err == nil {
			s.region = sc.c.regionOr(region)
		}
		key := sc.profile + "|" + sc.account + "|" + s.region
		if asked[key] {
			return
		}
		asked[key] = true
		lb, err := (*platform.LoadBalancer)(nil), sc.err
		if err == nil {
			lb, err = find(s)
		}
		if err == nil {
			if lb != nil {
				found = append(found, lbCandidate{s: s, lb: *lb})
			}
			return
		}
		rt.Infof("warning: looking up load balancer %q in %s: %v", ref, sc, err)
		if failure == nil {
			failure = fmt.Errorf("%s: %w", sc, err)
		}
	}
	for _, h := range hits {
		if i := hitScope(scopes, h.profile, h.account); i >= 0 {
			ask(scopes[i], h.region)
		}
	}
	if len(found) == 0 {
		for _, sc := range scopes {
			ask(sc, dnsRegion(ref))
		}
	}
	switch len(found) {
	case 1:
		return found[0].s, &found[0].lb, nil
	case 0:
		if failure != nil {
			return nil, nil, platform.Unanswered(fmt.Errorf("cannot tell where load balancer %q is: %w", ref, failure))
		}
		return nil, nil, fmt.Errorf("%w: load balancer %q in the selected AWS accounts (pass --region for a load balancer outside the profile's region)", platform.ErrNotFound, ref)
	}
	var names, profiles, accts, regions []string
	for _, f := range found {
		names = append(names, fmt.Sprintf("%s (%s)", f.s.where(), f.lb.ID))
		profiles = append(profiles, f.s.profile)
		accts = append(accts, f.s.c.ownerAccount(ctx))
		regions = append(regions, f.s.region)
	}
	hint := ambiguityHint(profiles, accts, regions, "the ARN")
	amb := &app.AmbiguousError{What: fmt.Sprintf("load balancer %q", ref), Candidates: names, Hint: hint}
	// The interactive flow asks which one.
	f, err := app.OneOf(rt, amb, found, func(f lbCandidate) string {
		return prompt.Cells(f.lb.Name, f.lb.Type, f.lb.Scheme, f.lb.State, f.lb.VPC, f.lb.DNSName, f.s.where())
	})
	if err != nil {
		return nil, nil, err
	}
	return f.s, &f.lb, nil
}

// lbInventoryHits returns the accounts and regions whose cached load
// balancers include ref by name, ARN or DNS name. When none does, the
// stale load balancer sets are synced once and the lookup is repeated.
func lbInventoryHits(ctx context.Context, rt *app.Runtime, accounts []config.AccountRef, ref string) ([]inventoryHit, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	lookup := func() ([]inventoryHit, error) {
		var out []inventoryHit
		for _, a := range accounts {
			rows, err := db.List(ctx, inventory.Query{Platform: platform.AWS, Profile: a.Profile, Type: platform.ResLoadBalancer})
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				var l loadBalancer
				_ = r.Decode(&l)
				if r.ID == ref || r.Name == ref || l.DNSName != "" && normalizeDNS(l.DNSName) == normalizeDNS(ref) {
					account := rowAccount(r)
					if keepAccount(ctx, rt, a.Profile, account) {
						out = append(out, inventoryHit{profile: a.Profile, account: account, region: l.Region})
					}
				}
			}
		}
		return out, nil
	}
	hits, err := lookup()
	if err != nil || len(hits) > 0 {
		return hits, err
	}
	var stale []config.AccountRef
	for _, a := range accounts {
		st, err := db.GetState(ctx, inventory.Set{Platform: a.Platform, Profile: a.Profile, Type: platform.ResLoadBalancer})
		if err != nil {
			return nil, err
		}
		if rt.Flags.Refresh || !st.Fresh(time.Now()) {
			stale = append(stale, a)
		}
	}
	if len(stale) == 0 {
		return nil, nil
	}
	rt.Infof("looking up load balancer %q: syncing the load balancers of %s...", ref, output.Count(len(stale), "account", "accounts"))
	for _, a := range stale {
		reps, err := rt.SyncAccount(ctx, a, []platform.ResourceType{platform.ResLoadBalancer})
		if err == nil {
			for _, r := range reps {
				if r.Err != nil {
					err = r.Err
					break
				}
			}
		}
		if err != nil {
			// The live lookup that follows asks the account again.
			rt.Infof("warning: sync %s: %v", a.Label(), err)
		}
	}
	return lookup()
}

// storeLB writes a load balancer to the inventory. The addresses the
// inventory holds for it (found through its network interfaces by a sync)
// are kept unless ips replaces them.
func storeLB(ctx context.Context, rt *app.Runtime, s *lbScope, lb platform.LoadBalancer, ips []string) {
	if lb.ID == "" || lb.ID == platform.Pending || !s.c.cacheable(ctx) {
		return
	}
	profile := s.profile
	db, err := rt.DB()
	if err != nil {
		return
	}
	set := inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResLoadBalancer}
	l := loadBalancer{ARN: lb.ID, Name: lb.Name, Type: lb.Type, Scheme: lb.Scheme, State: lb.State, DNSName: lb.DNSName, VpcID: lb.VPC,
		Region: lb.Region, Zones: lb.ZoneNames()}
	if rows, err := db.List(ctx, inventory.Query{Platform: platform.AWS, Profile: profile, Type: platform.ResLoadBalancer}); err == nil {
		for _, r := range rows {
			if r.ID == lb.ID {
				var old loadBalancer
				if r.Decode(&old) == nil {
					l.Private, l.Public, l.Interfaces = old.Private, old.Public, old.Interfaces
				}
			}
		}
	}
	for _, z := range lb.Zones {
		ips = append(ips, z.Addresses...)
	}
	if len(ips) > 0 {
		if lb.Scheme == "internal" {
			l.Private = appendNew(l.Private, ips...)
		} else {
			l.Public = appendNew(l.Public, ips...)
		}
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, set, s.c.stamp(ctx, []platform.Resource{l.resource()})[0], cfg.TTLFor(platform.ResLoadBalancer))
}

// dropLB removes a load balancer from the inventory.
func dropLB(ctx context.Context, rt *app.Runtime, profile, id string) {
	if db, err := rt.DB(); err == nil {
		_ = db.Delete(ctx, inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResLoadBalancer}, platform.ResLoadBalancer, id)
	}
}

// elbTagsFor are the tags of a new load balancer or target group:
// polyctl:managed=true, then defaults.aws.tags (which may override it).
func elbTagsFor(rt *app.Runtime, profile string) (map[string]string, error) {
	tags, err := keyPairTags(rt, profile)
	if err != nil {
		return nil, err
	}
	out := map[string]string{"polyctl:managed": "true"}
	for k, v := range tags {
		out[k] = v
	}
	return out, nil
}

// ---------------------------------------------------------- flag values

// LB types, schemes and IP address types the commands accept.
var (
	lbTypes          = []string{"network", "application"}
	lbSchemes        = []string{"internet-facing", "internal"}
	lbIPAddressTypes = []string{"ipv4", "dualstack"}
	elbProtocols     = []string{"TCP", "TLS", "UDP", "TCP_UDP", "HTTP", "HTTPS"}
	tgTargetTypes    = []string{"instance", "ip"}
	healthProtocols  = []string{"TCP", "HTTP", "HTTPS"}
)

// oneOf checks a flag value against the accepted ones (case-insensitive)
// and returns it in their spelling.
func oneOf(flag, v string, valid []string) (string, error) {
	for _, x := range valid {
		if strings.EqualFold(x, strings.TrimSpace(v)) {
			return x, nil
		}
	}
	return "", app.UsageErrf("--%s %q: expected one of %s", flag, v, strings.Join(valid, ", "))
}

// checkPort checks a --port value.
func checkPort(flag string, p int) error {
	if p < 1 || p > 65535 {
		return app.UsageErrf("--%s %d: expected a port between 1 and 65535", flag, p)
	}
	return nil
}

// checkSGIDs refuses empty security group ids.
func checkSGIDs(ids []string) error {
	for _, id := range ids {
		if !looksLikeGroupID(id) {
			return app.UsageErrf("--sg %q: expected a security group id (sg-...)", id)
		}
	}
	return nil
}

// checkSubnetIDs refuses values that are no subnet ids.
func checkSubnetIDs(ids []string) error {
	for _, id := range ids {
		if !strings.HasPrefix(id, "subnet-") || len(id) < 8 {
			return app.UsageErrf("--subnet %q: expected a subnet id (subnet-...)", id)
		}
	}
	return nil
}

// sameSet reports whether two lists hold the same values, in any order.
func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func joinOrNone(list []string) string { return orNone(strings.Join(list, ", ")) }

// ---------------------------------------------------------------- list

// lbRow is a load balancer of a list, live or from the inventory.
type lbRow struct {
	Name    string `json:"name" yaml:"name"`
	ARN     string `json:"arn" yaml:"arn"`
	Type    string `json:"type" yaml:"type"`
	Scheme  string `json:"scheme" yaml:"scheme"`
	State   string `json:"state" yaml:"state"`
	VPC     string `json:"vpc_id" yaml:"vpc_id"`
	DNSName string `json:"dns_name" yaml:"dns_name"`
	Region  string `json:"region" yaml:"region"`
	// Account is the AWS account of the load balancer, when known.
	Account string `json:"account_id,omitempty" yaml:"account_id,omitempty"`
}

// lbListGridOf is lbListGrid with the account of each load balancer when
// the login covers several accounts.
func lbListGridOf(v accountView, rows []lbRow) output.Grid {
	accounts := make([]string, len(rows))
	for i, r := range rows {
		accounts[i] = r.Account
	}
	return v.withAccounts(lbListGrid(rows), accounts)
}

func lbListGrid(rows []lbRow) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "SCHEME", "STATE", "REGION", "VPC", "DNS"}, Empty: "no load balancers",
		Context: []string{"REGION", "VPC"}, Optional: []string{"DNS"}}
	for _, r := range rows {
		g.Rows = append(g.Rows, []string{r.Name, r.Type, r.Scheme, r.State, r.Region, r.VPC, r.DNSName})
	}
	return g
}

func lbListCmd(rt *app.Runtime) *cobra.Command {
	var typ, name, region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the load balancers of a region",
		Long: help(docLoadBalancers,
			`List the Network and Application Load Balancers of your default region.`,
			regionListHelp("load balancers", "A region named with --region always asks"),
			`Filters:
  --type  network or application
  --name  an exact name, or a pattern with * and ?`),
		Example: `  polyctl aws elbv2 load-balancer list

  # the Network Load Balancers whose name starts with site-, as JSON
  polyctl aws elbv2 load-balancer list --type network --name 'site-*' -o json

  # another region, and every region
  polyctl aws elbv2 load-balancer list --region ap-east-1
  polyctl aws elbv2 load-balancer list --region all`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := checkListRegion(region); err != nil {
				return err
			}
			all := region == app.EveryRegion
			if typ != "" {
				var err error
				if typ, err = oneOf("type", typ, lbTypes); err != nil {
					return err
				}
			}
			if name != "" {
				if _, err := path.Match(name, ""); err != nil {
					return app.UsageErrf("--name %q: %v", name, err)
				}
			}
			wanted := func(r lbRow) bool {
				if name != "" {
					if ok, _ := path.Match(name, r.Name); !ok {
						return false
					}
				}
				return typ == "" || r.Type == typ
			}
			var rows []lbRow
			var view accountView
			var c *client
			profile, home := "", ""
			cached := false
			if region != "" && !all {
				if rt.Flags.Offline {
					return app.ErrOffline
				}
				s, err := openELBScope(ctx, rt, region, "")
				if err != nil {
					return err
				}
				c, profile = s.c, s.profile
				view = viewOf(ctx, rt, s.profile, s.region)
				// Every enabled account is asked in --region.
				if rows, err = sweepAccounts(ctx, s.c, func(ctx context.Context, ac *client) ([]lbRow, error) {
					lbs, err := ac.ListLoadBalancers(ctx, s.region)
					var out []lbRow
					for _, l := range lbs {
						r := lbRow{Name: l.Name, ARN: l.ID, Type: l.Type, Scheme: l.Scheme, State: l.State, VPC: l.VPC, DNSName: l.DNSName,
							Region: l.Region, Account: ac.ownerAccount(ctx)}
						if wanted(r) {
							out = append(out, r)
						}
					}
					return out, err
				}); err != nil {
					return err
				}
			} else {
				var err error
				if profile, err = rt.ProfileFor(platform.AWS); err != nil {
					return err
				}
				set := inventory.Set{Platform: platform.AWS, Profile: profile, Type: platform.ResLoadBalancer}
				invRows, fromInventory, err := rt.EnsureSet(ctx, set, func(ctx context.Context) ([]platform.Resource, error) {
					c, err := openLogin(ctx, rt)
					if err != nil {
						return nil, err
					}
					home = c.region
					return c.Sync(ctx, platform.ResLoadBalancer)
				})
				if err != nil {
					return err
				}
				if home == "" {
					home = profileRegion(rt, profile)
				}
				view = viewOf(ctx, rt, profile, home)
				var elsewhere []string
				for _, r := range invRows {
					var l loadBalancer
					if err := r.Decode(&l); err != nil {
						return fmt.Errorf("decode cached load balancer %s: %w", r.ID, err)
					}
					if l.Account == "" {
						l.Account = rowAccount(r)
					}
					row := lbRow{Name: l.Name, ARN: l.ARN, Type: l.Type, Scheme: l.Scheme, State: l.State, VPC: l.VpcID, DNSName: l.DNSName, Region: l.Region, Account: l.Account}
					if !view.keep(l.Account) || !wanted(row) {
						continue
					}
					if want := view.regionOf(l.Account, false); !all && want != "" && l.Region != "" && l.Region != want {
						elsewhere = append(elsewhere, l.Region)
						continue
					}
					rows = append(rows, row)
				}
				rt.NoteOtherRegions(platform.AWS, profile, "load balancer", "load balancers", elsewhere)
				cached = fromInventory
			}
			slices.SortFunc(rows, func(a, b lbRow) int { return strings.Compare(a.Name+"|"+a.ARN, b.Name+"|"+b.ARN) })
			at := listPlace(ctx, rt, c, profile, region, home, len(rows))
			if all {
				at.Region = ""
			}
			title := rt.ListTitle(output.CountOrNo(len(rows), "load balancer", "load balancers", "load balancers"), at, cached)
			if len(rows) == 0 {
				rows = []lbRow{}
			}
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := lbListGridOf(view, rows)
				if at.Region != "" {
					g.Said = append(g.Said, "REGION")
				}
				return g
			})
		}),
	}
	cmd.Flags().StringVar(&typ, "type", "", "only load balancers of this type: network|application")
	cmd.Flags().StringVar(&name, "name", "", "only load balancers of this name; * and ? make it a pattern")
	cmd.Flags().StringVar(&region, "region", "", listRegionsFlag)
	return cmd
}

// ----------------------------------------------------------------- get

// lbListenerView is a listener in the output of load-balancer get and
// listener list / get.
type lbListenerView struct {
	ARN           string   `json:"arn" yaml:"arn"`
	Port          int32    `json:"port" yaml:"port"`
	Protocol      string   `json:"protocol" yaml:"protocol"`
	DefaultAction string   `json:"default_action" yaml:"default_action"`
	TargetGroups  []string `json:"target_groups" yaml:"target_groups"`
	Certificates  []string `json:"certificates" yaml:"certificates"`
	LoadBalancer  string   `json:"load_balancer" yaml:"load_balancer"`
}

func listenerView(l platform.LBListener) lbListenerView {
	v := lbListenerView{ARN: l.ID, Port: l.Port, Protocol: l.Protocol, DefaultAction: l.DefaultAction, TargetGroups: []string{},
		Certificates: l.Certificates, LoadBalancer: arnName(l.LoadBalancer)}
	for _, tg := range l.TargetGroups {
		v.TargetGroups = append(v.TargetGroups, arnName(tg))
	}
	if v.Certificates == nil {
		v.Certificates = []string{}
	}
	return v
}

// tgView is a target group with its targets.
type tgView struct {
	platform.LBTargetGroup `yaml:",inline"`
	Profile                string              `json:"profile" yaml:"profile"`
	Targets                []platform.LBTarget `json:"targets" yaml:"targets"`
}

// lbDetail is the output of load-balancer get.
type lbDetail struct {
	platform.LoadBalancer `yaml:",inline"`
	Profile               string           `json:"profile" yaml:"profile"`
	DeletionProtection    bool             `json:"deletion_protection" yaml:"deletion_protection"`
	CrossZone             bool             `json:"cross_zone" yaml:"cross_zone"`
	Listeners             []lbListenerView `json:"listeners" yaml:"listeners"`
	TargetGroups          []tgView         `json:"target_groups" yaml:"target_groups"`
}

func targetRows(g *output.Grid, targets []platform.LBTarget) {
	if len(targets) == 0 {
		g.Rows = append(g.Rows, []string{"    (no targets)"})
		return
	}
	for _, t := range targets {
		state := t.State
		if t.Reason != "" {
			state += " (" + t.Reason + ")"
		}
		g.Rows = append(g.Rows, []string{"    " + platform.LBTargetSpec{ID: t.ID, Port: t.Port}.String(), t.Zone, state})
	}
}

func lbDetailGrid(d lbDetail) output.Grid {
	sgs := joinOrNone(d.SecurityGroups)
	if len(d.SecurityGroups) == 0 && d.Type == "network" {
		sgs = "none (created without security groups: none can be added)"
	}
	var zones []string
	for _, z := range d.Zones {
		zones = append(zones, z.Zone+" "+z.Subnet)
	}
	g := output.Grid{Rows: [][]string{
		{"NAME", d.Name, "TYPE", d.Type},
		{"SCHEME", d.Scheme, "STATE", d.State},
		{"PROFILE", d.Profile, "REGION", d.Region},
		{"VPC", d.VPC, "IP TYPE", d.IPAddressType},
		{"DNS", d.DNSName},
		{"ARN", d.ID},
		{"ZONES", joinOrNone(zones)},
		{"SECURITY GROUPS", sgs},
		{"DELETION PROTECTION", strconv.FormatBool(d.DeletionProtection), "CROSS ZONE", strconv.FormatBool(d.CrossZone)},
		{"LISTENERS"},
	}}
	if len(d.Listeners) == 0 {
		g.Rows = append(g.Rows, []string{"  (none)"})
	}
	for _, l := range d.Listeners {
		to := l.DefaultAction
		if len(l.TargetGroups) > 0 {
			to = strings.Join(l.TargetGroups, ", ")
		}
		g.Rows = append(g.Rows, []string{fmt.Sprintf("  %s:%d", strings.ToLower(l.Protocol), l.Port), "-> " + to})
	}
	g.Rows = append(g.Rows, []string{"TARGET GROUPS"})
	if len(d.TargetGroups) == 0 {
		g.Rows = append(g.Rows, []string{"  (none)"})
	}
	for _, tg := range d.TargetGroups {
		g.Rows = append(g.Rows, []string{"  " + tg.Name, fmt.Sprintf("%s/%d", strings.ToLower(tg.Protocol), tg.Port), tg.TargetType})
		targetRows(&g, tg.Targets)
	}
	return g
}

// targetGroupsOf returns the target groups of a load balancer with their
// targets.
func targetGroupsOf(ctx context.Context, s *lbScope, lbID string) ([]tgView, error) {
	tgs, err := s.c.ListTargetGroups(ctx, s.region, lbID)
	if err != nil {
		return nil, err
	}
	out := []tgView{}
	for _, tg := range tgs {
		targets, err := s.c.TargetHealth(ctx, s.region, tg.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, tgView{LBTargetGroup: tg, Profile: s.profile, Targets: targets})
	}
	return out, nil
}

func lbGetCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "get <name|arn|dns-name>",
		Short: "Show a load balancer with its listeners and targets",
		Long: help(docLoadBalancers,
			`Show a load balancer: its zones, security groups and attributes, its
listeners, and its target groups with the health of every target.`,
			lbArgHelp),
		Example: `  polyctl aws elbv2 load-balancer get site-w01-lb

  # by DNS name, as JSON
  polyctl aws elbv2 load-balancer get \
    site-w01-lb-0123456789abcdef.elb.ap-east-1.amazonaws.com -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := lbArg(ctx, rt, args, "<name|arn|dns-name>", region, "AWS load balancer", false, nil)
			if err != nil {
				return err
			}
			s, lb, err := resolveLB(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			storeLB(ctx, rt, s, *lb, nil)
			d := lbDetail{LoadBalancer: *lb, Profile: s.profile, Listeners: []lbListenerView{}}
			attrs, err := s.c.LoadBalancerAttributes(ctx, s.region, lb.ID)
			if err != nil {
				return err
			}
			d.DeletionProtection, d.CrossZone = attrs.DeletionProtection, attrs.CrossZone
			listeners, err := s.c.ListListeners(ctx, s.region, lb.ID)
			if err != nil {
				return err
			}
			for _, l := range listeners {
				d.Listeners = append(d.Listeners, listenerView(l))
			}
			if d.TargetGroups, err = targetGroupsOf(ctx, s, lb.ID); err != nil {
				return err
			}
			return rt.Render(d, func() output.Grid { return lbDetailGrid(d) })
		},
	}
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

// -------------------------------------------------------------- create

func lbCreateCmd(rt *app.Runtime) *cobra.Command {
	var typ, scheme, ipType, region string
	var subnets, sgs []string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a Network or Application Load Balancer",
		Long: help(docLoadBalancers,
			`Create the load balancer <name>. It is internet-facing, unless you pass
--scheme internal.`,
			`What it needs:
  --type    network or application
  --subnet  one subnet per availability zone (repeat the flag)
  --sg      security groups (optional; repeat the flag)`,
			`A Network Load Balancer created without security groups can never get
any. A name that a load balancer of the region already has is refused.`,
			`On a terminal:
  A missing name, type and subnets are asked for, and with the subnets
  the security groups.

In scripts:
  <name>, --type and --subnet are required (exit code 2 without them).`,
			`--wait waits until the load balancer is active, which takes a few
minutes. To put a Network Load Balancer in front of one instance, with
its target groups and listeners, use "load-balancer ensure".`),
		Example: `  # a Network Load Balancer in two zones; wait until it is active
  polyctl aws elbv2 load-balancer create site-lb --type network \
    --subnet subnet-0abc --subnet subnet-0def --sg sg-0123456789abcdef0 --wait

  # an internal Application Load Balancer; show the plan, create nothing
  polyctl aws elbv2 load-balancer create app-lb --type application \
    --scheme internal --subnet subnet-0abc --subnet subnet-0def --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := app.Arg(args, 0)
			if name != "" {
				if err := checkELBName("load balancer", name, true); err != nil {
					return err
				}
			}
			if typ == "" && !rt.Interactive() {
				return app.UsageErrf("--type is required (network or application)")
			}
			var err error
			if typ != "" {
				if typ, err = oneOf("type", typ, lbTypes); err != nil {
					return err
				}
			}
			if scheme, err = oneOf("scheme", scheme, lbSchemes); err != nil {
				return err
			}
			if ipType, err = oneOf("ip-address-type", ipType, lbIPAddressTypes); err != nil {
				return err
			}
			if len(subnets) == 0 && !rt.Interactive() {
				return app.UsageErrf("--subnet is required (one subnet per availability zone)")
			}
			if err := checkSubnetIDs(subnets); err != nil {
				return err
			}
			if err := checkSGIDs(sgs); err != nil {
				return err
			}
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			s, err := openELBScope(ctx, rt, region, "")
			if err != nil {
				return err
			}
			if err := s.newAccount(ctx, rt, region, "the new load balancer"); err != nil {
				return err
			}
			if err := askLBCreate(ctx, rt, s, &name, &typ, &subnets, &sgs, cmd.Flags().Changed("sg")); err != nil {
				return err
			}
			if lb, err := s.c.FindLoadBalancer(ctx, s.region, name); err != nil {
				return err
			} else if lb != nil {
				return fmt.Errorf("load balancer %q already exists in %s (%s): use `polyctl aws elbv2 load-balancer ensure` to reuse it", name, s.where(), lb.ID)
			}
			var tags map[string]string
			if !rt.DryRun() {
				if tags, err = elbTagsFor(rt, s.profile); err != nil {
					return err
				}
			}
			desc := fmt.Sprintf("%s %s, subnets %s, security groups %s", typ, scheme, strings.Join(subnets, ","), joinOrNone(sgs))
			var plan platform.Plan
			plan.Add(platform.Step{Resource: "load-balancer/" + name, Action: platform.Created, Desc: desc,
				Apply: func(ctx context.Context) (platform.Change, error) {
					lb, err := s.c.CreateLoadBalancer(ctx, platform.LoadBalancerSpec{Region: s.region, Name: name, Type: typ, Scheme: scheme,
						Subnets: subnets, IPAddressType: ipType, SecurityGroups: sgs, Tags: tags})
					if err != nil {
						return platform.Change{}, err
					}
					storeLB(ctx, rt, s, lb, nil)
					detail := fmt.Sprintf("%s %s, %s", typ, scheme, lb.DNSName)
					if wait {
						rt.Infof("waiting for load balancer %s to become active (up to %s)...", name, timeout)
						if lb, err = s.c.waitLoadBalancerActive(ctx, s.region, lb.ID, name, timeout); err != nil {
							return platform.Change{ID: lb.ID}, err
						}
						storeLB(ctx, rt, s, lb, nil)
						detail += ", active"
					}
					return platform.Change{ID: lb.ID, Detail: detail}, nil
				}})
			return rt.Ensure(ctx, "aws.elbv2.load-balancer.create", s.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&typ, "type", "", "type of the load balancer: network|application")
	cmd.Flags().StringVar(&scheme, "scheme", "internet-facing", "who reaches the load balancer: internet-facing|internal")
	cmd.Flags().StringArrayVar(&subnets, "subnet", nil, "subnet id, one per availability zone (repeatable)")
	app.FlagValue(cmd.Flags(), "subnet", "id")
	cmd.Flags().StringArrayVar(&sgs, "sg", nil, "security group id (repeatable)")
	app.FlagValue(cmd.Flags(), "sg", "id")
	cmd.Flags().StringVar(&ipType, "ip-address-type", "ipv4", "addresses of the load balancer: ipv4|dualstack")
	cmd.Flags().StringVar(&region, "region", "", "region of the load balancer, instead of your default region")
	app.AddWaitFlags(cmd, &wf, false, app.DefaultWaitTimeout)
	return cmd
}

// -------------------------------------------------------------- update

func lbUpdateCmd(rt *app.Runtime) *cobra.Command {
	var sgs, subnets []string
	var ipType, region string
	var deletionProtection, crossZone bool
	cmd := &cobra.Command{
		Use:   "update <name|arn>",
		Short: "Change the security groups, subnets or attributes of a load balancer",
		Long: help(docLoadBalancers,
			`Change a load balancer. Only what you pass changes, and a value that is
set already is reported unchanged.`,
			`What it changes:
  --sg                   replaces the security groups
  --subnet               replaces the subnets
  --ip-address-type      ipv4 or dualstack
  --deletion-protection  on, or off with --deletion-protection=false
  --cross-zone           on, or off with --cross-zone=false`,
			changeFlagHelp(`  Without one of these flags you choose what to change, then its new
  value.`),
			`A Network Load Balancer created without security groups can never get
any, and --sg cannot remove every group. dualstack needs subnets with
an IPv6 block.`,
			lbArgHelp),
		Example: `  # switch deletion protection on
  polyctl aws elbv2 load-balancer update site-w01-lb --deletion-protection

  # cross-zone load balancing off, and another security group
  polyctl aws elbv2 load-balancer update site-w01-lb --cross-zone=false \
    --sg sg-0123456789abcdef0`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			fl := cmd.Flags()
			changed := map[string]bool{}
			for _, f := range []string{"sg", "subnet", "ip-address-type", "deletion-protection", "cross-zone"} {
				changed[f] = fl.Changed(f)
			}
			nothing := !changed["sg"] && !changed["subnet"] && !changed["ip-address-type"] && !changed["deletion-protection"] && !changed["cross-zone"]
			if nothing && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --sg, --subnet, --ip-address-type, --deletion-protection or --cross-zone")
			}
			args, err := lbArg(ctx, rt, args, "<name|arn>", region, "AWS load balancer", false, nil)
			if err != nil {
				return err
			}
			if fl.Changed("sg") {
				if err := checkSGIDs(sgs); err != nil {
					return err
				}
			}
			if fl.Changed("subnet") {
				if err := checkSubnetIDs(subnets); err != nil {
					return err
				}
			}
			if fl.Changed("ip-address-type") {
				var err error
				if ipType, err = oneOf("ip-address-type", ipType, lbIPAddressTypes); err != nil {
					return err
				}
			}
			s, lb, err := resolveLB(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			if nothing {
				// The interactive flow: what to change, then its value.
				u := lbUpdateAnswers{sgs: &sgs, subnets: &subnets, ipType: &ipType, deletionProtection: &deletionProtection, crossZone: &crossZone}
				key, err := askLBUpdate(ctx, rt, s, lb, u)
				if err != nil {
					return err
				}
				changed[key] = true
			}
			if changed["sg"] && len(lb.SecurityGroups) == 0 && lb.Type == "network" {
				return fmt.Errorf("load balancer %s is a Network Load Balancer created without security groups: AWS cannot add any to it (InvalidConfigurationRequest); delete it and create it again with --sg", lb.Name)
			}
			res := "load-balancer/" + lb.Name
			var plan platform.Plan
			if changed["sg"] {
				if sameSet(sgs, lb.SecurityGroups) {
					plan.Add(platform.Step{Resource: res + "/security-groups", Desc: strings.Join(lb.SecurityGroups, ",")})
				} else {
					plan.Add(platform.Step{Resource: res + "/security-groups", Action: platform.Updated, ID: lb.ID,
						Desc: joinOrNone(lb.SecurityGroups) + " -> " + strings.Join(sgs, ","),
						Apply: func(ctx context.Context) (platform.Change, error) {
							return platform.Change{}, s.c.SetLoadBalancerSecurityGroups(ctx, s.region, lb.ID, sgs)
						}})
				}
			}
			if changed["subnet"] {
				if sameSet(subnets, lb.Subnets()) {
					plan.Add(platform.Step{Resource: res + "/subnets", Desc: strings.Join(lb.Subnets(), ",")})
				} else {
					plan.Add(platform.Step{Resource: res + "/subnets", Action: platform.Updated, ID: lb.ID,
						Desc: joinOrNone(lb.Subnets()) + " -> " + strings.Join(subnets, ","),
						Apply: func(ctx context.Context) (platform.Change, error) {
							return platform.Change{}, s.c.SetLoadBalancerSubnets(ctx, s.region, lb.ID, subnets)
						}})
				}
			}
			if changed["ip-address-type"] {
				if ipType == lb.IPAddressType {
					plan.Add(platform.Step{Resource: res + "/ip-address-type", Desc: ipType})
				} else {
					plan.Add(platform.Step{Resource: res + "/ip-address-type", Action: platform.Updated, ID: lb.ID, Desc: lb.IPAddressType + " -> " + ipType,
						Apply: func(ctx context.Context) (platform.Change, error) {
							return platform.Change{}, s.c.SetLoadBalancerIPAddressType(ctx, s.region, lb.ID, ipType)
						}})
				}
			}
			if changed["deletion-protection"] || changed["cross-zone"] {
				attrs, err := s.c.LoadBalancerAttributes(ctx, s.region, lb.ID)
				if err != nil {
					return err
				}
				attr := func(key string, have, want bool, set func(*platform.LoadBalancerAttributeChange, *bool)) {
					if have == want {
						plan.Add(platform.Step{Resource: res + "/" + key, Desc: strconv.FormatBool(want)})
						return
					}
					plan.Add(platform.Step{Resource: res + "/" + key, Action: platform.Updated, ID: lb.ID, Desc: fmt.Sprintf("%t -> %t", have, want),
						Apply: func(ctx context.Context) (platform.Change, error) {
							var ch platform.LoadBalancerAttributeChange
							v := want
							set(&ch, &v)
							return platform.Change{}, s.c.ModifyLoadBalancerAttributes(ctx, s.region, lb.ID, ch)
						}})
				}
				if changed["deletion-protection"] {
					attr("deletion-protection", attrs.DeletionProtection, deletionProtection, func(c *platform.LoadBalancerAttributeChange, v *bool) { c.DeletionProtection = v })
				}
				if changed["cross-zone"] {
					attr("cross-zone", attrs.CrossZone, crossZone, func(c *platform.LoadBalancerAttributeChange, v *bool) { c.CrossZone = v })
				}
			}
			err = rt.Ensure(ctx, "aws.elbv2.load-balancer.update", s.target(), &plan)
			if err == nil && !rt.DryRun() {
				if again, ferr := s.c.FindLoadBalancer(ctx, s.region, lb.ID); ferr == nil && again != nil {
					storeLB(ctx, rt, s, *again, nil)
				}
			}
			return err
		},
	}
	cmd.Flags().StringArrayVar(&sgs, "sg", nil, "security group id (repeatable); the list replaces the current one")
	app.FlagValue(cmd.Flags(), "sg", "id")
	cmd.Flags().StringArrayVar(&subnets, "subnet", nil, "subnet id (repeatable); the list replaces the current one")
	app.FlagValue(cmd.Flags(), "subnet", "id")
	cmd.Flags().StringVar(&ipType, "ip-address-type", "", "addresses of the load balancer: ipv4|dualstack")
	cmd.Flags().BoolVar(&deletionProtection, "deletion-protection", false, "switch deletion protection on; --deletion-protection=false switches it off")
	cmd.Flags().BoolVar(&crossZone, "cross-zone", false, "switch cross-zone load balancing on; --cross-zone=false switches it off")
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

// -------------------------------------------------------------- delete

func lbDeleteCmd(rt *app.Runtime) *cobra.Command {
	var region string
	var cascade bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "delete <name|arn>",
		Short: "Delete a load balancer and its listeners",
		Long: help(docLoadBalancers,
			`Delete a load balancer. Its listeners are deleted with it; its target
groups stay, unless you pass --cascade.`,
			`--cascade deletes the target groups after the load balancer. A group
that another load balancer still uses is kept, with a warning.`,
			lbArgHelp,
			confirmHelp(`  The load balancer is shown with its listeners and target groups,
  and you confirm the deletion.`),
			`A load balancer with deletion protection is not deleted: switch the
protection off first, with "update --deletion-protection=false".
--wait waits until the load balancer is gone.`),
		Example: `  polyctl aws elbv2 load-balancer delete site-w01-lb

  # in a script: no question, and the target groups too
  polyctl aws elbv2 load-balancer delete site-w01-lb --cascade --yes

  # show what would be deleted, and delete nothing
  polyctl aws elbv2 load-balancer delete site-w01-lb --cascade --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if args, err = lbArg(ctx, rt, args, "<name|arn>", region, "AWS load balancer", false, nil); err != nil {
				return err
			}
			s, lb, err := resolveLB(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			listeners, err := s.c.ListListeners(ctx, s.region, lb.ID)
			if err != nil {
				return err
			}
			tgs, err := s.c.ListTargetGroups(ctx, s.region, lb.ID)
			if err != nil {
				return err
			}
			var tgNames []string
			for _, tg := range tgs {
				tgNames = append(tgNames, tg.Name)
			}
			rt.Infof("load balancer %s%s", lb.Name, rt.Via(s.target()))
			rt.Infof("  type           %s %s", lb.Type, lb.Scheme)
			rt.Infof("  dns            %s", lb.DNSName)
			rt.Infof("  listeners      %d (deleted with it)", len(listeners))
			if cascade {
				rt.Infof("  target groups  %s (deleted too: --cascade)", joinOrNone(tgNames))
			} else {
				rt.Infof("  target groups  %s (kept; --cascade deletes them)", joinOrNone(tgNames))
			}
			change := platform.Change{Resource: "load-balancer/" + lb.Name, Action: platform.Deleted, ID: lb.ID}
			changes := []platform.Change{change}
			if cascade {
				for _, tg := range tgs {
					changes = append(changes, cascadeTGChange(tg, lb.ID))
				}
			}
			if done, err := rt.WouldWrite(s.target(), changes...); done || err != nil {
				return err
			}
			what := fmt.Sprintf("Delete load balancer %s", lb.Name)
			if n := len(changes) - 1; cascade && n > 0 {
				for _, c := range changes[1:] {
					if c.Action == platform.Skipped {
						n--
					}
				}
				if n > 0 {
					what += fmt.Sprintf(" and its %s", output.Count(n, "target group", "target groups"))
				}
			}
			ok, err := rt.Confirm(ctx, what+"?", false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("load balancer %s was not deleted", lb.Name)
			}
			rep := platform.Report{Target: s.target()}
			if err := s.c.DeleteLoadBalancer(ctx, s.region, lb.ID); err != nil {
				if platform.HasErrorCode(err, errOperationNotAllowed) {
					err = fmt.Errorf("load balancer %s has deletion protection: turn it off with `polyctl aws elbv2 load-balancer update %s --deletion-protection=false` and delete it again: %w", lb.Name, lb.Name, err)
				}
				rep.Changes = append(rep.Changes, platform.Change{Resource: change.Resource, Action: platform.Failed, ID: lb.ID, Detail: err.Error()})
				_ = rt.RenderReport(rep)
				return err
			}
			dropLB(ctx, rt, s.profile, lb.ID)
			if wait {
				rt.Infof("waiting for load balancer %s to be deleted (up to %s)...", lb.Name, timeout)
				if err := s.c.waitLoadBalancerGone(ctx, s.region, lb.ID, lb.Name, timeout); err != nil {
					rep.Changes = append(rep.Changes, platform.Change{Resource: change.Resource, Action: platform.Failed, ID: lb.ID, Detail: err.Error()})
					_ = rt.RenderReport(rep)
					return err
				}
			}
			rep.Changes = append(rep.Changes, change)
			var failed error
			if cascade {
				for _, tg := range tgs {
					if ch := cascadeTGChange(tg, lb.ID); ch.Action == platform.Skipped {
						rt.Infof("warning: target group %s was kept: %s", tg.Name, ch.Detail)
						rep.Changes = append(rep.Changes, ch)
						continue
					}
					ch := deleteTGAfterLB(ctx, rt, s, tg)
					if ch.Action == platform.Failed && failed == nil {
						failed = fmt.Errorf("target group %s was not deleted: %s", tg.Name, ch.Detail)
					}
					rep.Changes = append(rep.Changes, ch)
				}
			}
			if err := rt.RenderReport(rep); err != nil {
				return err
			}
			return failed
		},
	}
	cmd.Flags().BoolVar(&cascade, "cascade", false, "also delete the target groups of the load balancer")
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	app.AddWaitFlags(cmd, &wf, false, app.DefaultWaitTimeout)
	return cmd
}

// cascadeTGChange is what delete --cascade does to a target group of the
// load balancer lbID: deleted, or skipped at once when the listeners or
// rules of another load balancer forward to it too (AWS would refuse it as
// in use for as long as they do, so retrying is pointless).
func cascadeTGChange(tg platform.LBTargetGroup, lbID string) platform.Change {
	ch := platform.Change{Resource: "target-group/" + tg.Name, Action: platform.Deleted, ID: tg.ID}
	var others []string
	for _, arn := range tg.LoadBalancers {
		if arn != lbID {
			others = append(others, arnName(arn))
		}
	}
	if len(others) > 0 {
		ch.Action, ch.Detail = platform.Skipped, "still in use by load balancer "+strings.Join(others, ", ")
	}
	return ch
}

// deleteTGAfterLB deletes a target group of a load balancer that was just
// deleted, retrying while AWS still reports it in use (every 5 seconds, a
// minute at most). One still in use then (another load balancer forwards
// to it) is skipped with a warning.
func deleteTGAfterLB(ctx context.Context, rt *app.Runtime, s *lbScope, tg platform.LBTargetGroup) platform.Change {
	ch := platform.Change{Resource: "target-group/" + tg.Name, Action: platform.Deleted, ID: tg.ID}
	err := platform.Retry(ctx, platform.RetryPolicy{Codes: []string{errResourceInUse}, Initial: tgInUseRetry, Max: tgInUseRetry, Multiplier: 1,
		Timeout: tgInUseTimeout, Clock: elbClock}, func(ctx context.Context) error {
		return s.c.DeleteTargetGroup(ctx, s.region, tg.ID)
	})
	switch {
	case err == nil:
		return ch
	case platform.HasErrorCode(err, errResourceInUse):
		rt.Infof("warning: target group %s is still in use (by another load balancer's listener or rule) and was kept", tg.Name)
		ch.Action, ch.Detail = platform.Skipped, "still in use by another listener or rule"
		return ch
	}
	rt.Infof("warning: target group %s was not deleted: %v", tg.Name, err)
	ch.Action, ch.Detail = platform.Failed, err.Error()
	return ch
}

// newLBAccount moves s to the account something new is created in
// (newAccount), keeping --region (region; "" is the region of the
// account).
func (s *lbScope) newAccount(ctx context.Context, rt *app.Runtime, region, what string) error {
	ac, err := newAccount(ctx, rt, s.c, what)
	if err != nil {
		return err
	}
	s.c, s.region = ac, ac.regionOr(region)
	return nil
}

// findAccount moves s to the enabled account that holds what named ref,
// which exists tells (findAccount), each account asked in region (else its
// own region).
func (s *lbScope) findAccount(ctx context.Context, rt *app.Runtime, region, what, ref string, exists func(ctx context.Context, ac *client, region string) (bool, error)) error {
	ac, err := findAccount(ctx, rt, s.c, what, ref, func(ctx context.Context, ac *client) (bool, error) {
		return exists(ctx, ac, ac.regionOr(region))
	})
	if err != nil {
		return err
	}
	s.c, s.region = ac, ac.regionOr(region)
	return nil
}
