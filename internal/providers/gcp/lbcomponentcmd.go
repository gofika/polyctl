package gcp

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The components of load balancers on their own: backend services,
// forwarding rules and health checks (regional or global) and instance
// groups (zonal), for troubleshooting and clean-up. They are read live:
// list reads the profile's project; get and delete search every selected
// GCP account for the name.

// ---------------------------------------------------------------- listing

// component is one component found by name: its scope (region "" for a
// global one; zone for an instance group) and the object read.
type component struct {
	kind   lbKind
	name   string
	region string
	zone   string
	obj    any
}

func (c component) where() string {
	if c.kind == kindInstanceGroup {
		return "zone " + c.zone
	}
	return (certScope{region: c.region}).label()
}

// listComponents lists every component of kind in every scope of the
// project, and the scopes that could not be read.
func (c *client) listComponents(ctx context.Context, kind lbKind) ([]component, []string, error) {
	var out []component
	var unreachable []string
	p, cs := c.project, c.compute
	var err error
	switch kind {
	case kindBackendService:
		unreachable, err = aggregatedPages(ctx, cs.BackendServices.AggregatedList(p), func(l *compute.BackendServiceAggregatedList) (string, []string) {
			u := l.Unreachables
			for scope, s := range l.Items {
				if s.Warning != nil {
					u = append(u, warnedUnreachable(scope, s.Warning.Code)...)
				}
				for _, v := range s.BackendServices {
					out = append(out, component{kind: kind, name: v.Name, region: lastSegment(v.Region), obj: v})
				}
			}
			return l.NextPageToken, u
		})
	case kindHealthCheck:
		unreachable, err = aggregatedPages(ctx, cs.HealthChecks.AggregatedList(p), func(l *compute.HealthChecksAggregatedList) (string, []string) {
			u := l.Unreachables
			for scope, s := range l.Items {
				if s.Warning != nil {
					u = append(u, warnedUnreachable(scope, s.Warning.Code)...)
				}
				for _, v := range s.HealthChecks {
					out = append(out, component{kind: kind, name: v.Name, region: lastSegment(v.Region), obj: v})
				}
			}
			return l.NextPageToken, u
		})
	case kindRule:
		seen := map[string]bool{}
		unreachable, err = aggregatedPages(ctx, cs.ForwardingRules.AggregatedList(p), func(l *compute.ForwardingRuleAggregatedList) (string, []string) {
			u := l.Unreachables
			for scope, s := range l.Items {
				if s.Warning != nil {
					u = append(u, warnedUnreachable(scope, s.Warning.Code)...)
				}
				for _, v := range s.ForwardingRules {
					k := v.SelfLink
					if k == "" {
						k = v.Region + "/" + v.Name
					}
					if !seen[k] {
						seen[k] = true
						out = append(out, component{kind: kind, name: v.Name, region: lastSegment(v.Region), obj: v})
					}
				}
			}
			return l.NextPageToken, u
		})
	case kindInstanceGroup:
		unreachable, err = aggregatedPages(ctx, cs.InstanceGroups.AggregatedList(p), func(l *compute.InstanceGroupAggregatedList) (string, []string) {
			u := l.Unreachables
			for scope, s := range l.Items {
				if s.Warning != nil {
					u = append(u, warnedUnreachable(scope, s.Warning.Code)...)
				}
				for _, v := range s.InstanceGroups {
					out = append(out, component{kind: kind, name: v.Name, zone: lastSegment(v.Zone), obj: v})
				}
			}
			return l.NextPageToken, u
		})
	default:
		return nil, nil, fmt.Errorf("cannot list %s", kind)
	}
	if err != nil {
		return nil, nil, computeErr(err)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.name != b.name {
			return a.name < b.name
		}
		return a.region+a.zone < b.region+b.zone
	})
	sort.Strings(unreachable)
	return out, unreachable, nil
}

// componentQuery is the scope given on the command line: region / global
// (all: neither), or a zone for instance groups.
type componentQuery struct {
	region string
	all    bool
	zone   string
}

func (q componentQuery) fits(x component) bool {
	if x.kind == kindInstanceGroup {
		return q.zone == "" || x.zone == q.zone
	}
	return q.all || x.region == q.region
}

// located is a component found in one account.
type located struct {
	component
	profile string
	c       *client
}

// componentsOf lists the components of kind in every enabled project of
// every selected GCP account (in the project of --project) that fit q
// (those named name, when it is given), and the scopes searched.
func componentsOf(ctx context.Context, rt *app.Runtime, kind lbKind, name string, q componentQuery) ([]located, []string, error) {
	if rt.Flags.Offline {
		return nil, nil, fmt.Errorf("%w: %ss are read live", app.ErrOffline, kind)
	}
	if rt.Flags.Profile != "" {
		if _, err := gcpProfile(rt); err != nil {
			return nil, nil, err
		}
	}
	scopes, err := gcpScopes(ctx, rt)
	if err != nil {
		return nil, nil, err
	}
	var hits []located
	var searched []string
	m := misses{rt: rt, scopes: len(scopes)}
	for _, sc := range scopes {
		searched = append(searched, sc.String())
		c, err := openScope(ctx, rt, sc)
		if err != nil {
			if err := m.add(sc, err); err != nil {
				return nil, nil, err
			}
			continue
		}
		list, unreachable, err := c.listComponents(ctx, kind)
		if err != nil {
			if !c.pinned && isAPIDisabled(err) {
				c.noteOff(c.project, err)
				continue
			}
			if err := m.add(sc, err); err != nil {
				return nil, nil, fmt.Errorf("%w (%s)", err, sc)
			}
			continue
		}
		if len(unreachable) > 0 {
			rt.Infof("warning: %s: unreachable scopes: %s", sc, strings.Join(unreachable, ", "))
		}
		for _, x := range list {
			if (name == "" || x.name == name) && q.fits(x) {
				hits = append(hits, located{component: x, profile: sc.profile, c: c})
			}
		}
	}
	flushScopes(scopes)
	if len(hits) == 0 && m.first != nil {
		if name == "" {
			return nil, nil, fmt.Errorf("cannot list every %s: %w", kind, m.first)
		}
		return nil, nil, fmt.Errorf("cannot tell where %s %q is: %w", kind, name, m.first)
	}
	return hits, searched, nil
}

// locateComponent finds a component by name in every enabled project of
// every selected GCP account.
// Several matches, a regional and a global one of the same name included,
// are a pick in the interactive flow and ambiguous (exit code 5) otherwise;
// none is exit code 4.
func locateComponent(ctx context.Context, rt *app.Runtime, kind lbKind, name string, q componentQuery) (*located, error) {
	hits, searched, err := componentsOf(ctx, rt, kind, name, q)
	if err != nil {
		return nil, err
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("%w: %s %q in %s", platform.ErrNotFound, kind, name, strings.Join(searched, "; "))
	case 1:
		return &hits[0], nil
	}
	cands := make([]cand, 0, len(hits))
	for _, h := range hits {
		cands = append(cands, cand{profile: h.profile, project: h.c.project, where: h.where()})
	}
	locFlag := regionFlags
	if kind == kindInstanceGroup {
		locFlag = "--zone <z>"
	}
	h, err := app.OneOf(rt, ambiguous(string(kind), name, cands, locFlag, ""), hits, func(h located) string {
		return prompt.Cells(h.name, h.where(), "project "+h.c.project, "gcp/"+h.profile)
	})
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// componentArg finds the component of get and delete: <name> through
// locateComponent, or, without it in the interactive flow, a pick of the
// components of kind of the selected accounts that fit the scope flags
// (labelled like the rows of list; none is nothing to do).
func componentArg(ctx context.Context, rt *app.Runtime, spec componentSpec, args []string, q componentQuery) (*located, error) {
	if len(args) > 0 {
		return locateComponent(ctx, rt, spec.kind, args[0], q)
	}
	if !rt.Interactive() {
		return nil, app.UsageErrf("<name> is required")
	}
	hits, _, err := componentsOf(ctx, rt, spec.kind, "", q)
	if err != nil {
		return nil, err
	}
	h, err := app.PickOf(rt, app.Choice{Title: strings.ToUpper(string(spec.kind)[:1]) + string(spec.kind)[1:], Arg: "<name>", What: string(spec.kind)}, hits,
		func(h located) string {
			_, row := spec.row(h.component)
			return prompt.Cells(append(row, "gcp/"+h.profile)...)
		})
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// ---------------------------------------------------------------- commands

// componentSpec describes the commands of one kind of component.
type componentSpec struct {
	kind lbKind
	use  string
	// noun and plural are what the help calls the component ("backend
	// service", "backend services"); about is the sentence that says what
	// it is, and sample the name the examples use.
	noun   string
	plural string
	about  string
	sample string
	// zonal components take --zone instead of --region / --global.
	zonal bool
	// usedBy names what a delete in use waits for ("the URL map or proxy").
	usedBy string
	// rows renders the list; detail renders get.
	// optional names the headers that may be blank on every row.
	headers  []string
	optional []string
	row      func(component) (any, []string)
	detail   func(ctx context.Context, l *located) (any, output.Grid)
}

// a is the noun with its article: "a backend service", "an instance
// group".
func (s componentSpec) a() string {
	if strings.ContainsRune("aeiou", rune(s.noun[0])) {
		return "an " + s.noun
	}
	return "a " + s.noun
}

// scope is how the examples name one scope: a region, or a zone.
func (s componentSpec) scope() string {
	if s.zonal {
		return "--zone us-central1-a"
	}
	return "--region us-central1"
}

// scopeHelp is the sentence of list about the flags that narrow it.
func (s componentSpec) scopeHelp() string {
	if s.zonal {
		return "--zone lists one zone instead of all of them."
	}
	return "--region or --global lists one scope instead of all of them."
}

// argHelp says what the <name> of get and delete takes.
func (s componentSpec) argHelp() string {
	which := "--region or --global says which one when several scopes"
	if s.zonal {
		which = "--zone says which one when several zones"
	}
	return app.HelpFill("<name> is the name of the " + s.noun + "; " + which +
		" have that name. On a terminal, leave it out to choose the " + s.noun + " from a list.")
}

// example is the two examples of get and delete: the plain form, then
// the form the comment describes, with the flags it takes.
func (s componentSpec) example(verb, comment, flags string) string {
	line := "  polyctl gcp compute " + s.use + " " + verb + " " + s.sample
	return line + "\n\n  # " + comment + "\n" + line + " " + flags
}

func newComponentCmd(rt *app.Runtime, spec componentSpec) *cobra.Command {
	cmd := &cobra.Command{
		Use:   spec.use,
		Short: "Inspect and delete the " + spec.plural + " of load balancers",
		Long: help(docComponents,
			app.HelpFill("Inspect and delete "+spec.plural+", for troubleshooting and clean-up. "+spec.about),
			`"load-balancer get" shows every part of a load balancer in its chain, and
"load-balancer delete" removes them in the right order.`),
	}
	cmd.AddCommand(componentListCmd(rt, spec), componentGetCmd(rt, spec), componentDeleteCmd(rt, spec))
	return cmd
}

// queryFlags registers the scope flags of a kind and returns the reader of
// the query.
func queryFlags(cmd *cobra.Command, spec componentSpec, list bool) func() (componentQuery, error) {
	if spec.zonal {
		var zone string
		usage := "zone of the " + spec.noun
		if list {
			usage = "only the " + spec.plural + " of this zone"
		}
		cmd.Flags().StringVar(&zone, "zone", "", usage)
		return func() (componentQuery, error) { return componentQuery{zone: strings.TrimSpace(zone), all: true}, nil }
	}
	var sf scopeFlags
	if list {
		sf.registerList(cmd, spec.plural)
	} else {
		sf.register(cmd, spec.noun)
	}
	return func() (componentQuery, error) {
		region, all, err := sf.resolve(false)
		return componentQuery{region: region, all: all}, err
	}
}

func componentListCmd(rt *app.Runtime, spec componentSpec) *cobra.Command {
	var query func() (componentQuery, error)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the " + spec.plural + " of the enabled projects",
		Long: help(docComponents,
			app.HelpFill("List the "+spec.plural+" of every enabled project. "+readLiveHelp),
			spec.scopeHelp()),
		Example: "  polyctl gcp compute " + spec.use + " list\n\n" +
			"  # one scope, as JSON\n" +
			"  polyctl gcp compute " + spec.use + " list " + spec.scope() + " -o json",
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.GCP, func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			q, err := query()
			if err != nil {
				return err
			}
			c, profile, err := openGCP(ctx, rt)
			if err != nil {
				return err
			}
			// Every enabled project (--project: that one alone); the
			// project is the second column and a field of each row.
			type projectRows struct {
				project     string
				unreachable []string
				values      []any
				cells       [][]string
			}
			perProject, err := sweepProjects(ctx, c, func(ctx context.Context, c *client) ([]projectRows, error) {
				list, unreachable, err := c.listComponents(ctx, spec.kind)
				if err != nil {
					return nil, c.placed(err)
				}
				own := projectRows{project: c.project, unreachable: unreachable}
				for _, x := range list {
					if !q.fits(x) {
						continue
					}
					v, row := spec.row(x)
					own.values = append(own.values, withProject(v, c.project))
					own.cells = append(own.cells, append([]string{row[0], c.project}, row[1:]...))
				}
				return []projectRows{own}, nil
			})
			if err != nil {
				return err
			}
			values := []any{}
			var cells [][]string
			for _, p := range perProject {
				if len(p.unreachable) > 0 {
					rt.Infof("warning: %s: unreachable scopes: %s", c.inProject(p.project).at(""), strings.Join(p.unreachable, ", "))
				}
				values = append(values, p.values...)
				cells = append(cells, p.cells...)
			}
			title, said := c.listTitle(ctx, output.CountOrNo(len(values), spec.noun, spec.plural, spec.plural), profile)
			headers := append([]string{spec.headers[0], headerProject}, spec.headers[1:]...)
			return rt.RenderTitled(title, values, func() output.Grid {
				return output.Grid{Headers: headers, Rows: cells, Empty: "no " + spec.plural,
					Context: []string{headerProject, headerRegion, headerZone, headerNetwork}, Said: said, Optional: spec.optional}
			})
		}),
	}
	query = queryFlags(cmd, spec, true)
	return cmd
}

// deleteHelp is the first paragraph of the help of delete: what it
// deletes, and what stops it.
func deleteHelp(spec componentSpec) string {
	if spec.usedBy == "" {
		return app.HelpFill("Delete " + spec.a() + ". An IP address that is not static goes with it; a static address stays reserved.")
	}
	return app.HelpFill("Delete " + spec.a() + ". One that " + spec.usedBy + " still uses is refused: delete that first, or run \"load-balancer delete\", which removes a whole load balancer in the right order.")
}

func componentGetCmd(rt *app.Runtime, spec componentSpec) *cobra.Command {
	var query func() (componentQuery, error)
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Show one " + spec.noun,
		Long: help(docComponents,
			app.HelpFill("Show one "+spec.noun+". "+spec.about+" "+readLiveHelp),
			spec.argHelp()),
		Example: spec.example("get", "the one of that name in one scope, as JSON", spec.scope()+" -o json"),
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			q, err := query()
			if err != nil {
				return err
			}
			l, err := componentArg(ctx, rt, spec, args, q)
			if err != nil {
				return err
			}
			v, g := spec.detail(ctx, l)
			g.Rows = append(g.Rows, []string{"project", l.c.project})
			return rt.Render(withProject(v, l.c.project), func() output.Grid { return g })
		},
	}
	query = queryFlags(cmd, spec, false)
	return cmd
}

func componentDeleteCmd(rt *app.Runtime, spec componentSpec) *cobra.Command {
	var query func() (componentQuery, error)
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete " + spec.a(),
		Long: help(docComponents,
			deleteHelp(spec),
			spec.argHelp(),
			confirmHelp(indented("The "+spec.noun+" is shown, and you confirm the deletion."))),
		Example: spec.example("delete", "in a script: no question", "--yes"),
		Args:    app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			q, err := query()
			if err != nil {
				return err
			}
			if timeout <= 0 {
				return app.UsageErrf("--timeout must be a positive duration, got %s", timeout)
			}
			l, err := componentArg(ctx, rt, spec, args, q)
			if err != nil {
				return err
			}
			res := string(spec.kind) + "/" + l.name
			rt.Infof("%s (%s)%s", res, l.where(), rt.Via(l.c.at("")))
			if _, g := spec.detail(ctx, l); len(g.Rows) > 0 {
				for _, r := range g.Rows {
					rt.Infof("  %s", strings.Join(r, "  "))
				}
			}
			target := platform.Target{Platform: platform.GCP, Profile: l.profile, Project: l.c.project, Region: l.region, Zone: l.zone}
			change := platform.Change{Resource: res, Action: platform.Deleted, Detail: l.where()}
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete %s %s (%s)?", spec.kind, l.name, l.where()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; %s %s was not deleted", platform.ErrNothingToDo, spec.kind, l.name)
			}
			if spec.kind == kindInstanceGroup {
				err = l.c.deleteInstanceGroup(ctx, l.zone, l.name, timeout)
			} else {
				err = (certScope{c: l.c, region: l.region, timeout: timeout}).deleteComponent(ctx, spec.kind, l.name)
			}
			if err != nil {
				if isReason(err, reasonInUse) {
					by := inUseByRef(err)
					return fmt.Errorf("%s is used by %s: delete %s first", res, by, by)
				}
				return err
			}
			if spec.kind == kindRule {
				if db, derr := rt.DB(); derr == nil {
					_ = db.Delete(ctx, inventorySetLB(l.profile), platform.ResLoadBalancer, l.c.ruleOf(l.obj.(*compute.ForwardingRule)).inventoryID())
				}
			}
			rt.Infof("deleted %s%s", res, rt.Via(target))
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	query = queryFlags(cmd, spec, false)
	cmd.Flags().DurationVar(&timeout, "timeout", app.DefaultWaitTimeout, "upper bound of the wait for the deletion, as a duration such as 90s or 10m")
	return cmd
}

// ---------------------------------------------------------------- kinds

func newBackendServiceCmd(rt *app.Runtime) *cobra.Command {
	return newComponentCmd(rt, componentSpec{kind: kindBackendService, use: "backend-service", noun: "backend service", plural: "backend services",
		about:   "A backend service says which instance groups a load balancer sends traffic to, and which health check judges them.",
		sample:  "bs-web-1",
		usedBy:  "a URL map, a target proxy or a forwarding rule",
		headers: []string{"NAME", headerRegion, "PROTOCOL", "SCHEME", "PORT-NAME", "HEALTH-CHECKS", "BACKENDS"}, optional: []string{"PORT-NAME", "HEALTH-CHECKS", "BACKENDS"},
		row: func(x component) (any, []string) {
			v := backendViewOf(x.obj.(*compute.BackendService))
			var groups []string
			for _, b := range v.Backends {
				groups = append(groups, b.Group)
			}
			return v, []string{v.Name, regionCell(v.Region), v.Protocol, v.Scheme, dash(v.PortName), dash(strings.Join(v.HealthChecks, ",")), dash(strings.Join(groups, ","))}
		},
		detail: func(ctx context.Context, l *located) (any, output.Grid) {
			bs := l.obj.(*compute.BackendService)
			v := backendViewOf(bs)
			v.withHealth(ctx, l.c, bs)
			kv := []string{"name", v.Name, "scope", v.Scope, "region", dash(v.Region), "protocol", v.Protocol, "scheme", v.Scheme,
				"port_name", dash(v.PortName), "health_checks", dash(strings.Join(v.HealthChecks, ",")), "health", v.Health}
			for _, b := range v.Backends {
				kv = append(kv, "backend "+b.Group, dash(strings.Join(b.Health, ",")))
			}
			return v, output.KV(kv...)
		},
	})
}

func newForwardingRuleCmd(rt *app.Runtime) *cobra.Command {
	return newComponentCmd(rt, componentSpec{kind: kindRule, use: "forwarding-rule", noun: "forwarding rule", plural: "forwarding rules",
		about:   "A forwarding rule is the front end of a load balancer: its IP address and port.",
		sample:  "fr-web-1",
		headers: []string{"NAME", headerRegion, "IP", "PORT", "PROTOCOL", "SCHEME", "TARGET"}, optional: []string{"TARGET"},
		row: func(x component) (any, []string) {
			v := ruleRowOf(x.obj.(*compute.ForwardingRule))
			target := v.Target
			if target == "" {
				target = v.Backend
			}
			return v, []string{v.Name, regionCell(v.Region), v.IPAddress, v.Port, v.IPProtocol, v.Scheme, dash(target)}
		},
		detail: func(_ context.Context, l *located) (any, output.Grid) {
			v := ruleRowOf(l.obj.(*compute.ForwardingRule))
			return v, output.KV("name", v.Name, "scope", v.Scope, "region", dash(v.Region), "ip_address", v.IPAddress, "port", v.Port,
				"ip_protocol", v.IPProtocol, "scheme", v.Scheme, "target", dash(v.Target), "backend_service", dash(v.Backend),
				"network", dash(v.Network), "network_tier", dash(v.NetworkTier), "load_balancer", dash(v.LoadBalancer))
		},
	})
}

func newHealthCheckCmd(rt *app.Runtime) *cobra.Command {
	return newComponentCmd(rt, componentSpec{kind: kindHealthCheck, use: "health-check", noun: "health check", plural: "health checks",
		about:   "A health check probes the instances behind a backend service, to tell which ones may get traffic.",
		sample:  "check-80",
		usedBy:  "a backend service",
		headers: []string{"NAME", headerRegion, "TYPE", "PORT", "INTERVAL", "TIMEOUT"}, optional: []string{"PORT"},
		row: func(x component) (any, []string) {
			v := healthCheckRowOf(x.obj.(*compute.HealthCheck))
			return v, []string{v.Name, regionCell(v.Region), v.Type, dash(v.Port), strconv.FormatInt(v.Interval, 10) + "s", strconv.FormatInt(v.Timeout, 10) + "s"}
		},
		detail: func(_ context.Context, l *located) (any, output.Grid) {
			v := healthCheckRowOf(l.obj.(*compute.HealthCheck))
			return v, output.KV("name", v.Name, "scope", v.Scope, "region", dash(v.Region), "type", v.Type, "port", dash(v.Port),
				"check_interval_sec", strconv.FormatInt(v.Interval, 10), "timeout_sec", strconv.FormatInt(v.Timeout, 10),
				"healthy_threshold", strconv.FormatInt(v.Healthy, 10), "unhealthy_threshold", strconv.FormatInt(v.Unhealty, 10))
		},
	})
}

func newInstanceGroupCmd(rt *app.Runtime) *cobra.Command {
	return newComponentCmd(rt, componentSpec{kind: kindInstanceGroup, use: "instance-group", noun: "instance group", plural: "instance groups", zonal: true,
		about:   "An unmanaged instance group holds the instances of one zone that a backend service sends traffic to.",
		sample:  "ig-web-1",
		usedBy:  "a backend service",
		headers: []string{"NAME", headerZone, "SIZE", "NAMED-PORTS", headerNetwork}, optional: []string{"NAMED-PORTS"},
		row: func(x component) (any, []string) {
			v := groupRowOf(x.obj.(*compute.InstanceGroup))
			return v, []string{v.Name, v.Zone, strconv.FormatInt(v.Size, 10), dash(strings.Join(v.NamedPorts, ",")), dash(v.Network)}
		},
		detail: func(ctx context.Context, l *located) (any, output.Grid) {
			d := groupDetailOf(ctx, l.c, l.obj.(*compute.InstanceGroup))
			var members []string
			for _, m := range d.Members {
				members = append(members, m.Instance+" ("+dash(m.Status)+")")
			}
			return d, output.KV("name", d.Name, "zone", d.Zone, "size", strconv.FormatInt(d.Size, 10), "named_ports", dash(strings.Join(d.NamedPorts, ",")),
				"network", dash(d.Network), "members", dash(strings.Join(members, ", ")))
		},
	})
}

// withProject returns the row v (a struct) with its Project field set.
func withProject(v any, project string) any {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Struct {
		return v
	}
	cp := reflect.New(rv.Type()).Elem()
	cp.Set(rv)
	if f := cp.FieldByName("Project"); f.IsValid() && f.Kind() == reflect.String && f.CanSet() {
		f.SetString(project)
	}
	return cp.Interface()
}
