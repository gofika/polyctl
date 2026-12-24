package aws

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// certProtocols are the listener protocols that need a certificate.
var certProtocols = []string{"TLS", "HTTPS"}

func needsCert(protocol string) bool {
	for _, p := range certProtocols {
		if p == protocol {
			return true
		}
	}
	return false
}

// listenerRef is a parsed <listener-arn|lb:port>.
type listenerRef struct {
	arn  string
	lb   string
	port int32
}

// parseListenerRef parses a listener ARN, or <lb>:<port> where lb is a
// load balancer name, ARN or DNS name.
func parseListenerRef(ref string) (listenerRef, error) {
	ref = strings.TrimSpace(ref)
	if isELBARN(ref, "listener") {
		return listenerRef{arn: ref}, nil
	}
	i := strings.LastIndex(ref, ":")
	if i <= 0 || i == len(ref)-1 {
		return listenerRef{}, app.UsageErrf("listener %q: expected a listener ARN or <load-balancer>:<port> (site-lb:80)", ref)
	}
	p, err := strconv.Atoi(ref[i+1:])
	if err != nil || p < 1 || p > 65535 {
		return listenerRef{}, app.UsageErrf("listener %q: %q is not a port (expected <load-balancer>:<port>)", ref, ref[i+1:])
	}
	return listenerRef{lb: ref[:i], port: int32(p)}, nil
}

// resolveListener finds the listener ref names, with the scope it is in.
func resolveListener(ctx context.Context, rt *app.Runtime, ref, region string) (*lbScope, *platform.LBListener, error) {
	lr, err := parseListenerRef(ref)
	if err != nil {
		return nil, nil, err
	}
	if lr.arn != "" {
		s, err := openELBScope(ctx, rt, region, lr.arn)
		if err != nil {
			return nil, nil, err
		}
		l, err := s.c.FindListener(ctx, s.region, lr.arn)
		if err != nil {
			return nil, nil, err
		}
		if l == nil {
			return nil, nil, fmt.Errorf("%w: listener %s in %s", platform.ErrNotFound, lr.arn, s.where())
		}
		return s, l, nil
	}
	s, lb, err := resolveLB(ctx, rt, lr.lb, region)
	if err != nil {
		return nil, nil, err
	}
	listeners, err := s.c.ListListeners(ctx, s.region, lb.ID)
	if err != nil {
		return nil, nil, err
	}
	for i := range listeners {
		if listeners[i].Port == lr.port {
			return s, &listeners[i], nil
		}
	}
	return nil, nil, fmt.Errorf("%w: load balancer %s has no listener on port %d", platform.ErrNotFound, lb.Name, lr.port)
}

// listenerName names a listener in reports: listener/<lb>:<port>.
func listenerName(l platform.LBListener) string {
	return fmt.Sprintf("listener/%s:%d", arnName(l.LoadBalancer), l.Port)
}

func listenerListGrid(ls []lbListenerView) output.Grid {
	g := output.Grid{Headers: []string{"PORT", "PROTOCOL", "FORWARDS TO", "ARN"}, Empty: "no listeners"}
	for _, l := range ls {
		to := l.DefaultAction
		if len(l.TargetGroups) > 0 {
			to = strings.Join(l.TargetGroups, ", ")
		}
		g.Rows = append(g.Rows, []string{strconv.Itoa(int(l.Port)), l.Protocol, to, l.ARN})
	}
	return g
}

func listenerDetailGrid(l lbListenerView) output.Grid {
	to := l.DefaultAction
	if len(l.TargetGroups) > 0 {
		to = l.DefaultAction + " " + strings.Join(l.TargetGroups, ", ")
	}
	return output.Grid{Rows: [][]string{
		{"LOAD BALANCER", l.LoadBalancer},
		{"PORT", strconv.Itoa(int(l.Port)), "PROTOCOL", l.Protocol},
		{"DEFAULT ACTION", to},
		{"CERTIFICATES", joinOrNone(l.Certificates)},
		{"ARN", l.ARN},
	}}
}

func listenerListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list <lb>",
		Short: "List the listeners of a load balancer",
		Long: help(docTargetGroups,
			`List the listeners of a load balancer by port, with their protocol and
the target groups they forward to.`,
			lbArgHelp),
		Example: `  polyctl aws elbv2 listener list site-w01-lb

  # as JSON
  polyctl aws elbv2 listener list site-w01-lb -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := lbArg(ctx, rt, args, "<lb>", region, "AWS load balancer", false, nil)
			if err != nil {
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
			views := []lbListenerView{}
			for _, l := range listeners {
				views = append(views, listenerView(l))
			}
			title := rt.ListTitle(output.CountOrNo(len(views), "listener", "listeners", "listeners")+" on "+lb.Name, s.target(), false)
			return rt.RenderTitled(title, views, func() output.Grid { return listenerListGrid(views) })
		},
	}
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

func listenerGetCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "get <listener-arn|lb:port>",
		Short: "Show one listener",
		Long: help(docTargetGroups,
			`Show a listener: its port, protocol and certificates, and what it
forwards to.`,
			listenerArgHelp),
		Example: `  polyctl aws elbv2 listener get site-w01-lb:443

  # as JSON
  polyctl aws elbv2 listener get site-w01-lb:443 -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := listenerArg(cmd.Context(), rt, args, region, nil)
			if err != nil {
				return err
			}
			_, l, err := resolveListener(cmd.Context(), rt, args[0], region)
			if err != nil {
				return err
			}
			v := listenerView(*l)
			return rt.Render(v, func() output.Grid { return listenerDetailGrid(v) })
		},
	}
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

func listenerCreateCmd(rt *app.Runtime) *cobra.Command {
	var protocol, tgRef, cert, region string
	var port int
	cmd := &cobra.Command{
		Use:   "create <lb>",
		Short: "Create a listener that forwards to a target group",
		Long: help(docTargetGroups,
			`Create a listener on a port of a load balancer. It forwards the traffic
of that port to one target group.`,
			`What it needs:
  --protocol      `+elbProtocolsHelp+`
  --port          the port the load balancer listens on
  --target-group  the name or the ARN of the target group to forward to
  --cert          the ARN of an ACM certificate, for TLS and HTTPS only`,
			`On a terminal:
  What is missing is asked for: the load balancer, the protocol, the
  port, the target group and the certificate. Instead of a target
  group of the list, you can have a new one created.

In scripts:
  <lb>, --protocol, --port and --target-group are required, and --cert
  for TLS and HTTPS (exit code 2 without them).`,
			lbRefHelp+`
A port that has a listener already is refused: use "listener update".`),
		Example: `  # forward TCP port 30001 to a target group
  polyctl aws elbv2 listener create site-w01-lb --protocol TCP --port 30001 \
    --target-group db-30001-target

  # an HTTPS listener with its certificate
  polyctl aws elbv2 listener create app-lb --protocol HTTPS --port 443 \
    --target-group app-80-target --cert "$CERT_ARN"`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			interactive := rt.Interactive()
			if protocol == "" && !interactive {
				return app.UsageErrf("--protocol is required (%s)", strings.Join(elbProtocols, ", "))
			}
			var err error
			if protocol != "" {
				if protocol, err = oneOf("protocol", protocol, elbProtocols); err != nil {
					return err
				}
			}
			// newTG is the target group the interactive flow creates first.
			var newTG *newTGSpec
			portGiven := cmd.Flags().Changed("port")
			if !portGiven && !interactive {
				return app.UsageErrf("--port is required")
			}
			if portGiven {
				if err := checkPort("port", port); err != nil {
					return err
				}
			}
			if tgRef == "" && !interactive {
				return app.UsageErrf("--target-group is required")
			}
			if protocol != "" {
				switch {
				case needsCert(protocol) && cert == "" && !interactive:
					return app.UsageErrf("a %s listener needs a certificate: pass --cert <acm-certificate-arn>", protocol)
				case !needsCert(protocol) && cert != "":
					return app.UsageErrf("--cert applies to TLS and HTTPS listeners only, not %s", protocol)
				}
			}
			if cert != "" {
				if err := checkListenerCert(cert); err != nil {
					return err
				}
			}
			// The interactive flow picks a missing load balancer among the
			// active ones: a listener needs one to be created on.
			if args, err = lbArg(ctx, rt, args, "<lb>", region, "active AWS load balancer", true, activeLB); err != nil {
				return err
			}
			s, lb, err := resolveLB(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			if protocol == "" {
				if protocol, err = chooseOne(rt, "Protocol of the listener", "--protocol", listenerProtocols(lb.Type), listenerProtocols(lb.Type)[0]); err != nil {
					return err
				}
			}
			if !needsCert(protocol) && cert != "" {
				return app.UsageErrf("--cert applies to TLS and HTTPS listeners only, not %s", protocol)
			}
			if !portGiven || tgRef == "" || (needsCert(protocol) && cert == "") {
				used, err := s.c.ListListeners(ctx, s.region, lb.ID)
				if err != nil {
					return err
				}
				if !portGiven {
					def := ""
					switch protocol {
					case "HTTP":
						def = "80"
					case "HTTPS", "TLS":
						def = "443"
					}
					if port, err = askListenerPort(rt, used, def); err != nil {
						return err
					}
				}
				if tgRef == "" {
					create := func() (string, error) {
						spec, err := askNewTG(ctx, rt, s, protocol, port)
						if err != nil {
							return "", err
						}
						newTG = &spec
						return newTGValue, nil
					}
					if tgRef, err = pickTGOrCreate(ctx, rt, s, "--target-group", "target group of "+lb.VPC+" that fits a "+lb.Type+" load balancer", true, tgFits(*lb), create); err != nil {
						return err
					}
				}
				if needsCert(protocol) && cert == "" {
					if cert, err = pickCert(ctx, rt, s); err != nil {
						return err
					}
				}
			}
			tg := &platform.LBTargetGroup{}
			if newTG != nil {
				tg.Name = newTG.name
			} else {
				if a, ok := parseELBARN(tgRef); ok && a.Region != s.region {
					return app.UsageErrf("target group %s is in %s, the load balancer in %s", tgRef, a.Region, s.region)
				}
				if tg, err = resolveTG(ctx, s, tgRef); err != nil {
					return err
				}
			}
			listeners, err := s.c.ListListeners(ctx, s.region, lb.ID)
			if err != nil {
				return err
			}
			for _, l := range listeners {
				if l.Port == int32(port) {
					return fmt.Errorf("load balancer %s already has a listener on port %d (%s): use `polyctl aws elbv2 listener update %s:%d`", lb.Name, port, listenerSummary(l), lb.ID, port)
				}
			}
			var plan platform.Plan
			if newTG != nil {
				// The target group the interactive flow asked for goes
				// first; the listener forwards to it.
				var tags map[string]string
				if !rt.DryRun() {
					if tags, err = elbTagsFor(rt, s.profile); err != nil {
						return err
					}
				}
				spec := *newTG
				plan.Add(platform.Step{Resource: "target-group/" + spec.name, Action: platform.Created,
					Desc: fmt.Sprintf("%s/%d instance %s", strings.ToLower(spec.protocol), spec.port, lb.VPC),
					Apply: func(ctx context.Context) (platform.Change, error) {
						g, err := s.c.CreateTargetGroup(ctx, platform.TargetGroupSpec{Region: s.region, Name: spec.name, Protocol: spec.protocol, Port: int32(spec.port),
							VPC: lb.VPC, TargetType: "instance", Tags: tags})
						if err != nil {
							return platform.Change{}, err
						}
						tg.ID = g.ID
						return platform.Change{ID: g.ID}, nil
					}})
			}
			plan.Add(platform.Step{Resource: fmt.Sprintf("listener/%s:%d", lb.Name, port), Action: platform.Created,
				Desc: fmt.Sprintf("%s:%d -> %s", strings.ToLower(protocol), port, tg.Name),
				Apply: func(ctx context.Context) (platform.Change, error) {
					l, err := s.c.CreateListener(ctx, platform.ListenerCreateSpec{Region: s.region, LoadBalancer: lb.ID, Protocol: protocol, Port: int32(port),
						TargetGroup: tg.ID, Certificate: cert})
					if err != nil {
						return platform.Change{}, err
					}
					return platform.Change{ID: l.ID}, nil
				}})
			return rt.Ensure(ctx, "aws.elbv2.listener.create", s.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&protocol, "protocol", "", "protocol of the listener: "+elbProtocolValues)
	cmd.Flags().IntVar(&port, "port", 0, "port the load balancer listens on")
	cmd.Flags().StringVar(&tgRef, "target-group", "", "target group to forward to, <name|arn>")
	cmd.Flags().StringVar(&cert, "cert", "", "ARN of the ACM certificate of a TLS or HTTPS listener")
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

// checkListenerCert checks the form of --cert.
func checkListenerCert(cert string) error {
	if !strings.HasPrefix(cert, "arn:") {
		return app.UsageErrf("--cert %q: expected the ARN of an ACM certificate", cert)
	}
	return nil
}

func listenerUpdateCmd(rt *app.Runtime) *cobra.Command {
	var protocol, tgRef, cert, region string
	cmd := &cobra.Command{
		Use:   "update <listener-arn|lb:port>",
		Short: "Change the target group, protocol or certificate of a listener",
		Long: help(docTargetGroups,
			`Change what a listener forwards to, its protocol or its certificate. It is
changed in place: it is never deleted and created again.`,
			`What it changes:
  --target-group  the target group to forward to, by name or ARN
  --protocol      `+elbProtocolsHelp+`
  --cert          the ARN of the ACM certificate that replaces the default
                  one of a TLS or HTTPS listener`,
			changeFlagHelp(`  Without one of these flags you choose the target group to forward
  to.`),
			`A listener without a certificate cannot become TLS or HTTPS: delete it
and create it again with --cert.`,
			listenerArgHelp),
		Example: `  # forward port 80 to another target group
  polyctl aws elbv2 listener update site-w01-lb:80 \
    --target-group site-w01-80-target

  # another certificate
  polyctl aws elbv2 listener update site-w01-lb:443 --cert "$CERT_ARN"

  # show the change and make none
  polyctl aws elbv2 listener update site-w01-lb:80 --protocol TCP_UDP --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			nothing := protocol == "" && tgRef == "" && cert == ""
			if nothing && !rt.Interactive() {
				return app.UsageErrf("nothing to update: pass --target-group, --protocol or --cert")
			}
			if cert != "" {
				if err := checkListenerCert(cert); err != nil {
					return err
				}
			}
			args, err := listenerArg(ctx, rt, args, region, nil)
			if err != nil {
				return err
			}
			if protocol != "" {
				if protocol, err = oneOf("protocol", protocol, elbProtocols); err != nil {
					return err
				}
			}
			if _, err := parseListenerRef(args[0]); err != nil {
				return err
			}
			s, l, err := resolveListener(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			if nothing {
				// The interactive flow: the target group to forward to,
				// from those that fit the load balancer (the current one
				// left out).
				lb, err := s.c.FindLoadBalancer(ctx, s.region, l.LoadBalancer)
				if err != nil {
					return err
				}
				if lb == nil {
					return fmt.Errorf("%w: load balancer %s of %s", platform.ErrNotFound, l.LoadBalancer, listenerName(*l))
				}
				fits := tgFits(*lb)
				if tgRef, err = pickTG(ctx, rt, s, "--target-group", "other target group that fits "+lb.Name, false, func(g platform.LBTargetGroup) bool {
					return fits(g) && !l.ForwardsTo(g.ID)
				}); err != nil {
					return err
				}
			}
			if protocol != "" && needsCert(protocol) && len(l.Certificates) == 0 {
				return app.UsageErrf("a %s listener needs a certificate, and %s has none: delete it and create it again with --cert", protocol, listenerName(*l))
			}
			if cert != "" {
				if p := cmp.Or(protocol, l.Protocol); !needsCert(p) {
					return app.UsageErrf("--cert applies to TLS and HTTPS listeners only, not %s", p)
				}
				if a, ok := parseACMARN(cert); ok && a.Region != s.region {
					return app.UsageErrf("--cert %s is in %s; a listener in %s takes a certificate of its own region", cert, a.Region, s.region)
				}
				if len(l.Certificates) == 0 {
					return app.UsageErrf("%s has no certificate to replace: delete it and create it again with --cert", listenerName(*l))
				}
			}
			var tg *platform.LBTargetGroup
			if tgRef != "" {
				if tg, err = resolveTG(ctx, s, tgRef); err != nil {
					return err
				}
			}
			var ch platform.ListenerChange
			var from, to []string
			if protocol != "" && protocol != l.Protocol {
				ch.Protocol = protocol
				from, to = append(from, "protocol "+l.Protocol), append(to, "protocol "+protocol)
			}
			if tg != nil && !l.ForwardsTo(tg.ID) {
				ch.TargetGroup = tg.ID
				from, to = append(from, listenerSummary(*l)), append(to, "forward to "+tg.Name)
			}
			if cert != "" && !slices.Contains(l.Certificates, cert) {
				ch.Certificate = cert
				from, to = append(from, "certificate "+strings.Join(l.Certificates, " ")), append(to, "certificate "+cert)
			}
			var plan platform.Plan
			if ch == (platform.ListenerChange{}) {
				plan.Add(platform.Step{Resource: listenerName(*l), ID: l.ID, Desc: listenerSummary(*l)})
			} else {
				plan.Add(platform.Step{Resource: listenerName(*l), Action: platform.Updated, ID: l.ID, Desc: strings.Join(from, ", ") + " -> " + strings.Join(to, ", "),
					Apply: func(ctx context.Context) (platform.Change, error) {
						_, err := s.c.ModifyListener(ctx, s.region, l.ID, ch)
						return platform.Change{}, err
					}})
			}
			return rt.Ensure(ctx, "aws.elbv2.listener.update", s.target(), &plan)
		},
	}
	cmd.Flags().StringVar(&tgRef, "target-group", "", "target group to forward to, <name|arn>")
	cmd.Flags().StringVar(&protocol, "protocol", "", "new protocol of the listener: "+elbProtocolValues)
	cmd.Flags().StringVar(&cert, "cert", "", "ARN of the ACM certificate that replaces the default one of the listener")
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}

func listenerDeleteCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "delete <listener-arn|lb:port>",
		Short: "Delete a listener",
		Long: help(docTargetGroups,
			`Delete a listener of a load balancer. The target group it forwards to
stays.`,
			listenerArgHelp,
			confirmHelp(`  The listener is shown, and you confirm the deletion.`)),
		Example: `  polyctl aws elbv2 listener delete site-w01-lb:443

  # in a script: no question
  polyctl aws elbv2 listener delete site-w01-lb:443 --yes`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			args, err := listenerArg(ctx, rt, args, region, nil)
			if err != nil {
				return err
			}
			s, l, err := resolveListener(ctx, rt, args[0], region)
			if err != nil {
				return err
			}
			rt.Infof("listener %s%s: %s", listenerName(*l), rt.Via(s.target()), listenerSummary(*l))
			change := platform.Change{Resource: listenerName(*l), Action: platform.Deleted, ID: l.ID, Detail: listenerSummary(*l)}
			if done, err := rt.WouldWrite(s.target(), change); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Delete %s?", listenerName(*l)), false)
			if err != nil {
				return err
			}
			if !ok {
				return platform.Declinedf("%s was not deleted", listenerName(*l))
			}
			if err := s.c.DeleteListener(ctx, s.region, l.ID); err != nil {
				if !elbNotFound(err) {
					return err
				}
				change.Action, change.Detail = platform.Unchanged, "already deleted"
			}
			return rt.RenderReport(platform.Report{Target: s.target(), Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().StringVar(&region, "region", "", lbRegionFlag)
	return cmd
}
