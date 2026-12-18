package gcp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The stack types of a network interface, besides stackIPv4Only.
const (
	stackIPv4IPv6 = "IPV4_IPV6"
	stackIPv6Only = "IPV6_ONLY"
)

// extEphemeral is the --external-ip of an ephemeral external IPv4.
const extEphemeral = "ephemeral"

// natType is the type of the access config of an external IPv4.
const natType = "ONE_TO_ONE_NAT"

func computeNICCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "nic",
		Short: "Change the network interfaces of an instance in place",
		Long: help(docNIC,
			`Change the network interfaces of an instance in place, running or
stopped: their external IPv4 and their stack type. instance get shows
them.`),
	}
	cmd.AddCommand(nicUpdateCmd(rt))
	return cmd
}

// nicOptions are the flags of instance nic update.
type nicOptions struct {
	zone, external, stack string
	noExternal, release   bool
	timeout               time.Duration
}

// changes reports whether a flag asks for a change.
func (o *nicOptions) changes() bool { return o.noExternal || o.external != "" || o.stack != "" }

func nicUpdateCmd(rt *app.Runtime) *cobra.Command {
	o := &nicOptions{}
	cmd := &cobra.Command{
		Use:   "update <instance> [<nic>]",
		Short: "Change the external IPv4 and the stack type of a network interface",
		Long: help(docNIC,
			`Change a network interface of an instance in place, running or stopped:
remove its external IPv4 or give it another one, and switch it between
IPv4 only and dual-stack (IPv4 and IPv6).`,
			`<instance> is the name or the numeric id of the instance; polyctl finds
its account, project and zone itself. <nic> names the interface (nic0,
nic1), and may be left out when there is one.`,
			`What it changes:
  - The stack type first, then the external IPv4; what is in place
    already is unchanged.
  - A static address the change unassigns stays reserved, and an external
    IPv4 one is billed: --release-ips deletes them.`,
			`On a terminal:
  Leave <instance> or <nic> out to choose from a list. Without a flag, you
  choose what to change, then the new value: the reserved addresses of
  the region are listed. You confirm the change.`,
			`In scripts:
  A change flag and --yes are required (exit code 2). Several interfaces
  without <nic> are exit code 5.`),
		Example: `  polyctl gcp compute instance nic update lua-vpn nic1 --no-external-ip

  # IPv4 only, and the static addresses that are unassigned deleted
  polyctl gcp compute instance nic update lua-vpn nic1 \
    --stack-type ipv4-only --release-ips --yes

  # a reserved address as the external IPv4
  polyctl gcp compute instance nic update web-1 --external-ip web-ip`,
		Args: app.RangeArgsOrInteractive(rt, 1, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("external-ip") && strings.TrimSpace(o.external) == "" {
				return app.UsageErrf("--external-ip takes the name or the IP of a reserved address, or ephemeral")
			}
			return runNICUpdate(cmd.Context(), rt, o, args)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.noExternal, "no-external-ip", false, "remove the external IPv4 of the interface")
	f.StringVar(&o.external, "external-ip", "", "the external IPv4: a reserved address of the region (name or IP), or ephemeral")
	f.StringVar(&o.stack, "stack-type", "", "ipv4-only, or ipv4-ipv6 (dual-stack, on a dual-stack subnetwork)")
	f.BoolVar(&o.release, "release-ips", false, "delete the static addresses the change unassigns")
	f.StringVar(&o.zone, "zone", "", instanceZoneFlag)
	f.DurationVar(&o.timeout, "timeout", app.DefaultWaitTimeout, stepTimeoutFlag)
	return cmd
}

// stackTypeFlag turns a --stack-type into a stack type of the API.
func stackTypeFlag(v string) (string, error) {
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(v)), "_", "-") {
	case "ipv4-only":
		return stackIPv4Only, nil
	case "ipv4-ipv6":
		return stackIPv4IPv6, nil
	}
	return "", app.UsageErrf("--stack-type takes ipv4-only or ipv4-ipv6, got %q", v)
}

func runNICUpdate(ctx context.Context, rt *app.Runtime, o *nicOptions, args []string) error {
	if o.noExternal && o.external != "" {
		return app.UsageErrf("--no-external-ip and --external-ip contradict each other: pass one of them")
	}
	if o.stack != "" {
		s, err := stackTypeFlag(o.stack)
		if err != nil {
			return err
		}
		o.stack = s
	}
	if o.timeout <= 0 {
		return app.UsageErrf("--timeout must be a positive duration, got %s", o.timeout)
	}
	if !o.changes() && !rt.Interactive() {
		return app.UsageErrf("nothing to change: pass --no-external-ip, --external-ip <name|ip|ephemeral> or --stack-type ipv4-only|ipv4-ipv6")
	}
	args, err := instanceArg(ctx, rt, args, o.zone, "GCP instance", nil)
	if err != nil {
		return err
	}
	l, err := resolveInstance(ctx, rt, args[0], o.zone, false)
	if err != nil {
		return err
	}
	u := &nicUpdate{rt: rt, o: o, l: l}
	if err := u.pick(app.Arg(args, 1)); err != nil {
		return err
	}
	if u.addrs, err = l.c.listAddresses(ctx, l.region()); err != nil {
		return err
	}
	if !o.changes() {
		if err := u.ask(); err != nil {
			return err
		}
	}
	if err := u.build(ctx); err != nil {
		return err
	}
	return u.run(ctx)
}

// nicUpdate is a change of a network interface being planned and run.
type nicUpdate struct {
	rt *app.Runtime
	o  *nicOptions
	l  *locatedInstance
	// ni is the interface, name its name and index its position.
	ni    *compute.NetworkInterface
	name  string
	index int
	// addrs are the static addresses of the region of the instance.
	addrs []*compute.Address
	// freed are the static addresses the change unassigns, unassigned
	// those it has unassigned so far.
	freed, unassigned []*compute.Address
	// lines are the changes, as the summary before the confirmation
	// shows them; notes follow them.
	lines [][2]string
	notes []string
	plan  platform.Plan
}

// resource is the name of the interface in the report:
// "instance/lua-vpn/nic1".
func (u *nicUpdate) resource() string { return u.l.resource() + "/" + u.name }

// natConfig is the access config of the external IPv4 of an interface,
// nil when it has none.
func natConfig(ni *compute.NetworkInterface) *compute.AccessConfig {
	for _, ac := range ni.AccessConfigs {
		if ac != nil && ac.ExternalIpv6 == "" && (ac.Type == "" || ac.Type == natType) {
			return ac
		}
	}
	return nil
}

// nicLabel shows an interface in the list to choose from: "nic1: network
// sub, internal 10.205.112.2, external 34.96.243.6, IPv6
// 2600:1900:41a1:874::/96".
func nicLabel(ni *compute.NetworkInterface, i int) string {
	parts := []string{"network " + lastSegment(ni.Network), "internal " + orNone(ni.NetworkIP)}
	switch ac := natConfig(ni); {
	case ac == nil:
		parts = append(parts, "no external IPv4")
	case ac.NatIP == "":
		parts = append(parts, "external ephemeral")
	default:
		parts = append(parts, "external "+ac.NatIP)
	}
	internal, external := nicIPv6(ni)
	for _, v6 := range []string{external, internal} {
		if v6 != "" {
			parts = append(parts, "IPv6 "+v6)
		}
	}
	return nicName(ni, i) + ": " + strings.Join(parts, ", ")
}

// pick chooses the interface: the one named, the only one, or on a
// terminal one of the list (several in scripts are exit code 5).
func (u *nicUpdate) pick(ref string) error {
	l := u.l
	nics := l.inst.NetworkInterfaces
	names := make([]string, len(nics))
	for i, ni := range nics {
		names[i] = nicName(ni, i)
	}
	if len(nics) == 0 {
		return fmt.Errorf("instance %s has no network interface", l.label())
	}
	if ref != "" {
		u.index = slices.Index(names, ref)
		if u.index < 0 {
			return fmt.Errorf("%w: network interface %s of instance %s (it has %s)", platform.ErrNotFound, ref, l.label(), strings.Join(names, ", "))
		}
	} else if len(nics) > 1 {
		idx := make([]int, len(nics))
		cands := make([]string, len(nics))
		for i, ni := range nics {
			idx[i], cands[i] = i, nicLabel(ni, i)
		}
		if !u.rt.Interactive() {
			return &app.AmbiguousError{What: "network interface of instance " + l.name(), Candidates: cands,
				Hint: "pass <nic> (" + strings.Join(names, " or ") + ") to choose"}
		}
		i, err := app.PickOf(u.rt, app.Choice{Title: "Network interface of " + l.name(), Arg: "<nic>"}, idx, func(i int) string { return cands[i] })
		if err != nil {
			return err
		}
		u.index = i
	}
	u.ni, u.name = nics[u.index], names[u.index]
	return nil
}

// static returns the static address of the region whose IP ip is, of the
// type typ, nil for an ephemeral IP.
func (u *nicUpdate) static(ip, typ string) *compute.Address {
	return addressByIP(u.addrs, ip, typ)
}

// ipv4Text shows the external IPv4 of an access config: "34.96.243.6
// (static lua-vpn-pub-ip2, premium tier)", "none".
func (u *nicUpdate) ipv4Text(ac *compute.AccessConfig) string {
	switch {
	case ac == nil:
		return "none"
	case ac.NatIP == "":
		return "ephemeral, from the next start"
	}
	if a := u.static(ac.NatIP, addrExternal); a != nil {
		return ipText(ac.NatIP, ipStatic, a.Name, tierOr(ac.NetworkTier))
	}
	return ipText(ac.NatIP, ipEphemeral, "", tierOr(ac.NetworkTier))
}

// ask chooses what to change, and the new value, on a terminal.
func (u *nicUpdate) ask() error {
	rt, o, ac := u.rt, u.o, natConfig(u.ni)
	what, err := rt.Choose(app.Choice{Title: fmt.Sprintf("What to change on %s of %s", u.name, u.l.name()), Arg: "a change flag", Options: []prompt.Option{
		{Label: "External IPv4: " + u.ipv4Text(ac), Value: "external-ip"},
		{Label: "Stack type: " + stackTypeOf(u.ni), Value: "stack-type"},
	}})
	if err != nil {
		return err
	}
	if what == "stack-type" {
		o.stack, err = rt.Choose(app.Choice{Title: fmt.Sprintf("Stack type of %s of %s", u.name, u.l.name()), Arg: "--stack-type", Default: stackTypeOf(u.ni),
			Options: []prompt.Option{
				{Label: prompt.Cells(stackIPv4Only, "IPv4 only"), Value: stackIPv4Only},
				{Label: prompt.Cells(stackIPv4IPv6, "dual-stack: IPv4 and IPv6, on a dual-stack subnetwork"), Value: stackIPv4IPv6},
			}})
		return err
	}
	const none, static = "none", "address:"
	cur := none
	if ac != nil {
		cur = extEphemeral
		if a := u.static(ac.NatIP, addrExternal); a != nil {
			cur = static + a.Name
		}
	}
	mark := func(v string) string {
		if v == cur {
			return "current"
		}
		return ""
	}
	opts := []prompt.Option{
		{Label: prompt.Cells(none, "no external IPv4", mark(none)), Value: none},
		{Label: prompt.Cells(extEphemeral, "a temporary IP", mark(extEphemeral)), Value: extEphemeral},
	}
	for _, a := range u.addrs {
		v := static + a.Name
		if addressType(a) != addrExternal || ipVersionOf(a.Address) != ipv4 || (a.Status != addrReserved && v != cur) {
			continue
		}
		opts = append(opts, prompt.Option{Label: prompt.Cells(a.Name, a.Address, strings.ToLower(tierOr(a.NetworkTier))+" tier", mark(v)), Value: v})
	}
	v, err := rt.Choose(app.Choice{Title: fmt.Sprintf("External IPv4 of %s of %s", u.name, u.l.name()), Arg: "--external-ip", Default: cur, Options: opts})
	if err != nil {
		return err
	}
	switch {
	case v == none:
		o.noExternal = true
	case strings.HasPrefix(v, static):
		o.external = strings.TrimPrefix(v, static)
	default:
		o.external = v
	}
	return nil
}

// build plans the change: the stack type, then the external IPv4, then
// with --release-ips the deletion of the static addresses the change
// unassigns.
func (u *nicUpdate) build(ctx context.Context) error {
	if u.o.stack != "" {
		if err := u.stackStep(ctx); err != nil {
			return err
		}
	}
	if u.o.noExternal || u.o.external != "" {
		if err := u.externalStep(); err != nil {
			return err
		}
	}
	u.freedNotes()
	return nil
}

// stackStep plans the change of the stack type.
func (u *nicUpdate) stackStep(ctx context.Context) error {
	rt, l := u.rt, u.l
	res := u.resource() + "/stack-type"
	cur, want := stackTypeOf(u.ni), u.o.stack
	if cur == want {
		u.plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, Desc: cur})
		return nil
	}
	if cur == stackIPv6Only {
		return fmt.Errorf("%w: network interface %s of instance %s is IPV6_ONLY, and Compute Engine does not change the stack type of an IPv6-only interface",
			platform.ErrNotSupported, u.name, l.label())
	}
	desc := cur + " -> " + want
	var freed []*compute.Address
	switch want {
	case stackIPv4IPv6:
		sn, err := u.subnetwork(ctx)
		switch {
		case err != nil:
			rt.Verbosef("subnetwork of %s: %v", u.name, err)
		case sn.StackType != stackIPv4IPv6:
			return fmt.Errorf("subnetwork %s of network interface %s of instance %s is %s: an IPV4_IPV6 interface needs a dual-stack subnetwork",
				sn.Name, u.name, l.label(), cmp.Or(sn.StackType, stackIPv4Only))
		case sn.Ipv6AccessType != "":
			desc += ", " + strings.ToLower(sn.Ipv6AccessType) + " IPv6 of subnetwork " + sn.Name
		}
	case stackIPv4Only:
		internal, external := nicIPv6(u.ni)
		var gone []string
		for _, v6 := range []struct{ ip, typ string }{{external, addrExternal}, {internal, addrInternal}} {
			if v6.ip == "" {
				continue
			}
			if a := u.static(v6.ip, v6.typ); a != nil {
				freed = append(freed, a)
				gone = append(gone, ipText(v6.ip, ipStatic, a.Name, ""))
			} else {
				gone = append(gone, ipText(v6.ip, ipEphemeral, "", ""))
			}
		}
		if len(gone) > 0 {
			desc += ", removes IPv6 " + strings.Join(gone, " and ")
		}
	}
	u.freed = append(u.freed, freed...)
	u.lines = append(u.lines, [2]string{"stack type", desc})
	u.plan.Add(platform.Step{Resource: res, Action: platform.Updated, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, u.o.timeout, res, want)
		defer cancel()
		in, err := l.c.setStackType(wctx, l.zone, l.inst, u.name, want)
		if in != nil {
			l.inst = in
			if ni := interfaceOf(in, u.name); ni != nil {
				u.ni = ni
			}
			storeInstance(ctx, rt, l.c, l.profile, in)
		}
		if err != nil {
			return platform.Change{}, conv(err)
		}
		u.unassigned = append(u.unassigned, freed...)
		for _, a := range freed {
			storeAddress(ctx, rt, l.c, l.profile, unassignedFrom(a, l.inst.SelfLink))
		}
		if want == stackIPv4IPv6 {
			if internal, external := nicIPv6(u.ni); internal != "" || external != "" {
				return platform.Change{Detail: cur + " -> " + want + ", IPv6 " + strings.TrimSpace(external+" "+internal)}, nil
			}
		}
		return platform.Change{}, nil
	}})
	return nil
}

// subnetwork reads the subnetwork of the interface, in the project of
// the instance.
func (u *nicUpdate) subnetwork(ctx context.Context) (*compute.Subnetwork, error) {
	if !strings.Contains(u.ni.Subnetwork, "projects/"+u.l.c.project+"/") {
		return nil, errors.New("the subnetwork is in another project")
	}
	return u.l.c.subnetwork(ctx, subnetRegion(u.ni.Subnetwork), lastSegment(u.ni.Subnetwork))
}

// externalStep plans the change of the external IPv4: removed
// (--no-external-ip), ephemeral, or the static address of --external-ip.
func (u *nicUpdate) externalStep() error {
	res := u.resource() + "/external-ip"
	ac := natConfig(u.ni)
	cur := u.ipv4Text(ac)
	var curStatic *compute.Address
	if ac != nil && ac.NatIP != "" {
		curStatic = u.static(ac.NatIP, addrExternal)
	}
	unchanged := func() error {
		u.plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, Desc: cur})
		return nil
	}
	var add *compute.AccessConfig
	var addStatic *compute.Address
	var to string
	switch {
	case u.o.noExternal:
		if ac == nil {
			return unchanged()
		}
		to = "none"
		u.lostIPv4(ac)
	case u.o.external == extEphemeral:
		if ac != nil && curStatic == nil {
			return unchanged()
		}
		add = &compute.AccessConfig{Type: natType, Name: "External NAT"}
		if ac != nil {
			add.NetworkTier = ac.NetworkTier
		}
		to = extEphemeral
	default:
		a, err := u.externalAddress(u.o.external)
		if err != nil {
			return err
		}
		if ac != nil && ac.NatIP != "" && sameIP(ac.NatIP, a.Address) {
			return unchanged()
		}
		if a.Status != addrReserved {
			state := strings.ToLower(a.Status)
			if a.Status == addrInUse {
				state = "in use by " + userLabels(a)
			}
			return fmt.Errorf("address %s (%s, region %s) is %s: --external-ip takes an address nothing uses", a.Name, a.Address, u.l.region(), state)
		}
		add = &compute.AccessConfig{Type: natType, Name: "External NAT", NatIP: a.Address, NetworkTier: tierOr(a.NetworkTier)}
		addStatic = a
		to = ipText(a.Address, ipStatic, a.Name, tierOr(a.NetworkTier))
	}
	if curStatic != nil {
		u.freed = append(u.freed, curStatic)
	}
	action := platform.Updated
	switch {
	case ac == nil:
		action = platform.Created
	case add == nil:
		action = platform.Deleted
	}
	desc := cur + " -> " + to
	u.lines = append(u.lines, [2]string{"external ip", desc})
	u.plan.Add(platform.Step{Resource: res, Action: action, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		return u.swap(ctx, res, ac, curStatic, add, addStatic, cur)
	}})
	return nil
}

// externalAddress finds the static address of --external-ip in the
// region of the instance, by name or IP: an external IPv4 one.
func (u *nicUpdate) externalAddress(ref string) (*compute.Address, error) {
	_, isIP := parseIP(ref)
	if !isIP {
		if err := checkComputeName(ref, "--external-ip"); err != nil {
			return nil, err
		}
	}
	for _, a := range u.addrs {
		if !(isIP && sameIP(a.Address, ref) || !isIP && a.Name == ref) {
			continue
		}
		if addressType(a) != addrExternal || ipVersionOf(a.Address) != ipv4 {
			v := addressViewOf(u.l.c.addressRow(a))
			return nil, app.UsageErrf("address %s (%s) is an %s address: --external-ip takes an external IPv4 address of region %s", a.Name, v.Address,
				strings.SplitN(v.kindText(), ",", 2)[0], u.l.region())
		}
		return a, nil
	}
	return nil, fmt.Errorf("%w: static address %q in %s", platform.ErrNotFound, ref, u.l.c.at(u.l.region()))
}

// swap removes the access config old (nil: none), whose static address
// is oldStatic (nil: ephemeral), and adds add (nil: none), whose static
// address is addStatic, and reports the external IPv4 the interface has
// then. The inventory gets the addresses as the change leaves them.
func (u *nicUpdate) swap(ctx context.Context, res string, old *compute.AccessConfig, oldStatic *compute.Address, add *compute.AccessConfig, addStatic *compute.Address, from string) (platform.Change, error) {
	rt, l := u.rt, u.l
	wctx, cancel, conv := deadline(ctx, u.o.timeout, res, "set")
	defer cancel()
	if old != nil {
		if err := l.c.deleteAccessConfig(wctx, l.zone, l.name(), u.name, old.Name); err != nil {
			return platform.Change{}, u.failed(conv(err))
		}
		if oldStatic != nil {
			u.unassigned = append(u.unassigned, oldStatic)
			storeAddress(ctx, rt, l.c, l.profile, unassignedFrom(oldStatic, l.inst.SelfLink))
		}
	}
	if add != nil {
		if err := l.c.addAccessConfig(wctx, l.zone, l.name(), u.name, add); err != nil {
			err = conv(err)
			if old != nil {
				l.reread(ctx, rt)
				err = fmt.Errorf("%w; network interface %s of instance %s has no external IPv4 now: run the same command again to go on", err, u.name, l.name())
				if oldStatic != nil {
					err = fmt.Errorf("%w, or pass --external-ip %s to give it its address back", err, oldStatic.Name)
				}
			}
			return platform.Change{}, u.failed(err)
		}
		if addStatic != nil {
			storeAddress(ctx, rt, l.c, l.profile, assignedTo(addStatic, l.inst.SelfLink))
		}
	}
	l.reread(ctx, rt)
	if ni := interfaceOf(l.inst, u.name); ni != nil {
		u.ni = ni
	}
	return platform.Change{Detail: from + " -> " + u.ipv4Text(natConfig(u.ni))}, nil
}

// lostIPv4 notes what the removal of the external IPv4 of ac means for
// ssh, which connects to the external IP of the first interface that has
// one (nic0 as a rule; a stopped instance gets an ephemeral one at its
// next start), and to an instance without any through IAP.
func (u *nicUpdate) lostIPv4(ac *compute.AccessConfig) {
	l := u.l
	const iap = "ssh through IAP (instance ssh --iap) is not affected"
	if !slices.ContainsFunc(l.inst.NetworkInterfaces[:u.index], func(ni *compute.NetworkInterface) bool { return natConfig(ni) != nil }) {
		if ac.NatIP != "" {
			u.notes = append(u.notes, fmt.Sprintf("warning: %s of instance %s loses its external IP %s: ssh over the internet to that IP stops; %s", u.name, l.name(), ac.NatIP, iap))
		} else {
			u.notes = append(u.notes, fmt.Sprintf("warning: %s of instance %s gets no external IP at its next start any more: ssh over the internet stops; %s", u.name, l.name(), iap))
		}
	}
	for i, ni := range l.inst.NetworkInterfaces {
		if i != u.index && natConfig(ni) != nil {
			return
		}
	}
	u.notes = append(u.notes, fmt.Sprintf("note: instance %s keeps no external IPv4: instance ssh needs --iap", l.name()))
}

// failed adds to the error of a change that failed the static addresses
// the command unassigned before: --release-ips releases nothing once a
// change failed, so they stay reserved.
func (u *nicUpdate) failed(err error) error {
	if !u.o.release || len(u.unassigned) == 0 {
		return err
	}
	kept := make([]string, 0, len(u.unassigned))
	for _, a := range u.unassigned {
		kept = append(kept, fmt.Sprintf("static address %s stays reserved, %s deletes it", u.addressText(a), u.deleteCommand(a)))
	}
	return fmt.Errorf("%w; nothing was released: %s", err, strings.Join(kept, "; "))
}

// addressText names a static address with its IP: "lua-vpn-pub-ip2
// (34.96.243.6)", an IPv6 range with its length.
func (u *nicUpdate) addressText(a *compute.Address) string {
	return fmt.Sprintf("%s (%s)", a.Name, addressViewOf(u.l.c.addressRow(a)).Address)
}

// deleteCommand is the command that deletes a static address of the
// region of the instance.
func (u *nicUpdate) deleteCommand(a *compute.Address) string {
	return fmt.Sprintf("polyctl gcp compute address delete %s --region %s --project %s%s", a.Name, u.l.region(), u.l.c.project, profileFlag(u.l.c.accountLabel()))
}

// freedNotes plans the deletion of the static addresses the change
// unassigns with --release-ips; without it, says that they stay
// reserved, and how to delete them.
func (u *nicUpdate) freedNotes() {
	if len(u.freed) == 0 {
		return
	}
	var names []string
	for _, a := range u.freed {
		named := u.addressText(a)
		names = append(names, named)
		if u.o.release {
			u.plan.Add(u.releaseStep(a))
			continue
		}
		del := u.deleteCommand(a)
		if addressType(a) == addrExternal && ipVersionOf(a.Address) == ipv4 {
			u.notes = append(u.notes, fmt.Sprintf("warning: static address %s stays reserved, and is billed while it is: %s deletes it, or pass --release-ips", named, del))
		} else {
			u.notes = append(u.notes, fmt.Sprintf("note: static address %s stays reserved: %s deletes it, or pass --release-ips", named, del))
		}
	}
	if u.o.release {
		u.lines = append(u.lines, [2]string{"released", strings.Join(names, ", ")})
	}
}

// releaseStep deletes a static address the change unassigns, once it is
// RESERVED.
func (u *nicUpdate) releaseStep(a *compute.Address) platform.Step {
	rt, l := u.rt, u.l
	res, region := "address/"+a.Name, l.region()
	v := addressViewOf(l.c.addressRow(a))
	return platform.Step{Resource: res, Action: platform.Deleted, ID: v.Address, Desc: v.kindText(), ContinueOnError: true,
		Apply: func(ctx context.Context) (platform.Change, error) {
			wctx, cancel, conv := deadline(ctx, u.o.timeout, res, "released")
			defer cancel()
			got, err := l.c.waitUnassigned(wctx, region, a.Name, l.inst.SelfLink, u.o.timeout)
			switch {
			case err != nil:
				return platform.Change{}, conv(err)
			case got == nil:
				dropAddress(ctx, rt, l.profile, a)
				return platform.Change{Action: platform.Skipped, Detail: "does not exist any more"}, nil
			case got.Status != addrReserved:
				storeAddress(ctx, rt, l.c, l.profile, got)
				return platform.Change{Action: platform.Skipped, Detail: fmt.Sprintf("%s by %s; kept", strings.ToLower(strings.ReplaceAll(got.Status, "_", " ")), userLabels(got))}, nil
			}
			if err := l.c.deleteAddress(wctx, region, a.Name, true); err != nil {
				return platform.Change{}, conv(err)
			}
			dropAddress(ctx, rt, l.profile, got)
			return platform.Change{}, nil
		}}
}

// run shows the change and confirms it, runs the plan and prints its
// report.
func (u *nicUpdate) run(ctx context.Context) error {
	rt, l := u.rt, u.l
	changed := slices.ContainsFunc(u.plan.Steps, func(s platform.Step) bool { return s.Action != platform.Unchanged })
	if changed {
		rt.Infof("network interface %s of instance %s %s", u.name, l.name(), l.target().Via())
		for _, ln := range u.lines {
			rt.Infof("  %-13s %s", ln[0], ln[1])
		}
		for _, n := range u.notes {
			rt.Infof("%s", n)
		}
		if !rt.DryRun() {
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Change network interface %s of instance %s?", u.name, l.name()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; network interface %s of instance %s was not changed", platform.ErrNothingToDo, u.name, l.name())
			}
		}
	}
	if err := rt.Ensure(ctx, "gcp.compute.instance.nic.update", l.target(), &u.plan); err != nil || rt.DryRun() || !changed {
		return err
	}
	rt.Infof("network interface %s of instance %s changed%s", u.name, l.name(), rt.Via(l.target()))
	return nil
}
