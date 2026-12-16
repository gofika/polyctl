package gcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// portWaitTimeout bounds resize --wait-port.
const portWaitTimeout = 5 * time.Minute

// waitPort waits until the TCP port accepts connections on the internal
// IP, or on the external one where the internal network is out of reach,
// trying every 5 seconds for at most 5 minutes.
func waitPort(ctx context.Context, name string, port int, internal, external string) (string, error) {
	var hosts []string
	for _, h := range []string{internal, external} {
		if h != "" {
			hosts = append(hosts, net.JoinHostPort(h, strconv.Itoa(port)))
		}
	}
	if len(hosts) == 0 {
		return "", fmt.Errorf("instance %s has no address to check port %d on", name, port)
	}
	reached := ""
	err := platform.WaitUntil(ctx, platform.WaitOptions{
		Resource: "instance/" + name, Want: fmt.Sprintf("reachable on port %d", port), Timeout: portWaitTimeout, Interval: instancePollInterval, Clock: instanceClock,
	}, func(ctx context.Context) (platform.WaitState, string, error) {
		for _, addr := range hosts {
			if err := dialTCP(ctx, addr, 5*time.Second); err == nil {
				reached = addr
				return platform.WaitDone, "reachable", nil
			}
		}
		return platform.KeepWaiting, "not reachable", nil
	})
	return reached, err
}

func computeResizeCmd(rt *app.Runtime) *cobra.Command {
	var zone, typ string
	var waitSSHFlag, start bool
	var port int
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "resize <name|id>",
		Short: "Change the machine type of a Compute Engine instance",
		Long: help(docResize,
			`Change the machine type of a Compute Engine instance. A running instance
is stopped, changed and started again: a few minutes of downtime.`,
			machineSizeHelp,
			instanceArgHelp,
			`What it changes:
  - The instance ends in the state it had: a stopped one stays stopped.
    --start starts it anyway; --start=false leaves a running one stopped.
  - The addresses stay: before the stop, an IP that is not static is
    reserved as <name>-external-ip or <name>-internal-ip.
  - If the change fails, the instance stays stopped with its old type.`,
			`On a terminal:
  A missing --machine-type is chosen from a list, and you confirm the
  stop of a running instance.`,
			`In scripts:
  --machine-type is required, and --yes to stop a running instance.`),
		Example: `  # a larger type; in a script, without the question
  polyctl gcp compute instance resize web-1 --machine-type e2-standard-8 \
    --yes

  # a size, and wait until SSH answers again
  polyctl gcp compute instance resize web-1 --machine-type 4H8G --wait-port 22

  # show the type a size resolves to, and change nothing
  polyctl gcp compute instance resize web-1 --machine-type 4H8G --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if typ == "" && !rt.Interactive() {
				return app.UsageErrf("--machine-type is required")
			}
			if _, _, err := platform.ParseTypeShorthand(typ); err != nil {
				return err
			}
			if timeout <= 0 {
				return app.UsageErrf("--timeout must be a positive duration, got %s", timeout)
			}
			if port < 0 || port > 65535 {
				return app.UsageErrf("--wait-port must be a TCP port (1-65535), got %d", port)
			}
			if waitSSHFlag && port == 0 {
				port = 22 // --wait-ssh is the old name of --wait-port 22
			}
			args, err := instanceArg(ctx, rt, args, zone, "GCP instance", nil)
			if err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			if typ == "" {
				cur := lastSegment(l.inst.MachineType)
				mt, err := l.c.machineType(ctx, l.zone, cur)
				if err != nil && !errors.Is(err, platform.ErrInvalidInput) {
					return err
				}
				if typ, err = pickMachineType(ctx, rt, l.c, l.zone, cur, "", machineArch(mt) == archX86); err != nil {
					return err
				}
			}
			size, isSize, err := platform.ParseTypeShorthand(typ)
			if err != nil {
				return err
			}
			target := l.target()
			cur, orig := lastSegment(l.inst.MachineType), l.inst.Status
			typeDesc := typ
			if isSize {
				mt, err := l.c.machineType(ctx, l.zone, cur)
				if err != nil && !errors.Is(err, platform.ErrInvalidInput) {
					return err
				}
				if mt != nil && size.Matches(int(mt.GuestCpus), int(mt.MemoryMb)) {
					rt.Infof("instance %s%s: already is %s (%s)", l.name(), rt.Via(target), size, cur)
					return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
						{Resource: l.resource() + "/machine-type", Action: platform.Unchanged, Detail: cur + " (" + size.String() + ")"}}})
				}
				ch, err := l.c.resolveMachineSize(ctx, l.zone, size)
				if err != nil {
					return err
				}
				rt.Infof("%s", ch.note())
				typ, typeDesc = ch.Type, ch.Type+" "+ch.label()
			}
			if cur == typ {
				rt.Infof("instance %s%s: already is %s", l.name(), rt.Via(target), typ)
				return rt.RenderReport(platform.Report{Target: target, DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: l.resource() + "/machine-type", Action: platform.Unchanged, Detail: typ}}})
			}
			switch {
			case orig == statusRunning, orig == statusStopping, stopped(orig):
			default:
				return fmt.Errorf("instance %s is %s: resize it once it is RUNNING or TERMINATED", l.label(), orig)
			}
			if !isSize {
				if _, err := l.c.machineType(ctx, l.zone, typ); err != nil {
					return err
				}
			}
			region := l.region()
			origInt, origExt := ips(l.inst)
			warn := func(s string) { rt.Infof("%s", s) }
			var plan platform.Plan
			if orig == statusRunning {
				extName, intName, err := instanceAddressNames(rt, l.name(), l.zone)
				if err != nil {
					return err
				}
				list, err := l.c.listAddresses(ctx, region)
				if err != nil {
					return err
				}
				find := func(n string) *compute.Address {
					for _, a := range list {
						if a.Name == n {
							return a
						}
					}
					return nil
				}
				subnet := ""
				if len(l.inst.NetworkInterfaces) > 0 {
					subnet = l.inst.NetworkInterfaces[0].Subnetwork
				}
				for _, p := range []promoteSpec{
					{Region: region, Name: extName, IP: origExt, Type: addrExternal, NetworkTier: accessTier(l.inst, origExt), Fatal: true, List: list, ByName: find(extName), Warn: warn},
					{Region: region, Name: intName, IP: origInt, Type: addrInternal, SubnetURL: subnet, List: list, ByName: find(intName), Warn: warn},
				} {
					step, ok, err := l.c.promoteStep(p)
					if err != nil {
						return err
					}
					if ok {
						plan.Add(step)
					}
				}
			}
			name := l.name()
			if !stopped(orig) {
				plan.Add(platform.Step{Resource: l.resource() + "/stop", Action: platform.Updated, Desc: "stop", Apply: func(ctx context.Context) (platform.Change, error) {
					if orig != statusStopping {
						wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "stopped")
						err := l.c.stopInstance(wctx, l.zone, name)
						cancel()
						if err != nil {
							return platform.Change{}, conv(err)
						}
					}
					in, err := l.c.waitStatus(ctx, l.zone, name, statusTerminated, timeout)
					if in != nil {
						l.inst = in
						storeInstance(ctx, rt, l.c, l.profile, in)
					}
					if err != nil {
						return platform.Change{}, err
					}
					return platform.Change{Detail: "stop; " + in.Status}, nil
				}})
			}
			plan.Add(platform.Step{Resource: l.resource() + "/machine-type", Action: platform.Updated, Desc: cur + " -> " + typeDesc, Apply: func(ctx context.Context) (platform.Change, error) {
				wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "machine type "+typ)
				defer cancel()
				if err := l.c.setMachineType(wctx, l.zone, name, typ); err != nil {
					return platform.Change{}, fmt.Errorf("%w; instance %s is stopped and still %s: run the same command again to continue", conv(err), name, cur)
				}
				return platform.Change{}, nil
			}})
			wantStart := orig == statusRunning
			if cmd.Flags().Changed("start") {
				wantStart = start
			}
			if wantStart {
				plan.Add(platform.Step{Resource: l.resource() + "/start", Action: platform.Updated, Desc: "start", Apply: func(ctx context.Context) (platform.Change, error) {
					wctx, cancel, conv := deadline(ctx, timeout, l.resource(), "started")
					err := l.c.startInstance(wctx, l.zone, name)
					cancel()
					if err != nil {
						return platform.Change{}, fmt.Errorf("instance %s is stopped with machine type %s: %w", name, typ, conv(err))
					}
					in, err := l.c.waitStatus(ctx, l.zone, name, statusRunning, timeout)
					if in != nil {
						l.inst = in
						storeInstance(ctx, rt, l.c, l.profile, in)
					}
					if err != nil {
						return platform.Change{}, err
					}
					return platform.Change{Detail: "start; RUNNING"}, nil
				}})
			} else {
				rt.Infof("note: instance %s stays stopped (pass --start to start it, or `polyctl gcp compute instance start %s`)", name, name)
			}
			if orig == statusRunning && !rt.DryRun() {
				ok, err := rt.Confirm(ctx, fmt.Sprintf("Stop instance %s to change its machine type from %s to %s? It is unavailable until it runs again.", l.label(), cur, typ), false)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("%w: cancelled; instance %s was not changed", platform.ErrNothingToDo, name)
				}
			}
			began := time.Now()
			if err := rt.Ensure(ctx, "gcp.compute.instance.resize", target, &plan); err != nil || rt.DryRun() {
				return err
			}
			l.reread(ctx, rt)
			newInt, newExt := ips(l.inst)
			if origExt != "" && newExt != origExt {
				rt.Infof("warning: IP changed: %s -> %s (external); update the DNS records and allow lists that use it", origExt, orNone(newExt))
			}
			if origInt != "" && newInt != origInt {
				rt.Infof("warning: IP changed: %s -> %s (internal)", origInt, orNone(newInt))
			}
			rt.Infof("instance %s resized %s -> %s%s (%s, after %s)", name, cur, typ, rt.Via(target), l.inst.Status, time.Since(began).Round(time.Second))
			if port > 0 {
				if l.inst.Status != statusRunning {
					rt.Infof("note: --wait-port %d skipped: instance %s is %s", port, name, l.inst.Status)
					return nil
				}
				addr, err := waitPort(ctx, name, port, newInt, newExt)
				if err != nil {
					return err
				}
				rt.Infof("port %d of %s accepts connections", port, addr)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&typ, "machine-type", "", "new machine type such as e2-standard-8, or a size such as 4H8G")
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	cmd.Flags().BoolVar(&start, "start", false, "start the instance after the change; --start=false leaves it stopped")
	cmd.Flags().IntVar(&port, "wait-port", 0, "after the start, wait until this TCP port accepts connections (22 for SSH)")
	cmd.Flags().BoolVar(&waitSSHFlag, "wait-ssh", false, "the same as --wait-port 22")
	_ = cmd.Flags().MarkDeprecated("wait-ssh", "use --wait-port 22")
	cmd.Flags().DurationVar(&timeout, "timeout", app.DefaultWaitTimeout, stepTimeoutFlag)
	return cmd
}
