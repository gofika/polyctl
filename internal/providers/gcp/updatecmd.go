package gcp

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// The flags of instance update that change an option.
const (
	optProtect    = "deletion-protection"
	optIPForward  = "ip-forward"
	optSecureBoot = "secure-boot"
	optVTPM       = "vtpm"
	optIntegrity  = "integrity-monitoring"
	optLearn      = "learn-integrity-policy"
)

// updateOptions are the flags of instance update; set holds the options
// given, by flag name.
type updateOptions struct {
	zone                                                          string
	protect, ipForward, secureBoot, vtpm, integrity, learn, start bool
	port                                                          int
	timeout                                                       time.Duration
	set                                                           map[string]bool
}

func computeUpdateCmd(rt *app.Runtime) *cobra.Command {
	o := &updateOptions{}
	cmd := &cobra.Command{
		Use:   "update <name|id>",
		Short: "Change the deletion protection and other options of an instance",
		Long: help(docInstanceUpdate,
			`Change the deletion protection, the IP forwarding and the Shielded VM
options of an instance. The first two change in place. Secure Boot, the
vTPM and integrity monitoring need a stopped instance: a running one is
stopped, changed and started again, a few minutes of downtime.`,
			`--learn-integrity-policy makes the last boot the baseline integrity
monitoring checks boots against; after a start, once the system has
booted (its console says so, or --wait-port answers).`,
			instanceArgHelp,
			`What it changes:
  - The instance ends in the state it had. --start starts a stopped one;
    --start=false leaves a running one stopped.
  - Before a stop, an IP that is not static is reserved, as resize does.`,
			`On a terminal:
  Without a flag, you choose the option, then on or off. You confirm a
  change of the deletion protection and the stop of a running instance.`,
			`In scripts:
  An option flag is required, and --yes for what a terminal confirms.`),
		Example: `  # nobody deletes this instance by mistake
  polyctl gcp compute instance update app-prod --deletion-protection

  polyctl gcp compute instance update web-1 --ip-forward

  # Secure Boot on: a running instance is stopped and started again
  polyctl gcp compute instance update web-1 --secure-boot --yes

  # make the last boot the integrity baseline
  polyctl gcp compute instance update web-1 --learn-integrity-policy`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runUpdate(cmd, rt, o, args)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.protect, optProtect, false, "refuse to delete the instance; --deletion-protection=false allows it again")
	f.BoolVar(&o.ipForward, optIPForward, false, "allow the instance to forward IP packets; --ip-forward=false switches it off")
	f.BoolVar(&o.secureBoot, optSecureBoot, false, "boot only signed software (Shielded VM); --secure-boot=false switches it off")
	f.BoolVar(&o.vtpm, optVTPM, false, "the virtual TPM (Shielded VM); --vtpm=false switches integrity monitoring off too")
	f.BoolVar(&o.integrity, optIntegrity, false, "check each boot against the integrity baseline (Shielded VM; needs the vTPM)")
	f.BoolVar(&o.learn, optLearn, false, "make the last boot the integrity baseline; after a start, once the system has booted")
	f.BoolVar(&o.start, "start", false, "start the instance after the update; --start=false leaves it stopped")
	f.IntVar(&o.port, "wait-port", 0, "after the start, wait until this TCP port accepts connections (22 for SSH)")
	f.StringVar(&o.zone, "zone", "", instanceZoneFlag)
	f.DurationVar(&o.timeout, "timeout", app.DefaultWaitTimeout, stepTimeoutFlag)
	return cmd
}

func runUpdate(cmd *cobra.Command, rt *app.Runtime, o *updateOptions, args []string) error {
	ctx := cmd.Context()
	o.set = map[string]bool{}
	for _, n := range []string{optProtect, optIPForward, optSecureBoot, optVTPM, optIntegrity, optLearn} {
		if cmd.Flags().Changed(n) {
			o.set[n] = true
		}
	}
	if len(o.set) == 0 && !rt.Interactive() {
		return app.UsageErrf("nothing to update: pass --deletion-protection, --ip-forward, --secure-boot, --vtpm, --integrity-monitoring or --learn-integrity-policy (=false switches one off)")
	}
	if o.timeout <= 0 {
		return app.UsageErrf("--timeout must be a positive duration, got %s", o.timeout)
	}
	if o.port < 0 || o.port > 65535 {
		return app.UsageErrf("--wait-port must be a TCP port (1-65535), got %d", o.port)
	}
	if err := o.check(); err != nil {
		return err
	}
	args, err := instanceArg(ctx, rt, args, o.zone, "GCP instance", nil)
	if err != nil {
		return err
	}
	l, err := resolveInstance(ctx, rt, args[0], o.zone, false)
	if err != nil {
		return err
	}
	if len(o.set) == 0 {
		if err := o.ask(rt, l); err != nil {
			return err
		}
	}
	u := &update{rt: rt, o: o, l: l}
	if err := u.build(ctx, cmd.Flags().Changed("start")); err != nil {
		return err
	}
	return u.run(ctx)
}

// check refuses the options that contradict each other.
func (o *updateOptions) check() error {
	if o.set[optVTPM] && !o.vtpm && o.set[optIntegrity] && o.integrity {
		return app.UsageErrf("--integrity-monitoring needs the vTPM, which --vtpm=false switches off")
	}
	if o.set[optLearn] && o.learn {
		switch {
		case o.set[optIntegrity] && !o.integrity:
			return app.UsageErrf("--learn-integrity-policy learns the baseline of integrity monitoring, which --integrity-monitoring=false switches off")
		case o.set[optVTPM] && !o.vtpm:
			return app.UsageErrf("--learn-integrity-policy learns the baseline of integrity monitoring, which --vtpm=false switches off with the vTPM")
		}
	}
	return nil
}

// ask chooses the option to change, and on or off, on a terminal.
func (o *updateOptions) ask(rt *app.Runtime, l *locatedInstance) error {
	cur := shieldedOf(l.inst)
	const restarts = " (Shielded VM; a running instance restarts)"
	opt, err := rt.Choose(app.Choice{Title: "What to change on " + l.name(), Arg: "an option flag", Options: []prompt.Option{
		{Label: "Deletion protection: " + switchWord(l.inst.DeletionProtection), Value: optProtect},
		{Label: "IP forwarding: " + switchWord(l.inst.CanIpForward), Value: optIPForward},
		{Label: "Secure Boot: " + switchWord(cur.secureBoot) + restarts, Value: optSecureBoot},
		{Label: "vTPM: " + switchWord(cur.vtpm) + restarts, Value: optVTPM},
		{Label: "Integrity monitoring: " + switchWord(cur.integrity) + restarts, Value: optIntegrity},
		{Label: "Learn the integrity baseline from the last boot", Value: optLearn},
	}})
	if err != nil {
		return err
	}
	o.set[opt] = true
	if opt == optLearn {
		o.learn = true
		return nil
	}
	choice := map[string]struct {
		title string
		cur   bool
		v     *bool
	}{
		optProtect:    {"Deletion protection", l.inst.DeletionProtection, &o.protect},
		optIPForward:  {"IP forwarding", l.inst.CanIpForward, &o.ipForward},
		optSecureBoot: {"Secure Boot", cur.secureBoot, &o.secureBoot},
		optVTPM:       {"vTPM", cur.vtpm, &o.vtpm},
		optIntegrity:  {"Integrity monitoring", cur.integrity, &o.integrity},
	}[opt]
	v, err := rt.PickOnOff(choice.title+" of "+l.name(), &choice.cur)
	if err != nil {
		return err
	}
	*choice.v = v == "on"
	return nil
}

// update is an instance update being planned and run.
type update struct {
	rt *app.Runtime
	o  *updateOptions
	l  *locatedInstance
	// orig is the status of the instance before; from and to its
	// Shielded VM options before and after.
	orig     string
	from, to shielded
	// protect says the plan changes the deletion protection; stop and
	// start that it stops and starts the instance; watch follows the boot
	// of that start for the integrity baseline.
	protect     bool
	stop, start bool
	watch       *bootWatch
	plan        platform.Plan
}

// build plans the update: IP forwarding and the deletion protection in
// place, then, for the Shielded VM options, the stop and the start resize
// does around them, then the integrity baseline.
func (u *update) build(ctx context.Context, startGiven bool) error {
	rt, o, l := u.rt, u.o, u.l
	u.orig = l.inst.Status
	u.from = shieldedOf(l.inst)
	u.to = u.from
	if o.set[optSecureBoot] {
		u.to.secureBoot = o.secureBoot
	}
	if o.set[optVTPM] {
		u.to.vtpm = o.vtpm
	}
	if o.set[optIntegrity] {
		u.to.integrity = o.integrity
	}
	if u.to.integrity && !u.to.vtpm {
		if o.set[optIntegrity] {
			return app.UsageErrf("--integrity-monitoring needs the vTPM, which instance %s has off: pass --vtpm too", l.name())
		}
		u.to.integrity = false
		rt.Infof("note: integrity monitoring of instance %s goes off with the vTPM: it checks the measurements the vTPM takes", l.name())
	}
	change := u.to != u.from
	running := u.orig == statusRunning
	if change {
		switch {
		case running, u.orig == statusStopping, stopped(u.orig):
		default:
			return fmt.Errorf("instance %s is %s: change its Shielded VM options once it is RUNNING or TERMINATED", l.label(), u.orig)
		}
		u.stop = !stopped(u.orig)
	}
	if u.stop || stopped(u.orig) {
		u.start = running
		if startGiven {
			u.start = o.start
		}
	}
	learn := o.set[optLearn] && o.learn
	if learn && u.to.integrity && !(running && !u.stop) && !u.start {
		switch {
		case startGiven && !o.start && (u.stop || stopped(u.orig)):
			return app.UsageErrf("--learn-integrity-policy learns from a boot of instance %s, which --start=false leaves stopped", l.name())
		case (u.stop || stopped(u.orig)) && !startGiven:
			return fmt.Errorf("instance %s is %s: its integrity baseline is learnt from a boot; pass --start to start it", l.label(), u.orig)
		default:
			return fmt.Errorf("instance %s is %s: learn its integrity baseline once it is RUNNING", l.label(), u.orig)
		}
	}
	if learn && u.to.integrity && u.start {
		u.watch = &bootWatch{l: l}
	}
	if o.set[optIPForward] {
		u.plan.Add(u.ipForwardStep())
	}
	if o.set[optProtect] {
		u.protect = l.inst.DeletionProtection != o.protect
		if mig := managedBy(l.inst); u.protect && o.protect && mig != "" {
			return fmt.Errorf("instance %s belongs to the managed instance group %s, and Compute Engine protects no instance of such a group from deletion", l.label(), mig)
		}
		// After IP forwarding, which sends the instance back as it was read.
		u.plan.Add(u.protectStep())
	}
	if o.set[optSecureBoot] || o.set[optVTPM] || o.set[optIntegrity] {
		res := l.resource() + "/shielded-vm"
		if !change {
			u.plan.Add(platform.Step{Resource: res, Action: platform.Unchanged, Desc: u.from.String()})
		} else {
			if running {
				steps, err := promoteSteps(ctx, rt, l, true, false, func(s string) { rt.Infof("%s", s) })
				if err != nil {
					return err
				}
				u.plan.Add(steps...)
			}
			if u.stop {
				var mark func(context.Context)
				if u.watch != nil {
					mark = u.watch.mark
				}
				u.plan.Add(stopStep(rt, l, u.orig, o.timeout, mark))
			}
			u.plan.Add(u.shieldedStep(res))
		}
	}
	if u.start {
		state := ""
		if change {
			state = "with its new Shielded VM options"
		}
		u.plan.Add(startStep(rt, l, o.timeout, state))
	} else if change {
		noteStaysStopped(rt, l)
	}
	if learn {
		if u.to.integrity {
			u.plan.Add(learnStep(rt, l, u.watch, o.port, o.timeout))
		} else {
			rt.Infof("note: instance %s does not monitor its boot integrity (Shielded VM): there is no baseline to learn", l.name())
			u.plan.Add(platform.Step{Resource: learnResource(l), Action: platform.Skipped, Desc: "integrity monitoring is off"})
		}
	}
	return nil
}

// ipForwardStep switches IP forwarding in place.
func (u *update) ipForwardStep() platform.Step {
	rt, l := u.rt, u.l
	res := l.resource() + "/ip-forward"
	cur, want := l.inst.CanIpForward, u.o.ipForward
	if cur == want {
		return platform.Step{Resource: res, Action: platform.Unchanged, Desc: strconv.FormatBool(cur)}
	}
	return platform.Step{Resource: res, Action: platform.Updated, Desc: fmt.Sprintf("%v -> %v", cur, want), Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, u.o.timeout, res, strconv.FormatBool(want))
		defer cancel()
		in, err := l.c.setIPForward(wctx, l.zone, l.inst, want)
		if in != nil {
			l.inst = in
			storeInstance(ctx, rt, l.c, l.profile, in)
		}
		if err != nil {
			return platform.Change{}, conv(err)
		}
		rt.Infof("ip forwarding of instance %s set: %v -> %v%s (status %s)", l.name(), cur, want, rt.Via(l.target()), l.inst.Status)
		return platform.Change{}, nil
	}}
}

// protectStep switches the deletion protection in place.
func (u *update) protectStep() platform.Step {
	rt, l := u.rt, u.l
	res := l.resource() + "/deletion-protection"
	want := u.o.protect
	if !u.protect {
		return platform.Step{Resource: res, Action: platform.Unchanged, Desc: switchWord(want)}
	}
	return platform.Step{Resource: res, Action: platform.Updated, Desc: switchWord(!want) + " -> " + switchWord(want), Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, u.o.timeout, res, switchWord(want))
		defer cancel()
		if err := l.c.setDeletionProtection(wctx, l.zone, l.name(), want); err != nil {
			return platform.Change{}, conv(err)
		}
		l.inst.DeletionProtection = want
		rt.Infof("deletion protection of instance %s is %s%s", l.name(), switchWord(want), rt.Via(l.target()))
		return platform.Change{}, nil
	}}
}

// question is what run asks before the update: a running instance that is
// stopped for it, and a change of the deletion protection; "" for neither.
func (u *update) question() string {
	l := u.l
	protect := "switch its deletion protection " + switchWord(u.o.protect)
	switch stops := u.stop && u.orig == statusRunning; {
	case stops && u.protect:
		return fmt.Sprintf("Stop instance %s to change its Shielded VM options (%s), and %s? It is unavailable until it runs again.", l.label(), u.from.diff(u.to), protect)
	case stops:
		return fmt.Sprintf("Stop instance %s to change its Shielded VM options (%s)? It is unavailable until it runs again.", l.label(), u.from.diff(u.to))
	case u.protect && u.o.protect:
		return fmt.Sprintf("Switch the deletion protection of instance %s on? Nobody can delete it until it is switched off.", l.label())
	case u.protect:
		return fmt.Sprintf("Switch the deletion protection of instance %s off? It can be deleted then.", l.label())
	}
	return ""
}

// shieldedStep sets the Shielded VM options of the stopped instance.
func (u *update) shieldedStep(res string) platform.Step {
	l := u.l
	return platform.Step{Resource: res, Action: platform.Updated, Desc: u.from.diff(u.to), Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, u.o.timeout, res, "set")
		defer cancel()
		if err := l.c.updateShielded(wctx, l.zone, l.name(), u.to); err != nil {
			again := "run the same command again to go on"
			if u.orig == statusRunning {
				again = "run the same command again with --start to go on"
			}
			return platform.Change{}, fmt.Errorf("%w; instance %s is stopped with its old Shielded VM options: %s", conv(err), l.name(), again)
		}
		return platform.Change{}, nil
	}}
}

// run confirms the plan where it asks for it, runs it and prints its
// report.
func (u *update) run(ctx context.Context) error {
	rt, l := u.rt, u.l
	if len(u.plan.Steps) == 0 {
		rt.Infof("note: nothing to update on instance %s", l.name())
		return nil
	}
	if q := u.question(); q != "" && !rt.DryRun() {
		ok, err := rt.Confirm(ctx, q, false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("instance %s was not changed", l.name())
		}
	}
	origInt, origExt := ips(l.inst)
	began := time.Now()
	if touchesAddresses(&u.plan) {
		defer addressesChanged(ctx, rt, l.profile)
	}
	if err := rt.Ensure(ctx, "gcp.compute.instance.update", l.target(), &u.plan); err != nil || rt.DryRun() {
		return err
	}
	if !u.stop && !u.start {
		return waitPortAfter(ctx, rt, l, u.o.port)
	}
	l.reread(ctx, rt)
	noteIPChanges(rt, l, origInt, origExt)
	if got := shieldedOf(l.inst); u.to != u.from && got != u.to {
		rt.Infof("warning: instance %s reports %s, not %s", l.name(), got, u.to)
	}
	rt.Infof("instance %s updated%s (%s, after %s)", l.name(), rt.Via(l.target()), l.inst.Status, time.Since(began).Round(time.Second))
	return waitPortAfter(ctx, rt, l, u.o.port)
}
