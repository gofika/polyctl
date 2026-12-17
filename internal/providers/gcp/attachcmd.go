package gcp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// attachArgsHelp is the Arguments section of attach-disk and detach-disk.
const attachArgsHelp = `Arguments:
  <name|id>  the name or numeric id of the instance; polyctl finds its
             account, project and zone itself
  <disk>     the name of the disk%s`

func computeAttachDiskCmd(rt *app.Runtime) *cobra.Command {
	var zone, device string
	var boot, autoDelete bool
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "attach-disk <name|id> <disk>",
		Short: "Attach a persistent disk to an instance",
		Long: help(docAttach,
			`Attach a persistent disk of the instance's zone and project to the
instance, read-write. A data disk can be attached to a running instance;
mount it inside the instance yourself.`,
			fmt.Sprintf(attachArgsHelp, ", in the zone of the instance"),
			`--boot attaches it as the boot disk. The instance must be stopped and
have no boot disk (detach the old one with "instance detach-disk"), and
the disk must suit the instance (architecture, UEFI). Start the instance
afterwards.`,
			`--auto-delete deletes the disk with the instance. A disk that is
attached already is reported unchanged; given --auto-delete or
--auto-delete=false, its setting is changed.`,
			`On a terminal:
  A missing instance or disk is chosen from a list; the disks offered are
  those of the instance's zone that no instance uses.`),
		Example: `  polyctl gcp compute instance attach-disk web-1 data-2

  # the new boot disk of a stopped instance, deleted with it
  polyctl gcp compute instance attach-disk app-prod debian-boot \
    --boot --auto-delete`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			if device != "" {
				if err := checkComputeName(device, "--device-name"); err != nil {
					return err
				}
			}
			ref := app.Arg(args, 1)
			if args, err = instanceArg(ctx, rt, args, zone, "GCP instance", nil); err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			d, err := diskOfInstance(ctx, rt, l, ref, detachedDisk, "disk no instance uses in "+l.zone)
			if err != nil {
				return err
			}
			res := "disk/" + d.Name
			if ad := attachedAs(l.inst, d.SelfLink); ad != nil {
				if boot && !ad.Boot {
					return fmt.Errorf("disk %s is attached to instance %s as a data disk: detach it, then attach it with --boot", d.Name, l.label())
				}
				if cmd.Flags().Changed("auto-delete") && ad.AutoDelete != autoDelete {
					ch := platform.Change{Resource: res, Action: platform.Updated, ID: d.Name, Detail: fmt.Sprintf("auto-delete %s on instance %s", yesNo(autoDelete), l.name())}
					if done, err := rt.WouldWrite(l.target(), ch); done || err != nil {
						return err
					}
					if err := l.c.setDiskAutoDelete(ctx, l.zone, l.name(), ad.DeviceName, autoDelete); err != nil {
						return err
					}
					return rt.RenderReport(platform.Report{Target: l.target(), Changes: []platform.Change{ch}})
				}
				return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: res, Action: platform.Unchanged, ID: d.Name, Detail: "attached to " + l.name() + " already, " + attachmentText(ad)}}})
			}
			if len(d.Users) > 0 {
				user := lastSegment(d.Users[0])
				return fmt.Errorf("disk %s is attached to instance %s: detach it first (`polyctl gcp compute instance detach-disk %s %s`)", d.Name, user, user, d.Name)
			}
			if boot {
				if err := bootSwapReady(l); err != nil {
					return err
				}
				if err := l.c.bootFit(ctx, l, d, nil); err != nil {
					return err
				}
			}
			ad := &compute.AttachedDisk{Source: resourceKey(d.SelfLink), Boot: boot, AutoDelete: autoDelete, DeviceName: device, Mode: "READ_WRITE", Type: "PERSISTENT"}
			if ad.Source == "" {
				ad.Source = l.c.diskURL(l.zone, d.Name)
			}
			detail := "attach to " + l.name() + " as " + attachmentText(ad)
			ch := platform.Change{Resource: res, Action: platform.Updated, ID: d.Name, Detail: detail}
			if done, err := rt.WouldWrite(l.target(), ch); done || err != nil {
				return err
			}
			wctx, cancel, conv := deadline(ctx, timeout, res, "attached")
			defer cancel()
			if err := l.c.attachDisk(wctx, l.zone, l.name(), ad, wait); err != nil {
				return conv(err)
			}
			switch {
			case !wait:
				rt.Infof("attachment of disk %s to instance %s requested", d.Name, l.name())
			case boot:
				rt.Infof("disk %s is the boot disk of instance %s; start it with `polyctl gcp compute instance start %s`", d.Name, l.name(), l.name())
			case l.inst.Status == statusRunning:
				rt.Infof("note: mount the disk inside the instance yourself; it shows up as /dev/disk/by-id/google-%s", orNone(attachedDevice(ctx, l, d)))
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: []platform.Change{ch}})
		},
	}
	f := cmd.Flags()
	f.StringVar(&zone, "zone", "", instanceZoneFlag)
	f.BoolVar(&boot, "boot", false, "attach it as the boot disk of the stopped instance")
	f.BoolVar(&autoDelete, "auto-delete", false, "delete the disk with the instance")
	f.StringVar(&device, "device-name", "", "device name of the disk in the instance (default: chosen by Compute Engine)")
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// attachedDevice is the device name the instance gave a disk it holds now.
func attachedDevice(ctx context.Context, l *locatedInstance, d *compute.Disk) string {
	if in, err := l.c.getInstance(ctx, l.zone, l.name()); err == nil {
		if ad := attachedAs(in, d.SelfLink); ad != nil {
			return ad.DeviceName
		}
	}
	return ""
}

// bootSwapReady checks that the boot disk of an instance can change: the
// instance is stopped, and it has no boot disk.
func bootSwapReady(l *locatedInstance) error {
	if !stopped(l.inst.Status) {
		return fmt.Errorf("instance %s is %s: a boot disk is attached to a stopped instance; stop it first (`polyctl gcp compute instance stop %s`)",
			l.label(), l.inst.Status, l.name())
	}
	if old := bootDisk(l.inst); old != nil {
		return fmt.Errorf("instance %s has the boot disk %s: detach it first (`polyctl gcp compute instance detach-disk %s %s`)",
			l.label(), lastSegment(old.Source), l.name(), lastSegment(old.Source))
	}
	return nil
}

// shieldedVM reports an instance with a Shielded VM option on: its boot
// disk must support UEFI.
func shieldedVM(in *compute.Instance) bool {
	s := in.ShieldedInstanceConfig
	return s != nil && (s.EnableSecureBoot || s.EnableVtpm || s.EnableIntegrityMonitoring)
}

// uefiCompatible reports a disk with the UEFI_COMPATIBLE guest OS feature.
func uefiCompatible(d *compute.Disk) bool {
	return hasGuestFeature(d.GuestOsFeatures, "UEFI_COMPATIBLE")
}

// bootFit checks that disk d can boot the instance of l: its architecture
// is that of the instance's machine type, and it supports UEFI exactly
// when old, the boot disk the instance had, does ("Both the existing disk
// and the new disk must either be UEFI-compatible or not", Compute Engine
// documentation). Without old, an instance with Shielded VM, which boots
// with UEFI, needs a disk that supports UEFI.
func (c *client) bootFit(ctx context.Context, l *locatedInstance, d *compute.Disk, old *compute.Disk) error {
	typ := lastSegment(l.inst.MachineType)
	if a := strings.ToUpper(d.Architecture); a == archX86 || a == archARM {
		mt, err := c.machineType(ctx, l.zone, typ)
		if err != nil {
			mt = &compute.MachineType{Name: typ}
		}
		if want := machineArch(mt); want != a {
			return fmt.Errorf("disk %s is %s and machine type %s of instance %s is %s: a boot disk has the architecture of its machine type",
				d.Name, archText(a), typ, l.name(), archText(want))
		}
	}
	uefi := uefiCompatible(d)
	switch {
	case old != nil && uefiCompatible(old) != uefi:
		does, doesNot := d.Name, old.Name
		if !uefi {
			does, doesNot = old.Name, d.Name
		}
		return fmt.Errorf("disk %s supports UEFI (UEFI_COMPATIBLE) and disk %s does not: the old and the new boot disk of instance %s both support UEFI or neither does",
			does, doesNot, l.name())
	case old == nil && !uefi && shieldedVM(l.inst):
		return fmt.Errorf("disk %s does not support UEFI (no UEFI_COMPATIBLE guest OS feature) and instance %s uses Shielded VM, which boots with UEFI", d.Name, l.name())
	}
	return nil
}

// diskOfInstance reads the disk called ref in the zone and project of the
// instance of l; without ref, on a terminal, it is chosen from the disks
// of that zone keep accepts (what names them in an empty list). A disk of
// that name elsewhere is named in the error.
func diskOfInstance(ctx context.Context, rt *app.Runtime, l *locatedInstance, ref string, keep func(*compute.Disk) bool, what string) (*compute.Disk, error) {
	if ref == "" {
		disks, _, err := l.c.listDisks(ctx, l.zone)
		if err != nil {
			return nil, err
		}
		var items []locatedDisk
		for _, d := range disks {
			if keep == nil || keep(d) {
				items = append(items, locatedDisk{c: l.c, profile: l.profile, zone: l.zone, disk: d})
			}
		}
		h, err := app.PickOf(rt, app.Choice{Title: "Disk", Arg: "<disk>", What: what}, items, diskLabel)
		if err != nil {
			return nil, err
		}
		return h.disk, nil
	}
	ref = strings.TrimSpace(ref)
	if err := checkComputeName(ref, "<disk>"); err != nil {
		return nil, err
	}
	d, err := l.c.disk(ctx, l.zone, ref)
	if err == nil || !errors.Is(err, platform.ErrNotFound) {
		return d, err
	}
	var elsewhere []string
	if hits, _, herr := disksNamed(ctx, rt, ref, "", nil); herr == nil {
		for _, h := range hits {
			elsewhere = append(elsewhere, h.target().String())
		}
	}
	if len(elsewhere) > 0 {
		return nil, fmt.Errorf("disk %s is in %s, not in %s of instance %s: a disk is attached to the instances of its own zone; to move it, snapshot it (`polyctl gcp compute snapshot create --disk %s`) and create a disk of the snapshot in %s (`polyctl gcp compute disk create <name> --zone %s --from-snapshot <snapshot>`)",
			ref, strings.Join(elsewhere, "; "), l.target(), l.name(), ref, l.zone, l.zone)
	}
	return nil, fmt.Errorf("%w: disk %q in %s, the zone of instance %s", platform.ErrNotFound, ref, l.target(), l.name())
}

func computeDetachDiskCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var wf app.WaitFlags
	cmd := &cobra.Command{
		Use:   "detach-disk <name|id> <disk>",
		Short: "Detach a persistent disk from an instance",
		Long: help(docAttach,
			`Detach a persistent disk from an instance. The disk keeps its data, can
be attached again, and is not deleted with the instance. A disk that is
not attached to the instance is reported unchanged.`,
			fmt.Sprintf(attachArgsHelp, ", else its device name on the instance"),
			`A boot disk is detached from a stopped instance only, and the instance
does not start until it has a boot disk again ("attach-disk --boot").`,
			confirmHelp(`  The disk is shown, and you confirm. Unmount it inside a running
  instance first: detaching a mounted file system can lose data.`)),
		Example: `  polyctl gcp compute instance detach-disk app-prod app-prod-disk

  # in a script: without the question
  polyctl gcp compute instance detach-disk app-prod app-prod-disk --yes`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			wait, timeout, err := wf.Resolve(cmd)
			if err != nil {
				return err
			}
			ref := strings.TrimSpace(app.Arg(args, 1))
			if args, err = instanceArg(ctx, rt, args, zone, "GCP instance", nil); err != nil {
				return err
			}
			l, err := resolveInstance(ctx, rt, args[0], zone, false)
			if err != nil {
				return err
			}
			var ad *compute.AttachedDisk
			if ref == "" {
				if ad, err = pickAttached(rt, l); err != nil {
					return err
				}
			} else {
				if err := checkComputeName(ref, "<disk>"); err != nil {
					return err
				}
				ad = attachedByRef(l.inst, ref)
			}
			if ad == nil {
				d, err := l.c.disk(ctx, l.zone, ref)
				if err != nil {
					if errors.Is(err, platform.ErrNotFound) {
						return fmt.Errorf("%w: instance %s has no disk or device %q, and %s holds no disk of that name", platform.ErrNotFound, l.label(), ref, l.target())
					}
					return err
				}
				detail := "not attached to " + l.name()
				if len(d.Users) > 0 {
					detail = fmt.Sprintf("attached to %s, not to %s", strings.Join(diskFromAPI(d).Users, ", "), l.name())
				}
				return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: []platform.Change{
					{Resource: "disk/" + d.Name, Action: platform.Unchanged, ID: d.Name, Detail: detail}}})
			}
			name := lastSegment(ad.Source)
			if ad.Boot && !stopped(l.inst.Status) {
				return fmt.Errorf("disk %s is the boot disk of instance %s, which is %s: a boot disk is detached from a stopped instance; stop it first (`polyctl gcp compute instance stop %s`)",
					name, l.label(), l.inst.Status, l.name())
			}
			rt.Infof("disk %s %s", name, l.target().Via())
			rt.Infof("  attached to  %s (%s) as %s", l.name(), l.inst.Status, attachmentText(ad))
			if ad.AutoDelete {
				rt.Infof("  once detached, it is no longer deleted with the instance")
			}
			if l.inst.Status == statusRunning {
				rt.Infof("Unmount the disk inside the instance first: detaching a mounted file system can lose data.")
			}
			res := "disk/" + name
			ch := platform.Change{Resource: res, Action: platform.Updated, ID: name, Detail: "detach from " + l.name()}
			if done, err := rt.WouldWrite(l.target(), ch); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Detach disk %s from instance %s?", name, l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; disk %s was not detached", platform.ErrNothingToDo, name)
			}
			wctx, cancel, conv := deadline(ctx, timeout, res, "detached")
			defer cancel()
			if err := l.c.detachDisk(wctx, l.zone, l.name(), ad.DeviceName, wait); err != nil {
				return conv(err)
			}
			switch {
			case !wait:
				rt.Infof("detachment of disk %s from instance %s requested", name, l.name())
			case ad.Boot:
				rt.Infof("instance %s has no boot disk now: attach one with `polyctl gcp compute instance attach-disk %s <disk> --boot` before you start it", l.name(), l.name())
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: []platform.Change{ch}})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	app.AddWaitFlags(cmd, &wf, true, app.DefaultWaitTimeout)
	return cmd
}

// attachedByRef is the disk the instance holds that is called ref, else
// the one whose device name is ref (a disk may be called as the device of
// another); nil for none.
func attachedByRef(in *compute.Instance, ref string) *compute.AttachedDisk {
	var byDevice *compute.AttachedDisk
	for _, ad := range in.Disks {
		switch {
		case ad == nil:
		case lastSegment(ad.Source) == ref:
			return ad
		case ad.DeviceName == ref && byDevice == nil:
			byDevice = ad
		}
	}
	return byDevice
}

// pickAttached asks which disk of the instance of l a command means, on a
// terminal.
func pickAttached(rt *app.Runtime, l *locatedInstance) (*compute.AttachedDisk, error) {
	var items []*compute.AttachedDisk
	for _, ad := range l.inst.Disks {
		if ad != nil && ad.Type != "SCRATCH" {
			items = append(items, ad)
		}
	}
	return app.PickOf(rt, app.Choice{Title: "Disk of " + l.name(), Arg: "<disk>", What: "disk attached to " + l.name()}, items,
		func(ad *compute.AttachedDisk) string {
			return prompt.Cells(lastSegment(ad.Source), strconv.FormatInt(ad.DiskSizeGb, 10)+"GB", attachmentText(ad))
		})
}
