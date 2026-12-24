package gcp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"slices"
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
	"github.com/gofika/polyctl/internal/secrets"
)

// instance reinstall puts a new system on an instance in place: a boot
// disk made from an image takes the place of the old one, and the
// instance keeps everything else (its IPs, tags, machine type, service
// account, labels, Shielded VM settings). The old disks are kept unless
// asked otherwise, and deleted only once the instance runs from the new
// one; a failure before that gives the instance its old disks back.

// windowsMetadata are the metadata keys only a Windows system reads:
// reinstall removes them once the new system runs.
var windowsMetadata = []string{"windows-keys", "windows-startup-script-*", "windows-shutdown-script-*", "sysprep-specialize-script-*"}

// The labels reinstall puts on the disks it detaches and keeps; the value
// is the name of the instance.
const (
	oldBootLabel  = "polyctl-old-boot-of"
	detachedLabel = "polyctl-detached-from"
)

// reinstallOptions are the flags of instance reinstall.
type reinstallOptions struct {
	zone, osName, osVersion, image, diskType, bootDiskName, scriptFile, sshUser string
	sshKeys, sshKeyFiles                                                        []string
	bootDiskSize                                                                int64
	snapshot, detachData, deleteOld, promoteIPs, start, learn, keepHostKeys     bool
	port                                                                        int
	timeout                                                                     time.Duration
	script                                                                      *metadataPair
}

func computeReinstallCmd(rt *app.Runtime) *cobra.Command {
	o := &reinstallOptions{}
	cmd := &cobra.Command{
		Use:   "reinstall <name|id>",
		Short: "Install a new system on an instance, keeping its IPs and settings",
		Long: help(docReinstall,
			`Install a Linux system on an instance from a new boot disk, made from the
image. The instance keeps its IPs, network tags, machine type, service
account, labels and Shielded VM settings; with integrity monitoring, the
first boot of the new system becomes its baseline.`,
			instanceArgHelp,
			`What it changes:
  - A running instance is stopped and started again from the new disk:
    a few minutes of downtime, more with --snapshot.
  - The old boot disk is detached and kept; --delete-old-boot-disk
    deletes it once the instance runs, after a snapshot of it.
  - --detach-data-disks detaches the other disks and keeps them.
  - The Windows items of the metadata go once the new system runs.
  - The host keys of the old system leave known_hosts (--keep-host-keys
    keeps them).
  - If a step fails, the instance gets its old disks back and runs again.`,
			`On a terminal:
  A missing --os is chosen from a list. A temporary external IP is
  offered to be made static first, and you confirm the reinstall.`,
			`In scripts:
  --os or --image and --yes are required, and --promote-ips when the
  external IP is temporary (exit code 2 without them).`),
		Example: `  # Debian 13 in place of Windows; the data disk detached, snapshots first
  polyctl gcp compute instance reinstall app-prod --os debian --os-version 13 \
    --detach-data-disks --snapshot --startup-script-file setup.sh

  # show the plan, change nothing
  polyctl gcp compute instance reinstall app-prod --os debian --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReinstall(cmd, rt, o, args)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.osName, "os", "", "system to install: "+strings.Join(linuxOS(), "|"))
	f.StringVar(&o.osVersion, "os-version", "", "release of --os, such as 13 or 24.04 (default: the latest)")
	f.StringVar(&o.image, "image", "", "image to install instead of --os: projects/<p>/global/images/<name> or .../family/<family>")
	f.Int64Var(&o.bootDiskSize, "boot-disk-size", 0, "size of the new boot disk in GB (default: the minimum of the image)")
	app.FlagValue(f, "boot-disk-size", "GB")
	f.StringVar(&o.diskType, "disk-type", "", "type of the new boot disk: "+strings.Join(diskTypes, "|")+" (default: as before)")
	f.StringVar(&o.bootDiskName, "boot-disk-name", "", "name of the new boot disk (default: <name>-boot, or <name>-boot-<date> when taken)")
	f.BoolVar(&o.snapshot, "snapshot", false, "snapshot the old boot disk, and the data disks it detaches, before the swap")
	f.BoolVar(&o.detachData, "detach-data-disks", false, "detach the other persistent disks of the instance and keep them")
	f.BoolVar(&o.deleteOld, "delete-old-boot-disk", false, "delete the old boot disk once the instance runs from the new one, after a snapshot")
	f.BoolVar(&o.promoteIPs, "promote-ips", false, "make temporary IPs static before the stop; --promote-ips=false keeps them temporary")
	f.StringVar(&o.scriptFile, "startup-script-file", "", "script the new system runs at every boot, as startup-script")
	app.FlagValue(f, "startup-script-file", "file")
	f.StringArrayVar(&o.sshKeys, "ssh-key", nil, "SSH public key itself, optionally as user:<key> (repeatable)")
	app.FlagValue(f, "ssh-key", "key")
	f.StringArrayVar(&o.sshKeyFiles, "ssh-key-file", nil, "file of SSH public keys; every key line is used (repeatable)")
	app.FlagValue(f, "ssh-key-file", "file")
	f.StringVar(&o.sshUser, "ssh-user", "", "user of the keys that have no user: prefix")
	f.BoolVar(&o.start, "start", false, "start the instance after the reinstall; --start=false leaves a running one stopped")
	f.IntVar(&o.port, "wait-port", 0, "after the start, wait until this TCP port accepts connections (22 for SSH)")
	f.BoolVar(&o.learn, "learn-integrity-policy", true, "with integrity monitoring, learn the baseline from the first boot of the new system")
	f.BoolVar(&o.keepHostKeys, "keep-host-keys", false, "leave the host keys of the old system in known_hosts")
	f.StringVar(&o.zone, "zone", "", instanceZoneFlag)
	f.DurationVar(&o.timeout, "timeout", app.DefaultWaitTimeout, stepTimeoutFlag+"; snapshots get at least 30m")
	_ = cmd.MarkFlagFilename("ssh-key-file", "pub")
	return cmd
}

// linuxOS are the values of --os reinstall takes: listedOS without
// windows.
func linuxOS() []string {
	var out []string
	for _, name := range listedOS() {
		if name != "windows" {
			out = append(out, name)
		}
	}
	return out
}

// errReinstallWindows refuses a Windows system as the one to install.
func errReinstallWindows() error {
	return fmt.Errorf("%w: reinstall installs Linux systems; for Windows Server, create an instance (`polyctl gcp compute instance create <name> --os windows`)", platform.ErrNotSupported)
}

// check validates the flags, before anything is read.
func (o *reinstallOptions) check(cmd *cobra.Command, rt *app.Runtime) error {
	switch {
	case o.osVersion != "" && o.osName == "":
		return app.UsageErrf("--os-version needs --os")
	case o.osName != "" && o.image != "":
		return app.UsageErrf("--os and --image are mutually exclusive: an instance runs one system")
	case o.osName == "" && o.image == "" && !rt.Interactive():
		return app.UsageErrf("--os or --image is required: the system to install")
	}
	if o.osName != "" {
		if _, ok := osImageProjects[o.osName]; !ok {
			return app.UsageErrf("--os %q is not supported (supported: %s)", o.osName, strings.Join(linuxOS(), ", "))
		}
		if o.osName == "windows" {
			return errReinstallWindows()
		}
	}
	if o.image != "" {
		project, _, _, err := parseImagePath(o.image)
		if err != nil {
			return err
		}
		if project == osImageProjects["windows"] {
			return errReinstallWindows()
		}
	}
	if o.diskType != "" && !slices.Contains(diskTypes, o.diskType) {
		return app.UsageErrf("--disk-type %q: expected one of %s", o.diskType, strings.Join(diskTypes, ", "))
	}
	if o.bootDiskSize < 0 || cmd.Flags().Changed("boot-disk-size") && o.bootDiskSize == 0 {
		return app.UsageErrf("--boot-disk-size must be a positive number of GB")
	}
	if o.bootDiskName != "" {
		if err := checkComputeName(o.bootDiskName, "--boot-disk-name"); err != nil {
			return err
		}
	}
	if o.timeout <= 0 {
		return app.UsageErrf("--timeout must be a positive duration, got %s", o.timeout)
	}
	if o.port < 0 || o.port > 65535 {
		return app.UsageErrf("--wait-port must be a TCP port (1-65535), got %d", o.port)
	}
	if _, err := collectSSHKeys(o.sshKeys, o.sshKeyFiles, nil, o.sshUser); err != nil {
		return err
	}
	if o.scriptFile != "" {
		p, err := readScriptFile(o.scriptFile)
		if err != nil {
			return err
		}
		p.key = startupScriptKey
		o.script = &p
	}
	return nil
}

// reinstall is a reinstall being planned and run: what the instance had,
// and what the steps changed so far, for the rollback.
type reinstall struct {
	rt *app.Runtime
	o  *reinstallOptions
	l  *locatedInstance
	// orig is the status of the instance before; start says it runs at
	// the end.
	orig  string
	start bool
	// watch follows the first boot of the new system, to learn its
	// integrity baseline from it (nil: none is learnt).
	watch *bootWatch
	// oldAD is the old boot disk as the instance held it, oldDisk the disk.
	oldAD      *compute.AttachedDisk
	oldDisk    *compute.Disk
	wasWindows bool
	img        imageChoice
	// newDisk is the disk to create, newAD how it is attached.
	newDisk *compute.Disk
	newAD   *compute.AttachedDisk
	// detach are the data disks to detach; stay names those that stay.
	detach []*compute.AttachedDisk
	stay   []string
	// snaps maps a disk to the name of its snapshot, in snapOrder.
	snaps     map[string]string
	snapOrder []string
	// changing are the temporary external IPs the stop changes.
	changing []string
	// keys go into the ssh-keys metadata; before holds the metadata
	// values the swap writes, as they were (nil: absent), for the
	// rollback; cleanup are the Windows keys removed after it.
	keys    []sshKey
	before  map[string]*string
	cleanup []string
	// hostKeys are the entries of known_hosts the reinstall removes.
	hostKeys []*hostKeyRemoval
	plan     platform.Plan
	// inserting says the new disk was asked for, created that it exists,
	// began that a step changed the instance, swapped that it runs (or is
	// ready to run) from the new disk, deleted that the old boot disk is
	// deleted.
	inserting, created, began, swapped, deleted bool
}

func runReinstall(cmd *cobra.Command, rt *app.Runtime, o *reinstallOptions, args []string) error {
	ctx := cmd.Context()
	if err := o.check(cmd, rt); err != nil {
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
	r := &reinstall{rt: rt, o: o, l: l, orig: l.inst.Status, snaps: map[string]string{}, before: map[string]*string{}}
	if err := r.read(ctx, cmd); err != nil {
		return err
	}
	if err := r.build(ctx, cmd); err != nil {
		return err
	}
	r.summary()
	if !rt.DryRun() {
		ok, err := rt.Confirm(ctx, r.question(), false)
		if err != nil {
			return err
		}
		if !ok {
			return platform.Declinedf("instance %s was not changed", l.name())
		}
	}
	return r.run(ctx)
}

// managedBy is the managed instance group that created an instance (its
// created-by metadata), "" for none.
func managedBy(in *compute.Instance) string {
	v, _ := metadataValue(in.Metadata, "created-by")
	if strings.Contains(v, "/instanceGroupManagers/") {
		return lastSegment(v)
	}
	return ""
}

// read checks that the instance can be reinstalled, and reads its boot
// disk and the image.
func (r *reinstall) read(ctx context.Context, cmd *cobra.Command) error {
	l, o, rt := r.l, r.o, r.rt
	if mig := managedBy(l.inst); mig != "" {
		return fmt.Errorf("instance %s belongs to the managed instance group %s, which makes its instances from a template: change the template instead", l.label(), mig)
	}
	if r.orig != statusRunning && !stopped(r.orig) {
		return fmt.Errorf("instance %s is %s: reinstall it once it is RUNNING or TERMINATED", l.label(), r.orig)
	}
	if r.oldAD = bootDisk(l.inst); r.oldAD == nil {
		return fmt.Errorf("instance %s has no boot disk: attach one with `polyctl gcp compute instance attach-disk %s <disk> --boot`", l.label(), l.name())
	}
	project, zone, oldName := diskPathParts(r.oldAD.Source)
	if project != l.c.project || zone != l.zone {
		return fmt.Errorf("the boot disk %s of instance %s is not a disk of its zone (a regional disk?): reinstall swaps zonal boot disks", resourceKey(r.oldAD.Source), l.label())
	}
	old, err := l.c.disk(ctx, l.zone, oldName)
	if err != nil {
		return err
	}
	r.oldDisk = old
	if k := old.DiskEncryptionKey; k != nil && k.Sha256 != "" {
		return fmt.Errorf("%w: the boot disk %s of instance %s is encrypted with a customer-supplied key, which a rollback could not attach again", platform.ErrNotSupported, old.Name, l.label())
	} else if k != nil && k.KmsKeyName != "" {
		rt.Infof("warning: the boot disk %s is encrypted with the Cloud KMS key %s; the new disk is encrypted with a Google-managed key", old.Name, k.KmsKeyName)
	}
	r.wasWindows = windowsLicensed(old.Licenses, old.GuestOsFeatures) || instanceWindows(l.inst)

	typ := lastSegment(l.inst.MachineType)
	mt, err := l.c.machineType(ctx, l.zone, typ)
	if err != nil && !errors.Is(err, platform.ErrInvalidInput) {
		return err
	}
	if o.osName == "" && o.image == "" {
		if o.osName, err = pickLinuxOS(rt); err != nil {
			return err
		}
	}
	if o.osName != "" {
		r.img, err = l.c.resolveImage(ctx, o.osName, o.osVersion, machineArch(mt), typ, l.zone)
	} else {
		r.img, err = l.c.explicitImage(ctx, o.image, func(s string) { rt.Infof("%s", s) })
	}
	if err != nil {
		return err
	}
	if r.img.Windows {
		return errReinstallWindows()
	}
	size := r.img.MinDiskGB
	if o.bootDiskSize > 0 {
		if o.bootDiskSize < r.img.MinDiskGB {
			return app.UsageErrf("--boot-disk-size %d is smaller than the %d GB image %s needs", o.bootDiskSize, r.img.MinDiskGB, r.img.Name)
		}
		size = o.bootDiskSize
	}
	diskType := o.diskType
	if diskType == "" {
		diskType = lastSegment(old.Type)
	}
	name := o.bootDiskName
	if name == "" {
		if name, err = newBootDiskName(ctx, l.c, l.zone, l.name()); err != nil {
			return err
		}
	} else if err := diskFree(ctx, l.c, l.zone, name); err != nil {
		return err
	}
	r.newDisk = &compute.Disk{Name: name, Type: "zones/" + l.zone + "/diskTypes/" + diskType, SizeGb: size, SourceImage: r.img.Path}
	fit := &compute.Disk{Name: name, Architecture: r.img.Arch, GuestOsFeatures: r.img.Features}
	if !r.img.FeaturesKnown {
		fit.GuestOsFeatures = old.GuestOsFeatures
		rt.Infof("warning: the guest OS features of image %s cannot be read: whether it boots with UEFI as disk %s does is not checked", r.img.Name, old.Name)
	}
	if err := l.c.bootFit(ctx, l, fit, old); err != nil {
		return fmt.Errorf("image %s cannot boot instance %s: %w", r.img.Name, l.name(), err)
	}
	r.newAD = &compute.AttachedDisk{Source: l.c.diskURL(l.zone, name), Boot: true, AutoDelete: r.oldAD.AutoDelete, DeviceName: r.oldAD.DeviceName,
		Mode: "READ_WRITE", Type: "PERSISTENT", Interface: r.oldAD.Interface}
	for _, ad := range l.inst.Disks {
		switch {
		case ad == nil || ad.Boot:
		case ad.Type == "SCRATCH":
			r.stay = append(r.stay, "local SSD "+ad.DeviceName)
		case o.detachData:
			r.detach = append(r.detach, ad)
		default:
			r.stay = append(r.stay, lastSegment(ad.Source))
		}
	}
	r.start = r.orig == statusRunning
	if cmd.Flags().Changed("start") {
		r.start = o.start
	}
	if o.learn && r.start && shieldedOf(l.inst).integrity {
		r.watch = &bootWatch{l: l}
	}
	if o.deleteOld && !r.start {
		return app.UsageErrf("--delete-old-boot-disk deletes the old boot disk once instance %s runs from the new disk, which it does not without --start: pass --start, or delete disk %s later (`polyctl gcp compute disk delete %s`)",
			l.name(), old.Name, old.Name)
	}
	return r.checkDataKeys(ctx)
}

// checkDataKeys refuses a data disk encrypted with a customer-supplied
// key, which polyctl does not take: a rollback attaches a detached one
// again, and an instance starts with one attached, only when given the
// key. One that stays on an instance that stays stopped needs none.
func (r *reinstall) checkDataKeys(ctx context.Context) error {
	l := r.l
	if !r.o.detachData && !r.start && r.orig != statusRunning {
		return nil
	}
	for _, ad := range l.inst.Disks {
		if ad == nil || ad.Boot || ad.Type == "SCRATCH" {
			continue
		}
		d, err := l.c.sourceDisk(ctx, ad.Source)
		if err != nil {
			return err
		}
		if k := d.DiskEncryptionKey; k == nil || k.Sha256 == "" {
			continue
		}
		why := "the instance starts with it attached only when given the key"
		if r.o.detachData {
			why = "a rollback attaches it again only when given the key"
		}
		return fmt.Errorf("%w: disk %s of instance %s is encrypted with a customer-supplied key, which polyctl does not take, and %s: detach it first (`polyctl gcp compute instance detach-disk %s %s`)",
			platform.ErrNotSupported, d.Name, l.label(), why, l.name(), d.Name)
	}
	return nil
}

// pickLinuxOS asks for the system to install on a terminal.
func pickLinuxOS(rt *app.Runtime) (string, error) {
	var opts []prompt.Option
	for _, name := range linuxOS() {
		opts = append(opts, prompt.Option{Label: prompt.Cells(name, "the latest image of "+osImageProjects[name]), Value: name})
	}
	return rt.Choose(app.Choice{Title: "System to install", Options: opts, Default: "debian", Arg: "--os"})
}

// newBootDiskName is the name of the new boot disk of an instance:
// <name>-boot, else <name>-boot-<date>, else with the time too, the first
// the zone does not hold.
func newBootDiskName(ctx context.Context, c *client, zone, instance string) (string, error) {
	now := instanceClock.Now().UTC()
	var tried []string
	for _, suffix := range []string{"-boot", "-boot-" + now.Format("20060102"), "-boot-" + now.Format("20060102-150405")} {
		name := withSuffix(instance, suffix)
		_, err := c.disk(ctx, zone, name)
		if absent(err) {
			return name, nil
		}
		if err != nil {
			return "", err
		}
		tried = append(tried, name)
	}
	return "", fmt.Errorf("disks %s exist in %s: pass --boot-disk-name", strings.Join(tried, ", "), c.at(zone))
}

// build plans the reinstall; a terminal asks what the flags leave open.
func (r *reinstall) build(ctx context.Context, cmd *cobra.Command) error {
	l, o := r.l, r.o
	if err := r.ipSteps(ctx, cmd); err != nil {
		return err
	}
	if err := r.loginKeys(ctx); err != nil {
		return err
	}
	md := l.inst.Metadata
	if o.script == nil {
		if v, ok := metadataValue(md, startupScriptKey); ok {
			r.rt.Infof("note: the instance keeps its startup-script (%s): the new system runs it at every boot", byteSize(len(v)))
		}
	}
	if r.wasWindows && md != nil {
		for _, it := range md.Items {
			if it != nil && windowsKey(it.Key) {
				r.cleanup = append(r.cleanup, it.Key)
			}
		}
	}
	name := l.name()
	newName := r.newDisk.Name
	desc := fmt.Sprintf("%dGB %s, image %s", r.newDisk.SizeGb, lastSegment(r.newDisk.Type), r.img.Name)
	r.plan.Add(platform.Step{Resource: "disk/" + newName, Action: platform.Created, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		wctx, cancel, conv := deadline(ctx, o.timeout, "disk/"+newName, "created")
		defer cancel()
		r.inserting = true
		if err := l.c.insertDisk(wctx, l.zone, r.newDisk, true); err != nil {
			return platform.Change{}, conv(err)
		}
		r.created = true
		return platform.Change{}, nil
	}})
	if r.orig == statusRunning {
		r.plan.Add(platform.Step{Resource: l.resource() + "/stop", Action: platform.Updated, Desc: "stop", Apply: func(ctx context.Context) (platform.Change, error) {
			r.began = true
			if r.watch != nil && l.inst.Status != statusStopping {
				r.watch.mark(ctx)
			}
			if err := r.stop(ctx, l.inst.Status); err != nil {
				return platform.Change{}, err
			}
			return platform.Change{Detail: "stop; " + l.inst.Status}, nil
		}})
	}
	if o.snapshot || o.deleteOld && !cmd.Flags().Changed("snapshot") {
		r.addSnapshot(r.oldDisk.Name, r.oldDisk.SizeGb, "the old boot disk")
	}
	if o.snapshot {
		for _, ad := range r.detach {
			r.addSnapshot(lastSegment(ad.Source), ad.DiskSizeGb, "a data disk it detaches")
		}
	}
	for _, ad := range append(append([]*compute.AttachedDisk(nil), r.detach...), r.oldAD) {
		dn, device := lastSegment(ad.Source), ad.DeviceName
		what := attachmentText(ad)
		if ad.Boot {
			what = "the old boot disk"
		}
		r.plan.Add(platform.Step{Resource: "disk/" + dn, Action: platform.Updated, Desc: "detach from " + name + " (" + what + ")", Apply: func(ctx context.Context) (platform.Change, error) {
			r.began = true
			wctx, cancel, conv := deadline(ctx, o.timeout, "disk/"+dn, "detached")
			defer cancel()
			return platform.Change{}, conv(l.c.detachDisk(wctx, l.zone, name, device, true))
		}})
	}
	r.plan.Add(platform.Step{Resource: "disk/" + newName, Action: platform.Updated, Desc: "attach to " + name + " as " + attachmentText(r.newAD), Apply: func(ctx context.Context) (platform.Change, error) {
		r.began = true
		wctx, cancel, conv := deadline(ctx, o.timeout, "disk/"+newName, "attached")
		defer cancel()
		return platform.Change{}, conv(l.c.attachDisk(wctx, l.zone, name, r.newAD, true))
	}})
	if len(r.keys) > 0 {
		r.addMetadata(sshKeysItem, fmt.Sprintf("add %s: %s", output.Count(len(r.keys), "SSH key", "SSH keys"), keyUsers(r.keys)), func(md *compute.Metadata) bool {
			cur, _ := metadataValue(md, sshKeysItem)
			have := metadataKeys(md)
			var lines []string
			if strings.TrimSpace(cur) != "" {
				lines = append(lines, strings.TrimRight(cur, "\n"))
			}
			added := false
			for _, k := range r.keys {
				if !k.presentIn(have) {
					lines = append(lines, k.Line())
					added = true
				}
			}
			if added {
				setMetadataItem(md, sshKeysItem, strings.Join(lines, "\n"))
			}
			return added
		})
	}
	if s := o.script; s != nil {
		detail := byteSize(len(s.value)) + ", from " + s.from
		r.addMetadata(startupScriptKey, detail, func(md *compute.Metadata) bool {
			if cur, ok := metadataValue(md, startupScriptKey); ok && cur == s.value {
				return false
			}
			setMetadataItem(md, startupScriptKey, s.value)
			return true
		})
	}
	if r.start {
		r.plan.Add(platform.Step{Resource: l.resource() + "/start", Action: platform.Updated, Desc: "start from disk " + newName, Apply: func(ctx context.Context) (platform.Change, error) {
			r.began = true
			if err := r.startInstance(ctx); err != nil {
				return platform.Change{}, err
			}
			return platform.Change{Detail: "start; " + l.inst.Status}, nil
		}})
	}
	// The swap ends with the last of the steps above: once it succeeds,
	// the instance runs (or is ready to run) from the new disk, and the
	// steps below may delete what it had.
	last := &r.plan.Steps[len(r.plan.Steps)-1]
	apply := last.Apply
	last.Apply = func(ctx context.Context) (platform.Change, error) {
		ch, err := apply(ctx)
		if err == nil {
			r.swapped = true
		}
		return ch, err
	}
	for _, key := range r.cleanup {
		r.plan.Add(platform.Step{Resource: metadataResource(l, key), Action: platform.Deleted, Desc: "a key of the Windows system", ContinueOnError: true,
			Apply: func(ctx context.Context) (platform.Change, error) {
				return platform.Change{}, l.c.editInstanceMetadata(ctx, l.zone, name, func(md *compute.Metadata) bool {
					n := len(md.Items)
					deleteMetadataItem(md, key)
					return len(md.Items) != n
				})
			}})
	}
	if o.deleteOld {
		r.plan.Add(r.deleteOldStep())
	} else {
		r.plan.Add(r.labelStep(r.oldDisk.Name, oldBootLabel))
	}
	for _, ad := range r.detach {
		r.plan.Add(r.labelStep(lastSegment(ad.Source), detachedLabel))
	}
	if !o.keepHostKeys {
		if err := r.hostKeySteps(ctx); err != nil {
			return err
		}
	}
	if r.watch != nil {
		r.plan.Add(learnStep(r.rt, l, r.watch, o.port, o.timeout))
	}
	return nil
}

// hostKeySteps plan the removal of the host keys of the old system from
// known_hosts (oldHostKeys), once the instance runs from the new disk; a
// removal that fails is a warning. When polyctl cannot look for them, a
// warning names the commands that remove them; without ssh and without
// ~/.ssh/known_hosts there is nothing to look for.
func (r *reinstall) hostKeySteps(ctx context.Context) error {
	rt, l := r.rt, r.l
	rms, err := oldHostKeys(ctx, rt, l.inst, nil)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var missing *toolMissingError
		if errors.As(err, &missing) {
			if _, serr := os.Stat(platform.ExpandHome("~/.ssh/known_hosts")); serr != nil {
				return nil
			}
		}
		rt.Infof("warning: cannot look for the host keys of the old system in known_hosts (%v): remove them by hand (`%s`)", err, hostKeyCommands(l.inst))
		return nil
	}
	r.hostKeys = rms
	for _, rm := range rms {
		r.plan.Add(platform.Step{Resource: "known-host/" + rm.name, Action: platform.Deleted, Desc: rm.detail(), Apply: func(ctx context.Context) (platform.Change, error) {
			if err := rm.apply(ctx); err != nil {
				if errors.Is(err, context.Canceled) {
					return platform.Change{}, err
				}
				rt.Infof("warning: %s stays in %s: %v", rm.what(), app.HomeRelative(rm.file), err)
				return platform.Change{Action: platform.Skipped, Detail: "not removed: " + err.Error()}, nil
			}
			return platform.Change{}, nil
		}})
	}
	return nil
}

// windowsKey reports a metadata key of windowsMetadata.
func windowsKey(key string) bool {
	for _, p := range windowsMetadata {
		if ok, _ := path.Match(p, key); ok {
			return true
		}
	}
	return false
}

// keyUsers names the users of keys: "ops, deploy".
func keyUsers(keys []sshKey) string {
	var users []string
	for _, k := range keys {
		if !slices.Contains(users, k.User) {
			users = append(users, k.User)
		}
	}
	return strings.Join(users, ", ")
}

// ipSteps adds the rows of the IPs address promote makes static (the
// internal IP of nic0, the first external IP): unchanged for a static
// one, while a temporary one is made static first when promote says so. A
// temporary external IP changes with the stop, so a script decides with
// --promote-ips and a terminal asks; a temporary internal one stays with
// the instance through the stop. The other temporary external IPs are a
// warning.
func (r *reinstall) ipSteps(ctx context.Context, cmd *cobra.Command) error {
	l, rt := r.l, r.rt
	list, err := l.c.listAddresses(ctx, l.region())
	if err != nil {
		return err
	}
	internal, external := ips(l.inst)
	tmpExt := external != "" && addressByIP(list, external, addrExternal) == nil
	tmpInt := internal != "" && addressByIP(list, internal, addrInternal) == nil
	for _, ni := range l.inst.NetworkInterfaces {
		for _, ac := range ni.AccessConfigs {
			if ac == nil || ac.NatIP == "" || ac.NatIP == external || addressByIP(list, ac.NatIP, addrExternal) != nil {
				continue
			}
			r.changing = append(r.changing, ac.NatIP)
			rt.Infof("warning: the temporary external IP %s of network interface %s changes when the instance stops: polyctl makes only the first external IP (%s) static", ac.NatIP, ni.Name, external)
		}
	}
	promote := false
	switch {
	case !tmpExt && !tmpInt:
		promote = true // the rows say they are static already
	case cmd.Flags().Changed("promote-ips"):
		promote = r.o.promoteIPs
	case !tmpExt:
	case !rt.Interactive():
		return app.UsageErrf("the external IP %s of instance %s is temporary and changes when the reinstall stops the instance: pass --promote-ips to make it static first, or --promote-ips=false to let it change",
			external, l.name())
	case rt.DryRun():
		promote = true
		rt.Infof("note: the external IP %s is temporary: a run asks whether to make it static first (--promote-ips answers it)", external)
	default:
		if promote, err = rt.Confirm(ctx, fmt.Sprintf("The external IP %s of instance %s is temporary and changes when the instance stops. Make it static first?", external, l.label()), true); err != nil {
			return err
		}
	}
	if promote {
		steps, err := promoteSteps(ctx, rt, l, true, false, func(s string) { rt.Infof("%s", s) })
		if err != nil {
			return err
		}
		for _, s := range steps {
			r.plan.Add(s)
		}
		return nil
	}
	for _, ip := range []struct {
		ip, typ string
		tmp     bool
	}{{external, addrExternal, tmpExt}, {internal, addrInternal, tmpInt}} {
		switch {
		case ip.ip == "":
		case !ip.tmp:
			a := addressByIP(list, ip.ip, ip.typ)
			r.plan.Add(platform.Step{Resource: "address/" + a.Name, Action: platform.Unchanged, ID: ip.ip, Desc: ip.ip + " already static"})
		case ip.typ == addrExternal:
			r.changing = append([]string{ip.ip}, r.changing...)
			rt.Infof("warning: the external IP %s is temporary: the instance gets another one when it starts", ip.ip)
		default:
			rt.Infof("note: the internal IP %s is temporary; the instance keeps it through the stop", ip.ip)
		}
	}
	return nil
}

// loginKeys decides the SSH keys of the new system, as instance create
// does: the keys given (and defaults.gcp.ssh_keys) go into the ssh-keys
// metadata unless it, or the project's, holds them already. Without
// keys, the instance must hold some, or accept those of the project, or
// use OS Login; else a terminal offers a local key and a script stops.
func (r *reinstall) loginKeys(ctx context.Context) error {
	l, o, rt := r.l, r.o, r.rt
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	defKeys, err := cfg.DefaultStrings(l.profile, platform.GCP, "ssh_keys")
	if err != nil {
		return app.UsageErrf("config.yaml: %v", err)
	}
	keys, err := collectSSHKeys(o.sshKeys, o.sshKeyFiles, defKeys, o.sshUser)
	if err != nil {
		return err
	}
	md := l.inst.Metadata
	have := metadataKeys(md)
	blocked := projectKeysBlocked(md)
	var projectMD *compute.Metadata
	var projectErr error
	read := false
	readProject := func() (*compute.Metadata, error) {
		if !read {
			projectMD, projectErr = l.c.projectMetadata(ctx)
			read = true
		}
		return projectMD, projectErr
	}
	switch {
	case len(keys) > 0:
	case len(have) > 0:
		rt.Infof("note: no SSH key given: the instance keeps the %s of its ssh-keys metadata", output.Count(len(have), "SSH key", "SSH keys"))
	case osLoginEnabled(md):
		rt.Infof("note: no SSH key given: the instance enables OS Login (enable-oslogin=TRUE), so SSH access needs roles/compute.osLogin in IAM")
	default:
		var err error
		if blocked {
			err = app.UsageErrf("no SSH key given, the instance holds none, and its metadata blocks the SSH keys of the project (block-project-ssh-keys=TRUE): pass --ssh-key <public key> or --ssh-key-file <path>, or set defaults.gcp.ssh_keys")
		} else {
			err = checkProjectLogin(rt, readProject)
		}
		if err != nil {
			if !rt.Interactive() || !errors.Is(err, app.ErrUsage) {
				return err
			}
			pmd, _ := readProject()
			if keys, err = pickSSHKey(rt, o.sshUser, pmd); err != nil {
				return err
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	var projectKeys []metadataKey
	if pmd, err := readProject(); err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		rt.Infof("warning: cannot read the project metadata (%v): every key goes into the instance metadata", err)
	} else {
		if _, set := metadataValue(md, osLoginItem); osLoginEnabled(md) || !set && osLoginEnabled(pmd) {
			rt.Infof("warning: OS Login is enabled (enable-oslogin=TRUE): ssh-keys metadata is ignored, and SSH access needs roles/compute.osLogin in IAM")
		}
		if !blocked && !projectKeysBlocked(pmd) {
			projectKeys = metadataKeys(pmd)
		}
	}
	for _, k := range keys {
		switch {
		case k.presentIn(have):
			r.plan.Add(platform.Step{Resource: "ssh-key/" + k.User, Action: platform.Unchanged, Desc: "present in instance metadata (" + k.Key.Summary() + ")"})
		case k.presentIn(projectKeys):
			r.plan.Add(platform.Step{Resource: "ssh-key/" + k.User, Action: platform.Unchanged, Desc: "present in project metadata (" + k.Key.Summary() + ")"})
		default:
			r.keys = append(r.keys, k)
		}
	}
	return nil
}

// addMetadata adds the step that writes one metadata key before the swap
// ends; its value before is kept for the rollback.
func (r *reinstall) addMetadata(key, detail string, edit func(md *compute.Metadata) bool) {
	l := r.l
	action := platform.Created
	if v, ok := metadataValue(l.inst.Metadata, key); ok {
		r.before[key] = &v
		action = platform.Updated
	} else {
		r.before[key] = nil
	}
	r.plan.Add(platform.Step{Resource: metadataResource(l, key), Action: action, Desc: detail, Apply: func(ctx context.Context) (platform.Change, error) {
		r.began = true
		wctx, cancel, conv := deadline(ctx, r.o.timeout, metadataResource(l, key), "written")
		defer cancel()
		return platform.Change{}, conv(l.c.editInstanceMetadata(wctx, l.zone, l.name(), edit))
	}})
}

// addSnapshot adds the step that snapshots a disk, once the instance is
// stopped, and waits until the snapshot is READY.
func (r *reinstall) addSnapshot(disk string, sizeGB int64, what string) {
	l := r.l
	name := snapshotName(disk, r.snapOrder...)
	r.snaps[disk] = name
	r.snapOrder = append(r.snapOrder, name)
	desc := fmt.Sprintf("of disk %s (%dGB), %s", disk, sizeGB, what)
	r.plan.Add(platform.Step{Resource: "snapshot/" + name, Action: platform.Created, Desc: desc, Apply: func(ctx context.Context) (platform.Change, error) {
		s, err := l.c.takeSnapshot(ctx, l.zone, disk, name, "taken before instance "+l.name()+" was reinstalled", true, max(r.o.timeout, snapshotWaitTimeout))
		if err != nil {
			return platform.Change{}, err
		}
		return platform.Change{Detail: desc + "; " + s.Status}, nil
	}})
}

// labelStep labels a disk the reinstall keeps; a label that cannot be set
// is a warning.
func (r *reinstall) labelStep(disk, key string) platform.Step {
	l := r.l
	value := l.name()
	return platform.Step{Resource: "disk/" + disk, Action: platform.Updated, Desc: "label " + key + "=" + value, Apply: func(ctx context.Context) (platform.Change, error) {
		if err := l.c.setDiskLabel(ctx, l.zone, disk, key, value); err != nil {
			if errors.Is(err, context.Canceled) {
				return platform.Change{}, err
			}
			r.rt.Infof("warning: disk %s is kept without the label %s: %v", disk, key, err)
			return platform.Change{Action: platform.Skipped, Detail: "label " + key + " not set: " + err.Error()}, nil
		}
		return platform.Change{}, nil
	}}
}

// deleteOldStep deletes the old boot disk once the instance runs from the
// new one (it started: read rejects --delete-old-boot-disk without a
// start), and its snapshot, if one was asked for, is READY.
func (r *reinstall) deleteOldStep() platform.Step {
	l, old := r.l, r.oldDisk.Name
	snap := r.snaps[old]
	desc := "the old boot disk"
	if snap != "" {
		desc += "; snapshot " + snap + " keeps it"
	}
	return platform.Step{Resource: "disk/" + old, Action: platform.Deleted, Desc: desc, ContinueOnError: true, Apply: func(ctx context.Context) (platform.Change, error) {
		if !r.swapped || l.inst.Status != statusRunning {
			return platform.Change{Action: platform.Skipped, Detail: "kept: the instance does not run from the new disk"}, nil
		}
		if snap != "" {
			s, err := l.c.snapshot(ctx, snap)
			if err != nil {
				return platform.Change{}, err
			}
			if s.Status != snapshotReady {
				return platform.Change{Action: platform.Skipped, Detail: "kept: snapshot " + snap + " is " + s.Status}, nil
			}
		}
		wctx, cancel, conv := deadline(ctx, r.o.timeout, "disk/"+old, "deleted")
		defer cancel()
		if err := l.c.deleteDisk(wctx, l.zone, old, true); err != nil {
			return platform.Change{}, conv(err)
		}
		r.deleted = true
		return platform.Change{}, nil
	}}
}

// stop stops the instance (status is its status as known: a stopping one
// is only waited for) and waits until it is TERMINATED.
func (r *reinstall) stop(ctx context.Context, status string) error {
	return stopAndWait(ctx, r.rt, r.l, status, r.o.timeout)
}

// startInstance starts the instance and waits until it is RUNNING.
func (r *reinstall) startInstance(ctx context.Context) error {
	return startAndWait(ctx, r.rt, r.l, r.o.timeout, "")
}

// osText names what the reinstall installs: "debian 13
// (debian-13-trixie-v20261116)", or "image <name>".
func (r *reinstall) osText() string {
	if r.o.osName == "" {
		return "image " + r.img.Name
	}
	s := r.o.osName
	if r.o.osVersion != "" {
		s += " " + r.o.osVersion
	}
	return s + " (" + r.img.Name + ")"
}

// summary says what the reinstall does, on stderr, before it asks.
func (r *reinstall) summary() {
	l, rt, old := r.l, r.rt, r.oldDisk
	system := diskSystem(old.Licenses, old.GuestOsFeatures, old.SourceImage)
	rt.Infof("instance %s%s is %s, with %s on boot disk %s (%dGB %s)", l.name(), rt.Via(l.target()), r.orig, orUnknown(system), old.Name, old.SizeGb, lastSegment(old.Type))
	rt.Infof("  install        %s on a new boot disk %s (%dGB %s)", r.osText(), r.newDisk.Name, r.newDisk.SizeGb, lastSegment(r.newDisk.Type))
	fate := "detached and kept"
	if r.o.deleteOld {
		fate = "deleted once the instance runs from the new disk"
	}
	rt.Infof("  old boot disk  %s: %s%s", old.Name, fate, r.snapNote(old.Name))
	for _, ad := range r.detach {
		rt.Infof("  data disk      %s: detached and kept%s", lastSegment(ad.Source), r.snapNote(lastSegment(ad.Source)))
	}
	for _, d := range r.stay {
		rt.Infof("  data disk      %s: stays attached; mount it in the new system yourself", d)
	}
	internal, external := ips(l.inst)
	var tags []string
	if l.inst.Tags != nil {
		tags = l.inst.Tags.Items
	}
	keptIPs := "IPs " + orNone(internal) + ", " + orNone(external)
	if slices.Contains(r.changing, external) {
		keptIPs = "internal IP " + orNone(internal)
	}
	rt.Infof("  kept           %s; network tags %s; machine type %s; service account %s", keptIPs, orNone(strings.Join(tags, ", ")),
		lastSegment(l.inst.MachineType), orNone(serviceAccountOf(l.inst)))
	switch len(r.changing) {
	case 0:
	case 1:
		rt.Infof("  changes        the temporary external IP %s: the instance gets another one when it starts", r.changing[0])
	default:
		rt.Infof("  changes        the temporary external IPs %s: the instance gets others when it starts", strings.Join(r.changing, ", "))
	}
	switch {
	case r.orig == statusRunning && r.start:
		rt.Infof("  downtime       from the stop to the start: a few minutes, more for snapshots (taken while it is stopped)")
	case r.orig == statusRunning:
		rt.Infof("  stays stopped  (--start=false)")
	case r.start:
		rt.Infof("  starts         from the new disk (--start)")
	}
	switch {
	case r.watch != nil:
		rt.Infof("  integrity      a new baseline, learnt once the new system has booted (Shielded VM)")
	case shieldedOf(l.inst).integrity && r.start:
		rt.Infof("  integrity      the baseline of the old system stays (--learn-integrity-policy=false)")
	}
	if len(r.hostKeys) > 0 {
		var names, files []string
		for _, rm := range r.hostKeys {
			if !slices.Contains(names, rm.name) {
				names = append(names, rm.name)
			}
			if f := app.HomeRelative(rm.file); !slices.Contains(files, f) {
				files = append(files, f)
			}
		}
		rt.Infof("  host keys      the old ones of %s leave %s", strings.Join(names, ", "), strings.Join(files, ", "))
	}
}

// snapNote says the snapshot of a disk is taken first.
func (r *reinstall) snapNote(disk string) string {
	if s := r.snaps[disk]; s != "" {
		return ", snapshot " + s + " first"
	}
	return ""
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown system"
	}
	return s
}

// serviceAccountOf is the e-mail of the service account of an instance.
func serviceAccountOf(in *compute.Instance) string {
	if len(in.ServiceAccounts) > 0 && in.ServiceAccounts[0] != nil {
		return in.ServiceAccounts[0].Email
	}
	return ""
}

// question is the confirmation of the reinstall.
func (r *reinstall) question() string {
	q := fmt.Sprintf("Reinstall instance %s with %s?", r.l.label(), r.osText())
	if r.orig == statusRunning {
		q += " It stops, and is unavailable until it runs again from the new disk."
	}
	return q
}

// run runs the plan and prints its report; a failure before the instance
// runs from the new disk is rolled back first.
func (r *reinstall) run(ctx context.Context) error {
	rt, l := r.rt, r.l
	began := time.Now()
	if !rt.DryRun() {
		if err := r.recheck(ctx); err != nil {
			return err
		}
	}
	if touchesAddresses(&r.plan) {
		defer addressesChanged(ctx, rt, l.profile)
	}
	rep, err := rt.RunPlan(ctx, l.target(), &r.plan)
	if err != nil && r.began && !r.swapped && !rep.DryRun {
		rt.Infof("the reinstall failed: %v", err)
		changes, rerr := r.rollback(ctx)
		rep.Changes = append(rep.Changes, changes...)
		if rerr != nil {
			err = fmt.Errorf("%w; the rollback failed too: %v", err, rerr)
		} else {
			err = fmt.Errorf("%w; rolled back: instance %s has its old disks again", err, l.name())
		}
	}
	if rerr := rt.RenderReport(rep); rerr != nil && err == nil {
		err = rerr
	}
	rt.EnsureFailed(ctx, "gcp.compute.instance.reinstall", rep, err)
	if rep.DryRun {
		return err
	}
	if !r.swapped {
		r.noteNewDisk(ctx)
		return err
	}
	r.report(ctx, began)
	if perr := waitPortAfter(ctx, rt, l, r.o.port); perr != nil {
		return errors.Join(err, perr)
	}
	return err
}

// noteNewDisk names the new disk a reinstall that failed leaves behind:
// one it created, or one whose create was cut short (Ctrl-C, --timeout)
// but went through all the same.
func (r *reinstall) noteNewDisk(ctx context.Context) {
	name := r.newDisk.Name
	if !r.created {
		if !r.inserting {
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, err := r.l.c.disk(ctx, r.l.zone, name)
		switch {
		case absent(err):
			return
		case err != nil:
			r.rt.Infof("note: the create of the new disk %s was cut short, and the disk cannot be read (%v): `polyctl gcp compute disk get %s` tells whether it exists", name, err, name)
			return
		}
	}
	r.rt.Infof("note: the new disk %s is kept: delete it with `polyctl gcp compute disk delete %s`", name, name)
}

// recheck reads the instance again before the first change: one whose
// status or disks changed since the plan was made (while the question
// waited, say) ends the run before anything is written.
func (r *reinstall) recheck(ctx context.Context) error {
	l := r.l
	in, err := l.c.getInstance(ctx, l.zone, l.name())
	if err != nil {
		return err
	}
	what := ""
	switch {
	case in.Status != r.orig && !(stopped(in.Status) && stopped(r.orig)):
		what = fmt.Sprintf("it is %s now, not %s", in.Status, r.orig)
	case diskLayout(in) != diskLayout(l.inst):
		what = "its disks are not those of the plan"
	}
	if what != "" {
		return fmt.Errorf("instance %s changed since the plan: %s; nothing was changed, run the reinstall again", l.label(), what)
	}
	l.inst = in
	return nil
}

// diskLayout says how an instance holds its disks: the source, device
// name and boot flag of each.
func diskLayout(in *compute.Instance) string {
	var parts []string
	for _, ad := range in.Disks {
		if ad != nil {
			parts = append(parts, fmt.Sprintf("%s|%s|%t", resourceKey(ad.Source), ad.DeviceName, ad.Boot))
		}
	}
	return strings.Join(parts, ",")
}

// report says, after the swap, what the instance has now and what was
// kept, and forgets the login of the Windows system it ran.
func (r *reinstall) report(ctx context.Context, began time.Time) {
	rt, l := r.rt, r.l
	l.reread(ctx, rt)
	if r.wasWindows {
		rt.ForgetCredentials(ctx, secrets.Ref{Platform: platform.GCP, Profile: l.profile, Location: l.zone, InstanceID: strconv.FormatUint(l.inst.Id, 10)})
	}
	rt.Infof("instance %s reinstalled with %s%s (%s, after %s)", l.name(), r.osText(), rt.Via(l.target()), l.inst.Status, time.Since(began).Round(time.Second))
	rt.Infof("  boot disk  %s (%dGB %s)", r.newDisk.Name, r.newDisk.SizeGb, lastSegment(r.newDisk.Type))
	list, _ := l.c.listAddresses(ctx, l.region())
	named := func(ip, typ string) string {
		switch a := addressByIP(list, ip, typ); {
		case ip == "":
			return "none"
		case a != nil:
			return ip + " (" + a.Name + ")"
		}
		return ip + " (temporary)"
	}
	internal, external := ips(l.inst)
	rt.Infof("  IPs        internal %s, external %s", named(internal, addrInternal), named(external, addrExternal))
	var tags []string
	if l.inst.Tags != nil {
		tags = l.inst.Tags.Items
	}
	rt.Infof("  tags       %s", orNone(strings.Join(tags, ", ")))
	var kept []string
	if !r.deleted {
		kept = append(kept, r.oldDisk.Name+" (the old boot disk)")
	}
	for _, ad := range r.detach {
		kept = append(kept, lastSegment(ad.Source)+" (detached)")
	}
	if len(kept) > 0 {
		rt.Infof("  kept       disks %s", strings.Join(kept, ", "))
	}
	if len(r.snapOrder) > 0 {
		rt.Infof("  snapshots  %s", strings.Join(r.snapOrder, ", "))
	}
	if l.inst.Status == statusRunning {
		if _, ok := metadataValue(l.inst.Metadata, startupScriptKey); ok {
			rt.Infof("note: the startup script runs as the system boots: `polyctl gcp compute instance serial-output %s --follow` shows its output", l.name())
		}
	}
	if r.watch == nil && shieldedOf(l.inst).integrity {
		when := "once it has booted"
		if l.inst.Status != statusRunning {
			when = "once it runs and has booted"
		}
		rt.Infof("note: instance %s monitors its boot integrity (Shielded VM): the boots of the new system fail the baseline of the old one until it learns one, %s: %s",
			l.name(), when, learnLater(l))
	}
}

// fix is one step of a rollback: its row, and the command that does it by
// hand.
type fix struct {
	res, detail, command string
	run                  func(ctx context.Context) error
}

// rollback gives the instance back what it had before a reinstall that
// failed before the instance ran from the new disk: its old boot disk and
// data disks, attached as they were, the metadata the reinstall wrote,
// and a running state if it ran. It goes on when the command was
// interrupted, and deletes nothing. It first waits for what an
// interrupted step left running (an attach, a metadata write, a stop),
// and prints the commands that do the same by hand before it starts: a
// second Ctrl-C ends polyctl at once. A step that fails ends it, and the
// commands that finish it are printed again.
func (r *reinstall) rollback(ctx context.Context) ([]platform.Change, error) {
	ctx = context.WithoutCancel(ctx)
	rt, l, c := r.rt, r.l, r.l.c
	zone, name := l.zone, l.name()
	instanceKey := "projects/" + c.project + "/zones/" + zone + "/instances/" + name
	if err := c.waitPending(ctx, zone, r.o.timeout, instanceKey, resourceKey(c.diskURL(zone, r.newDisk.Name))); err != nil {
		rt.Infof("warning: cannot wait for the operations still running on instance %s: %v", name, err)
	}
	in, err := c.getInstance(ctx, zone, name)
	if err == nil && !settled(in.Status) {
		in, err = c.waitSettled(ctx, zone, name, r.o.timeout)
	}
	if err != nil {
		rt.Infof("the rollback cannot read instance %s (%v); these commands give it its old disks back:", name, err)
		for _, f := range r.rollbackFixes(nil) {
			rt.Infof("  %s", f.command)
		}
		return nil, fmt.Errorf("read instance %s: %w", name, err)
	}
	l.inst = in
	fixes := r.rollbackFixes(in)
	if len(fixes) > 0 {
		rt.Infof("rolling back: instance %s gets its old disks back; if this is cut short, these commands finish it:", name)
		for _, f := range fixes {
			rt.Infof("  %s", f.command)
		}
	}
	var out []platform.Change
	for i, f := range fixes {
		wctx, cancel, conv := deadline(ctx, r.o.timeout, f.res, f.detail)
		err := conv(f.run(wctx))
		cancel()
		if err != nil {
			out = append(out, platform.Change{Resource: f.res, Action: platform.Failed, Detail: "rollback: " + err.Error()})
			rt.Infof("the rollback stopped at: %s; to finish it:", f.detail)
			for _, g := range fixes[i:] {
				rt.Infof("  %s", g.command)
			}
			return out, err
		}
		out = append(out, platform.Change{Resource: f.res, Action: platform.Updated, Detail: "rollback: " + f.detail})
	}
	l.reread(ctx, rt)
	return out, nil
}

// rollbackFixes are the steps that give the instance, as in holds it, what
// it had: a stop when disks are to be swapped on a running instance, the
// new disk detached, the missing disks attached, the metadata restored
// and a start. With in nil (it could not be read), all of them.
func (r *reinstall) rollbackFixes(in *compute.Instance) []fix {
	l, c := r.l, r.l.c
	zone, name := l.zone, l.name()
	at := " --zone " + zone
	unknown := in == nil
	if unknown {
		in = &compute.Instance{}
	}
	newAD := attachedAs(in, c.diskURL(zone, r.newDisk.Name))
	if unknown {
		newAD = r.newAD
	}
	oldMissing := unknown || attachedAs(in, r.oldAD.Source) == nil
	var missing []*compute.AttachedDisk
	for _, ad := range r.detach {
		if unknown || attachedAs(in, ad.Source) == nil {
			missing = append(missing, ad)
		}
	}
	var fixes []fix
	if (newAD != nil || oldMissing || len(missing) > 0) && !stopped(in.Status) {
		status := in.Status
		fixes = append(fixes, fix{res: l.resource() + "/stop", detail: "stopped", command: "polyctl gcp compute instance stop " + name + at,
			run: func(ctx context.Context) error { return r.stop(ctx, status) }})
	}
	if newAD != nil {
		device := newAD.DeviceName
		fixes = append(fixes, fix{res: "disk/" + r.newDisk.Name, detail: "detached from " + name, command: "polyctl gcp compute instance detach-disk " + name + " " + r.newDisk.Name + at,
			run: func(ctx context.Context) error { return c.detachDisk(ctx, zone, name, device, true) }})
	}
	attach := func(ad *compute.AttachedDisk) {
		again := &compute.AttachedDisk{Source: resourceKey(ad.Source), Boot: ad.Boot, AutoDelete: ad.AutoDelete, DeviceName: ad.DeviceName,
			Mode: ad.Mode, Type: "PERSISTENT", Interface: ad.Interface}
		disk := lastSegment(ad.Source)
		command := "polyctl gcp compute instance attach-disk " + name + " " + disk
		if ad.Boot {
			command += " --boot"
		}
		if ad.AutoDelete {
			command += " --auto-delete"
		}
		command += " --device-name " + ad.DeviceName + at
		fixes = append(fixes, fix{res: "disk/" + disk, detail: "attached to " + name + " as " + attachmentText(again), command: command,
			run: func(ctx context.Context) error { return c.attachDisk(ctx, zone, name, again, true) }})
	}
	if oldMissing {
		attach(r.oldAD)
	}
	for _, ad := range missing {
		attach(ad)
	}
	keys := changedMetadata(in.Metadata, r.before)
	if unknown {
		keys = slices.Sorted(maps.Keys(r.before))
	}
	if len(keys) > 0 {
		fixes = append(fixes, fix{res: l.resource() + "/metadata", detail: "restored " + strings.Join(keys, ", "), command: r.restoreCommand(keys),
			run: func(ctx context.Context) error {
				return c.editInstanceMetadata(ctx, zone, name, func(md *compute.Metadata) bool { return restoreMetadata(md, r.before) })
			}})
	}
	if r.orig == statusRunning && (len(fixes) > 0 || in.Status != statusRunning) {
		fixes = append(fixes, fix{res: l.resource() + "/start", detail: "started", command: "polyctl gcp compute instance start " + name + at,
			run: r.startInstance})
	}
	return fixes
}

// restoreCommand is what gives the metadata keys their values back by
// hand: a remove for those the reinstall added, and for those it changed
// a set to the value they had.
func (r *reinstall) restoreCommand(keys []string) string {
	name, at := r.l.name(), " --zone "+r.l.zone
	var added, changed []string
	for _, k := range keys {
		if r.before[k] == nil {
			added = append(added, k)
		} else {
			changed = append(changed, k)
		}
	}
	var cmds []string
	if len(added) > 0 {
		cmds = append(cmds, "polyctl gcp compute instance metadata remove "+name+" "+strings.Join(added, " ")+at)
	}
	if len(changed) > 0 {
		cmds = append(cmds, "set the metadata "+strings.Join(changed, ", ")+" of instance "+name+" back to the values they had (`polyctl gcp compute instance metadata set`)")
	}
	return strings.Join(cmds, "; ")
}

// changedMetadata are the keys of before whose value md no longer has,
// sorted.
func changedMetadata(md *compute.Metadata, before map[string]*string) []string {
	var out []string
	for k, v := range before {
		cur, ok := metadataValue(md, k)
		if (v == nil) == ok || v != nil && cur != *v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// restoreMetadata gives the keys of before their values back in md
// (removing those that were absent); it reports a change.
func restoreMetadata(md *compute.Metadata, before map[string]*string) bool {
	keys := changedMetadata(md, before)
	for _, k := range keys {
		if v := before[k]; v != nil {
			setMetadataItem(md, k, *v)
		} else {
			deleteMetadataItem(md, k)
		}
	}
	return len(keys) > 0
}
