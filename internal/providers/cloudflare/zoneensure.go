package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// presetOptimized is the one preset of `zone ensure --preset`.
const presetOptimized = "optimized"

// presetItem is one setting of a preset: the value it converges to, and
// whether polyctl writes it on Enterprise zones only.
type presetItem struct {
	id         string
	want       string
	enterprise bool
}

// optimizedPreset is `--preset optimized`, in the order it is applied: the
// HTTPS settings come before the SSL mode, which is switched last. The
// Enterprise-only items are polyctl's policy, not a limit of the API: the
// API accepts ipv6=off and Argo on other plans too, and Argo is billed
// there.
func optimizedPreset(ssl string) []presetItem {
	return []presetItem{
		{id: "0rtt", want: "on"},
		{id: "early_hints", want: "on"},
		{id: "rum", want: "on"},
		{id: "response_buffering", want: "on", enterprise: true},
		{id: "ipv6", want: "off", enterprise: true},
		{id: settingArgo, want: "on", enterprise: true},
		{id: "always_use_https", want: "on"},
		{id: "automatic_https_rewrites", want: "on"},
		{id: "ssl", want: ssl},
	}
}

// zoneEnsure is one run of zone create / ensure.
type zoneEnsure struct {
	rt      *app.Runtime
	c       *Client
	profile string
	// account is where the zone is: the account of --account, else the
	// account of the zone found, else, for a missing zone, the account
	// zoneAccount tells.
	account string
	// only: the account was named for this call; the zone is looked for in
	// it alone, not in every enabled account.
	only   bool
	domain string
	create bool // zone create: an existing zone is an error
	// foundation: switch a new zone to advanced nameservers (Foundation
	// DNS), and, when foundationSet, an existing zone too. Only a zone on
	// the Enterprise plan is asked; any other is skipped without a request.
	foundation    bool
	foundationSet bool
	items         []presetItem

	z       *apiZone
	created bool // the zone was created by this run
	nsMoved bool // its nameservers changed (advanced nameservers switched on)
	wrote   bool
}

func (e *zoneEnsure) resource(sub string) string {
	if sub == "" {
		return "zone/" + e.domain
	}
	return "zone/" + e.domain + "/" + sub
}

func (e *zoneEnsure) report(changes []platform.Change) zoneReport {
	rep := zoneReport{
		Target:  zoneReportTarget{Platform: platform.Cloudflare, Profile: e.profile, AccountID: e.account},
		DryRun:  e.rt.DryRun(),
		Changes: changes,
	}
	if e.z != nil {
		rep.Zone = viewZone(e.z)
	} else {
		rep.Zone = &zoneView{ID: platform.Pending, Name: e.domain}
	}
	return rep
}

// find looks for the zone: in the named account alone, else in every
// enabled account of the login, since a domain may have a zone in more
// than one account and a second one must not be made next to the first.
func (e *zoneEnsure) find(ctx context.Context) ([]apiZone, error) {
	if e.only {
		return e.c.api.findZonesNamed(ctx, e.domain, e.account)
	}
	return e.c.api.zonesNamed(ctx, e.domain)
}

// elsewhere reports whether what is said about the zone the run found
// names its account: the account was not named for the call, and is not
// the one the login stores.
func (e *zoneEnsure) elsewhere() bool { return !e.only && e.account != e.c.api.accountID }

// run observes the zone, then creates it when it is missing (with
// advanced nameservers) and converges the settings, printing the report.
func (e *zoneEnsure) run(ctx context.Context, event string) error {
	zs, err := e.find(ctx)
	if err != nil {
		return err
	}
	switch {
	case len(zs) > 1 && e.create:
		held := make([]string, 0, len(zs))
		for _, z := range zs {
			held = append(held, fmt.Sprintf("%s in account %s", z.ID, accountLabel(z.Account.ID, z.Account.Name)))
		}
		return fmt.Errorf("zone %s already exists in %d accounts of profile %s (%s); use 'polyctl cloudflare zone ensure' with --account", e.domain, len(zs), e.profile, strings.Join(held, ", "))
	case len(zs) > 1:
		z, err := pickAmbiguousZone(e.rt, e.profile, e.domain, zs, false)
		if err != nil {
			return err
		}
		zs = []apiZone{*z}
	}
	if len(zs) > 0 {
		e.z = &zs[0]
		if acc := e.z.Account.ID; acc != "" {
			// The zone is reused where it is.
			e.account = acc
		}
		dropZoneNamed(ctx, e.rt, e.profile, e.domain, e.account, e.z.ID)
		storeZone(ctx, e.rt, e.profile, *e.z)
		if e.create {
			if e.elsewhere() {
				return fmt.Errorf("zone %s already exists in account %s of profile %s (id=%s); use 'polyctl cloudflare zone ensure'", e.domain, e.account, e.profile, e.z.ID)
			}
			return fmt.Errorf("zone %s already exists in profile %s (id=%s); use 'polyctl cloudflare zone ensure'", e.domain, e.profile, e.z.ID)
		}
	} else {
		// The inventory may remember a zone of that name that is gone,
		// in the accounts that were looked in.
		account := ""
		if e.only {
			account = e.account
		}
		dropZoneNamed(ctx, e.rt, e.profile, e.domain, account, "")
		if e.account == "" {
			if e.account, err = newZoneAccount(ctx, e.rt, e.c); err != nil {
				return err
			}
		}
	}

	var plan platform.Plan
	plan.Add(e.zoneSteps()...)
	changes, err := plan.Run(ctx, e.rt.DryRun())
	if err == nil && len(e.items) > 0 {
		var more []platform.Change
		more, err = e.settings(ctx)
		changes = append(changes, more...)
	}
	if e.wrote && !e.rt.DryRun() && e.z != nil {
		// Refresh the zone after the writes: its nameservers and status
		// are what the user acts on.
		if z, gerr := e.c.api.getZone(ctx, e.z.ID); gerr == nil {
			e.z = z
			storeZone(ctx, e.rt, e.profile, *z)
		}
	}
	rep := e.report(changes)
	showNS := e.z != nil && (e.created || e.nsMoved || e.z.Status == "pending")
	if e.z != nil && e.z.Status == "pending" && !e.created {
		e.rt.Infof("zone %s is pending: its nameservers have not been switched at the registrar yet", e.domain)
	}
	if rerr := renderZoneReport(e.rt, rep, showNS); rerr != nil && err == nil {
		err = rerr
	}
	if err != nil && !rep.DryRun && !errors.Is(err, app.ErrUsage) {
		e.rt.NotifyFailure(ctx, app.Failure{Event: event + ".failed", Platform: string(platform.Cloudflare), Profile: e.profile,
			Domain: e.domain, Error: err.Error(), Changes: changes})
	}
	return err
}

// zoneSteps are the steps of the zone itself and of its nameservers type.
func (e *zoneEnsure) zoneSteps() []platform.Step {
	if e.z != nil {
		steps := []platform.Step{{Resource: e.resource(""), Action: platform.Unchanged, ID: e.z.ID,
			Desc: fmt.Sprintf("id=%s status=%s", e.z.ID, e.z.Status)}}
		switch {
		case !e.foundationSet || !e.foundation:
		case !enterprisePlan(e.z.Plan.LegacyID):
			steps = append(steps, platform.Step{Resource: e.resource("foundation-dns"), Action: platform.Skipped, Desc: enterpriseOnly(e.z.Plan.LegacyID)})
		default:
			steps = append(steps, e.foundationExisting())
		}
		return steps
	}
	steps := []platform.Step{{
		Resource: e.resource(""),
		Action:   platform.Created,
		Desc:     fmt.Sprintf("account=%s type=full", e.account),
		Apply:    e.createZone,
	}}
	switch {
	case !e.foundation:
	case e.rt.DryRun():
		// The plan is the one Cloudflare gives the zone when it is created:
		// as for the Enterprise items of a preset, nothing is planned.
		steps = append(steps, platform.Step{Resource: e.resource("foundation-dns"), Action: platform.Skipped, Desc: enterpriseOnlyNewZone})
	default:
		steps = append(steps, platform.Step{
			Resource: e.resource("foundation-dns"),
			Action:   platform.Created,
			Desc:     "enable",
			Apply:    e.foundationNew,
		})
	}
	return steps
}

func (e *zoneEnsure) createZone(ctx context.Context) (platform.Change, error) {
	z, err := e.c.api.createZone(ctx, e.domain, e.account)
	if ae := apiError(err); ae != nil && ae.HasCode(codeZoneExists) {
		if !e.create {
			// Created by someone else since it was looked up: use it.
			if zs, ferr := e.c.api.findZonesNamed(ctx, e.domain, e.account); ferr == nil && len(zs) > 0 {
				e.z = &zs[0]
				storeZone(ctx, e.rt, e.profile, *e.z)
				return platform.Change{Action: platform.Unchanged, ID: e.z.ID, Detail: fmt.Sprintf("id=%s status=%s (created meanwhile)", e.z.ID, e.z.Status)}, nil
			}
		}
		return platform.Change{}, fmt.Errorf("zone %s already exists, in this account or in another one the login does not work on (Cloudflare holds an active domain in one account only): pass --account or --profile to target the account that holds it: %w", e.domain, err)
	}
	if err != nil {
		if e.c.api.oauth != nil && errors.Is(err, platform.ErrUnauthorized) {
			err = refusedBrowserLogin(err, e.profile, "the creation of zone "+e.domain, "account-level Zone:Edit")
		}
		return platform.Change{}, err
	}
	e.z, e.created, e.wrote = z, true, true
	storeZone(ctx, e.rt, e.profile, *z)
	if !cacheable(e.rt, e.profile, e.account) {
		e.rt.Infof("note: account %s is disabled, so the new zone is not in the inventory (polyctl cloudflare account enable %s)", e.account, e.account)
	}
	return platform.Change{ID: z.ID, Detail: fmt.Sprintf("id=%s status=%s", z.ID, z.Status)}, nil
}

// foundationNew switches the zone just created to advanced nameservers,
// when Cloudflare created it on the Enterprise plan. A zone on another
// plan, and an Enterprise one without Foundation DNS, keep the standard
// nameservers: that is reported as skipped, not a failure.
func (e *zoneEnsure) foundationNew(ctx context.Context) (platform.Change, error) {
	if !e.created {
		return platform.Change{Action: platform.Skipped, Detail: "the zone existed already"}, nil
	}
	if usesFoundationDNS(e.z.NameServers) {
		// The account switches it on for new zones by itself.
		return platform.Change{Action: platform.Unchanged, Detail: "enabled"}, nil
	}
	if plan := e.z.Plan.LegacyID; !enterprisePlan(plan) {
		return platform.Change{Action: platform.Skipped, Detail: enterpriseOnly(plan)}, nil
	}
	if c, done, err := e.foundationState(ctx); done || err != nil {
		if err == nil && c.Action == "" {
			c.Action = platform.Unchanged
		}
		return c, err
	}
	return e.enableFoundation(ctx)
}

// foundationExisting converges an existing Enterprise zone to advanced
// nameservers (only when --foundation-dns was given).
func (e *zoneEnsure) foundationExisting() platform.Step {
	return platform.Step{
		Resource: e.resource("foundation-dns"),
		Action:   platform.Updated,
		Desc:     "false -> true",
		Check:    e.foundationState,
		Apply:    e.enableFoundation,
	}
}

// foundationState reads the nameservers type of the zone and reports
// whether there is nothing to switch: the zone has advanced nameservers
// already, or it has custom ones, which are left alone.
func (e *zoneEnsure) foundationState(ctx context.Context) (platform.Change, bool, error) {
	s, err := e.c.api.getFoundationDNS(ctx, e.z.ID)
	if foundationUnsupported(err) {
		return platform.Change{Action: platform.Skipped, Detail: noAdvancedNS}, true, nil
	}
	if err != nil {
		return platform.Change{}, false, err
	}
	if on, _ := s.Value.(bool); on {
		return platform.Change{Detail: "enabled"}, true, nil
	}
	if customNS(s.NSType) {
		return platform.Change{Action: platform.Skipped, Detail: "the zone uses custom nameservers (" + s.NSType + ")"}, true, nil
	}
	return platform.Change{}, false, nil
}

func (e *zoneEnsure) enableFoundation(ctx context.Context) (platform.Change, error) {
	_, err := e.c.api.setFoundationDNS(ctx, e.z.ID, true)
	if foundationUnsupported(err) {
		return platform.Change{Action: platform.Skipped, Detail: noAdvancedNS}, nil
	}
	if err != nil {
		return platform.Change{}, err
	}
	e.wrote = true
	before := e.z.NameServers
	// The nameservers change at once: read them again, they are the ones
	// to set at the registrar.
	if z, gerr := e.c.api.getZone(ctx, e.z.ID); gerr == nil {
		e.z = z
		storeZone(ctx, e.rt, e.profile, *z)
	}
	e.nsMoved = strings.Join(before, ",") != strings.Join(e.z.NameServers, ",")
	return platform.Change{Detail: "enabled"}, nil
}

// settings converges the settings of the preset (or --ssl alone).
func (e *zoneEnsure) settings(ctx context.Context) ([]platform.Change, error) {
	var plan platform.Plan
	if e.z == nil {
		// A dry run of a zone that does not exist: nothing can be read.
		for _, it := range e.items {
			if it.enterprise {
				plan.Add(platform.Step{Resource: e.resource("setting/" + it.id), Action: platform.Skipped, Desc: enterpriseOnlyNewZone})
				continue
			}
			plan.Add(platform.Step{Resource: e.resource("setting/" + it.id), Action: platform.Updated, Desc: platform.Pending + " -> " + it.want})
		}
		return plan.Run(ctx, e.rt.DryRun())
	}
	steps, err := e.settingSteps(ctx)
	if err != nil {
		return nil, err
	}
	plan.Add(steps...)
	return plan.Run(ctx, e.rt.DryRun())
}

// settingSteps observes the current values (one request for most settings;
// rum and Argo have to be read one by one) and returns a step per item.
func (e *zoneEnsure) settingSteps(ctx context.Context) ([]platform.Step, error) {
	zoneID, plan := e.z.ID, e.z.Plan.LegacyID
	enterprise := enterprisePlan(plan)
	listed, err := e.c.api.listSettings(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	current := map[string]*zoneSetting{}
	for i := range listed {
		current[listed[i].ID] = &listed[i]
	}
	var steps []platform.Step
	for _, it := range e.items {
		it := it
		res := e.resource("setting/" + it.id)
		if it.enterprise && !enterprise {
			steps = append(steps, platform.Step{Resource: res, Action: platform.Skipped, Desc: enterpriseOnly(plan)})
			continue
		}
		cur := current[it.id]
		if cur == nil {
			// Not in the bulk listing (rum, Argo): read it alone.
			cur, err = e.c.api.readSetting(ctx, zoneID, it.id)
			if errors.Is(err, platform.ErrNotFound) {
				steps = append(steps, platform.Step{Resource: res, Action: platform.Skipped, Desc: "not available on this zone"})
				continue
			}
			if err != nil {
				return nil, err
			}
		}
		have := settingText(cur.Value)
		switch {
		case have == it.want:
			steps = append(steps, platform.Step{Resource: res, Action: platform.Unchanged, Desc: have})
		case !cur.Editable:
			steps = append(steps, platform.Step{Resource: res, Action: platform.Skipped, Desc: "not editable on this plan"})
		default:
			detail := have + " -> " + it.want
			attrs := map[string]string{"from": have, "to": it.want}
			steps = append(steps, platform.Step{Resource: res, Action: platform.Updated, Desc: detail, Attrs: attrs,
				Apply: func(ctx context.Context) (platform.Change, error) {
					_, err := e.c.api.writeSetting(ctx, zoneID, it.id, it.want, plan)
					if errors.Is(err, platform.ErrNotSupported) {
						return platform.Change{Action: platform.Skipped, Detail: fmt.Sprintf("not supported on plan %s", planLabel(plan))}, nil
					}
					if err != nil {
						return platform.Change{}, err
					}
					e.wrote = true
					return platform.Change{}, nil
				}})
		}
	}
	return steps, nil
}

// --- commands ------------------------------------------------------------------

func newZoneCreateCmd(rt *app.Runtime) *cobra.Command {
	var foundation bool
	cmd := &cobra.Command{
		Use:   "create <domain>",
		Short: "Add a zone to a Cloudflare account",
		Long: help("zones", `Add the zone <domain>, a registered domain such as example.com, to a
Cloudflare account: the one --account names, else the only enabled
account of the login.`,
			`With several enabled accounts, a terminal lists them to choose from,
and a script passes --account (exit code 5 without it, --dry-run
included).`,
			zonePendingHelp,
			`A new zone on the Enterprise plan is switched to Cloudflare's advanced
nameservers, part of Foundation DNS. On any other plan, or without
Foundation DNS, it keeps the standard ones, reported as skipped.
--foundation-dns=false does not try.`,
			`A zone that exists already is an error: "zone ensure" reuses it.`),
		Example: `  polyctl cloudflare zone create example.com

  # in the account Acme EU
  polyctl cloudflare zone create example.com --account "Acme EU"

  # keep the standard nameservers
  polyctl cloudflare zone create example.com --foundation-dns=false`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			arg, err := newZoneDomain(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			domain, err := zoneDomainArg(arg)
			if err != nil {
				return err
			}
			s, account, only, err := openAccount(cmd.Context(), rt)
			if err != nil {
				return err
			}
			e := &zoneEnsure{rt: rt, c: s.client, profile: s.profile, account: account, only: only, domain: domain, create: true, foundation: foundation}
			return e.run(cmd.Context(), "cloudflare.zone.create")
		},
	}
	cmd.Flags().BoolVar(&foundation, "foundation-dns", true, "switch the new zone to advanced nameservers (Enterprise only); =false skips it")
	return cmd
}

// zonePendingHelp is the paragraph of zone create and zone ensure about
// the nameservers of a new zone.
const zonePendingHelp = `The new zone is "pending" until you set its nameservers at the
registrar. They are printed below the report; polyctl does not wait
for the zone to become active.`

func newZoneEnsureCmd(rt *app.Runtime) *cobra.Command {
	var foundation bool
	var preset, ssl string
	cmd := &cobra.Command{
		Use:   "ensure <domain>",
		Short: "Create a zone if it is missing, and apply settings to it",
		Long: help("zones", `Make sure the zone <domain> exists, and bring its settings to the state
you ask for. A missing zone is created as "zone create" does; an
existing one is reused. Only what differs is written, so the command
can be run again and again.`,
			`Settings:
  --preset optimized  switches on 0-RTT, Early Hints, RUM, Always Use
                      HTTPS and Automatic HTTPS Rewrites, then sets the
                      SSL mode. On Enterprise zones it also switches
                      response buffering and Argo Smart Routing on,
                      and IPv6 off.
  --ssl <mode>        sets the SSL mode: flexible or strict. With
                      --preset and no --ssl, the mode is the one of
                      defaults.cloudflare.ssl in config.yaml, else
                      strict.`,
			`strict replaces flexible on a zone that has it: pass --ssl flexible
for an origin without HTTPS. A setting the plan of the zone cannot
change is reported as skipped.`,
			`Without --account, the zone is looked for in every enabled account,
and a missing one is created as "zone create" says. A new Enterprise
zone gets advanced nameservers (Foundation DNS), an existing one with
--foundation-dns; on any other plan the switch is reported as skipped.`,
			zonePendingHelp),
		Example: `  # create the zone if it is missing, and nothing else
  polyctl cloudflare zone ensure example.com

  # the recommended settings, for an origin without HTTPS
  polyctl cloudflare zone ensure example.com --preset optimized --ssl flexible

  # show what would change, and change nothing
  polyctl cloudflare zone ensure example.com --preset optimized --dry-run`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			arg, err := newZoneDomain(cmd.Context(), rt, args)
			if err != nil {
				return err
			}
			domain, err := zoneDomainArg(arg)
			if err != nil {
				return err
			}
			preset = strings.ToLower(strings.TrimSpace(preset))
			if preset != "" && preset != presetOptimized {
				return app.UsageErrf("--preset takes %q, got %q", presetOptimized, preset)
			}
			ssl = strings.ToLower(strings.TrimSpace(ssl))
			if cmd.Flags().Changed("ssl") && ssl != "flexible" && ssl != "strict" {
				return app.UsageErrf("--ssl takes flexible or strict, got %q (use `polyctl cloudflare ssl-mode` for off and full)", ssl)
			}
			// An existing zone is ensured in the profile that holds it; a
			// new one goes to the profile chosen as for zone create.
			if !rt.Flags.Offline {
				if _, err := rt.ProfileHolding(cmd.Context(), platform.Cloudflare, domain, platform.ResZone); err != nil {
					return err
				}
			}
			s, account, only, err := openAccount(cmd.Context(), rt)
			if err != nil {
				return err
			}
			var items []presetItem
			switch {
			case preset == presetOptimized:
				mode, err := rt.Setting(s.profile, platform.Cloudflare, "ssl", ssl)
				if err != nil {
					return err
				}
				items = optimizedPreset(mode)
			case ssl != "":
				items = []presetItem{{id: "ssl", want: ssl}}
			}
			e := &zoneEnsure{rt: rt, c: s.client, profile: s.profile, account: account, only: only, domain: domain,
				foundation: foundation, foundationSet: cmd.Flags().Changed("foundation-dns"), items: items}
			return e.run(cmd.Context(), "cloudflare.zone.ensure")
		},
	}
	cmd.Flags().StringVar(&preset, "preset", "", "apply the settings of a preset: optimized")
	cmd.Flags().StringVar(&ssl, "ssl", "", "SSL mode to set: flexible|strict")
	cmd.Flags().BoolVar(&foundation, "foundation-dns", true, "advanced nameservers for a new Enterprise zone; pass it to switch an existing one too")
	return cmd
}
