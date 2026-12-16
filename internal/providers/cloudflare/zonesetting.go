package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// defaultFoundationTimeout bounds the wait for the nameservers of a zone to
// follow a switch of foundation_dns.
const defaultFoundationTimeout = time.Minute

// foundationPollInterval is the pause between two reads of the nameservers.
var foundationPollInterval = 5 * time.Second

// settingRow is the json / yaml shape of one setting.
type settingRow struct {
	ID            string `json:"id" yaml:"id"`
	Value         any    `json:"value" yaml:"value"`
	Editable      bool   `json:"editable" yaml:"editable"`
	ModifiedOn    string `json:"modified_on" yaml:"modified_on"`
	Zone          string `json:"zone" yaml:"zone"`
	platform.Held `yaml:",inline"`
	// NameserversType is set for foundation_dns only: the nameservers.type
	// of the zone's DNS settings, such as cloudflare.advanced.
	NameserversType string `json:"nameservers_type,omitempty" yaml:"nameservers_type,omitempty"`
}

// noAdvancedNSError is the failure of `zone setting` on foundation_dns for
// an Enterprise zone whose account or zone has no advanced nameservers.
func noAdvancedNSError(s *zoneScope, err error) error {
	return fmt.Errorf("%w: zone %s: %s (they are part of Foundation DNS): %v", platform.ErrNotSupported, s.name(), noAdvancedNS, err)
}

// needsEnterpriseError is the failure of `zone setting set <zone>
// foundation_dns true` on a zone that is not on the Enterprise plan. It is
// returned before anything is written.
func needsEnterpriseError(s *zoneScope) error {
	return fmt.Errorf("%w: zone %s is on plan %s: advanced nameservers need the Enterprise plan with Foundation DNS",
		platform.ErrNotSupported, s.name(), planLabel(s.plan()))
}

// noteCustomNS tells that foundation_dns is false because the zone has
// nameservers of a custom type, not the standard ones.
func noteCustomNS(rt *app.Runtime, s *zoneScope, cur *zoneSetting) {
	if cur != nil && cur.ID == settingFoundationDNS && customNS(cur.NSType) {
		rt.Infof("note: zone %s uses custom nameservers (nameservers.type=%s), neither the standard nor the advanced ones of Cloudflare", s.name(), cur.NSType)
	}
}

func settingRows(s *zoneScope, settings []zoneSetting) []settingRow {
	out := make([]settingRow, 0, len(settings))
	for _, v := range settings {
		out = append(out, settingRow{ID: v.ID, Value: v.Value, Editable: v.Editable, ModifiedOn: v.ModifiedOn, Zone: s.name(), Held: s.at.Held(), NameserversType: v.NSType})
	}
	return out
}

func settingGrid(rows []settingRow) output.Grid {
	g := output.Grid{Headers: []string{"SETTING", "VALUE", "EDITABLE", "MODIFIED_ON"}, Empty: "no settings", Optional: []string{"MODIFIED_ON"}}
	for _, r := range rows {
		mod := r.ModifiedOn
		if mod == "" {
			mod = "-"
		}
		g.Rows = append(g.Rows, []string{r.ID, settingText(r.Value), fmt.Sprint(r.Editable), mod})
	}
	return g
}

// settingName normalizes a <setting> argument.
func settingName(arg string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(arg))
	if name == "" || strings.ContainsAny(name, "/?# ") {
		return "", app.UsageErrf("%q is not a zone setting name (such as ssl, always_use_https, 0rtt)", arg)
	}
	return name, nil
}

func newZoneSettingCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "setting",
		Short: "Read and write the settings of a zone",
		Long: help("zone-settings", `Read and write the settings of a zone. A setting is named by its
Cloudflare id, such as ssl, always_use_https, min_tls_version or http3;
the list command shows the ids a zone has.`,
			`Two more names work with the get and set commands: argo_smart_routing
(Argo Smart Routing) and foundation_dns, which is true when the zone
uses Cloudflare's advanced nameservers, part of Foundation DNS. Only a
zone on the Enterprise plan can be switched to them.`),
	}
	cmd.AddCommand(newZoneSettingGetCmd(rt), newZoneSettingSetCmd(rt), newZoneSettingListCmd(rt))
	return cmd
}

func newZoneSettingListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list <zone>",
		Short: "List the settings of a zone",
		Long: help("zone-settings", `List the settings of <zone> with their values, whether you can edit
them, and when they were last modified.`,
			`rum, argo_smart_routing and foundation_dns are not in the list:
"zone setting get" reads them.`, zoneArgHelp),
		Example: `  polyctl cloudflare zone setting list example.com
  polyctl cloudflare zone setting list example.com -o json`,
		Args:              app.ArgsOrInteractive(rt, 1, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			s, err := resolveLiveZone(ctx, rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			settings, err := s.c.api.listSettings(ctx, s.z.ID)
			if err != nil {
				return s.gone(ctx, rt, err)
			}
			sort.SliceStable(settings, func(i, j int) bool { return settings[i].ID < settings[j].ID })
			rows := settingRows(s, settings)
			title := fmt.Sprintf("%s of zone %s %s", output.Count(len(rows), "setting", "settings"), s.name(), s.at.Via())
			return rt.RenderTitled(title, rows, func() output.Grid { return settingGrid(rows) })
		},
	}
}

func newZoneSettingGetCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <zone> <setting>",
		Short: "Show one setting of a zone",
		Long: help("zone-settings", `Show the value of one setting of <zone>, and whether you can edit it.
<setting> is the Cloudflare id of the setting, argo_smart_routing or
foundation_dns.`,
			`On a terminal, leave <setting> out to choose it from the settings of
the zone, and <zone> to choose the zone from a list.`),
		Example: `  polyctl cloudflare zone setting get example.com min_tls_version
  polyctl cloudflare zone setting get example.com foundation_dns`,
		Args:              app.ArgsOrInteractive(rt, 2, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 2 {
				if _, err := settingName(args[1]); err != nil {
					return err
				}
			}
			s, err := resolveLiveZone(ctx, rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			if len(args) < 2 {
				// The interactive flow lists the settings of the zone.
				picked, err := pickSetting(ctx, rt, s, false)
				if err != nil {
					return err
				}
				args = []string{s.name(), picked}
			}
			name, err := settingName(args[1])
			if err != nil {
				return err
			}
			cur, err := s.c.api.readSetting(ctx, s.z.ID, name)
			if foundationUnsupported(err) && name == settingFoundationDNS {
				return noAdvancedNSError(s, err)
			}
			if err != nil {
				return s.gone(ctx, rt, err)
			}
			noteCustomNS(rt, s, cur)
			row := settingRows(s, []zoneSetting{*cur})[0]
			return rt.RenderTitled(fmt.Sprintf("zone %s %s", s.name(), s.at.Via()), row, func() output.Grid { return settingGrid([]settingRow{row}) })
		},
	}
}

func newZoneSettingSetCmd(rt *app.Runtime) *cobra.Command {
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "set <zone> <setting> <value>",
		Short: "Set one setting of a zone",
		Long: help("zone-settings", `Set the setting <setting> of <zone> to <value>. A setting that has the
value already is reported as unchanged, and nothing is written.`,
			`Values:
  - A setting that is on or off takes on or off (true and false work
    too).
  - Any other value is sent to Cloudflare as you give it: a word, a
    number, or a JSON object for a setting that holds one.`,
			`foundation_dns true switches the zone to Cloudflare's advanced
nameservers, part of Foundation DNS, and false back to the standard
ones. The command waits for the new nameservers, up to --timeout,
and prints them: set them at your registrar.`,
			`Only an Enterprise zone is switched. On any other plan true is
refused before anything is written (exit code 7), and false is
unchanged. An Enterprise zone without Foundation DNS refuses true
too, and so does a zone with custom nameservers.`,
			`On a terminal, leave out <value>, or <setting> too, to be asked for
them, and <zone> to choose the zone from a list.`),
		Example: `  polyctl cloudflare zone setting set example.com always_use_https on
  polyctl cloudflare zone setting set example.com min_tls_version 1.2

  # switch Argo Smart Routing on (it is billed)
  polyctl cloudflare zone setting set example.com argo_smart_routing on`,
		Args:              app.ArgsOrInteractive(rt, 3, nil),
		ValidArgsFunction: completeZones(rt),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if timeout <= 0 {
				return app.UsageErrf("--timeout must be a positive duration, got %s", timeout)
			}
			if len(args) >= 2 {
				name, err := settingName(args[1])
				if err != nil {
					return err
				}
				// The value of the special settings is checked before
				// anything is read.
				if len(args) == 3 && (name == settingArgo || name == settingFoundationDNS) {
					if _, err := settingValue(name, args[2], nil); err != nil {
						return app.UsageErrf("%v", err)
					}
				}
			}
			s, err := resolveLiveZone(ctx, rt, app.Arg(args, 0))
			if err != nil {
				return err
			}
			if len(args) < 2 {
				// The interactive flow lists the editable settings.
				picked, err := pickSetting(ctx, rt, s, true)
				if err != nil {
					return err
				}
				args = []string{s.name(), picked}
			}
			name, err := settingName(args[1])
			if err != nil {
				return err
			}
			cur, err := s.c.api.readSetting(ctx, s.z.ID, name)
			if foundationUnsupported(err) && name == settingFoundationDNS {
				return noAdvancedNSError(s, err)
			}
			if err != nil {
				return s.gone(ctx, rt, err)
			}
			if len(args) < 3 {
				v, err := askSettingValue(rt, name, cur.Value)
				if err != nil {
					return err
				}
				args = append(args, v)
			}
			value, err := settingValue(name, args[2], cur.Value)
			if errors.Is(err, errBadSettingValue) {
				return app.UsageErrf("%v", err)
			}
			from, to := settingText(cur.Value), settingText(value)
			res := "zone/" + s.name() + "/setting/" + name
			if name == settingFoundationDNS && customNS(cur.NSType) {
				if from != to {
					// Custom nameservers are not replaced: polyctl could
					// not put them back.
					return fmt.Errorf("%w: zone %s uses custom nameservers (nameservers.type=%s), which polyctl does not replace: switch the zone to Cloudflare's nameservers in the dashboard first",
						platform.ErrNotSupported, s.name(), cur.NSType)
				}
				noteCustomNS(rt, s, cur)
			}
			if name == settingFoundationDNS && to == "true" && from != to && !enterprisePlan(s.plan()) {
				// Cloudflare refuses the switch on such a zone: it is not
				// asked.
				return needsEnterpriseError(s)
			}
			if from == to {
				return rt.RenderReport(platform.Report{Target: s.at, DryRun: rt.DryRun(),
					Changes: []platform.Change{{Resource: res, Action: platform.Unchanged, Detail: to}}})
			}
			change := platform.Change{Resource: res, Action: platform.Updated, Detail: from + " -> " + to, Attrs: map[string]string{"from": from, "to": to}}
			if done, err := rt.WouldWrite(s.at, change); done || err != nil {
				return err
			}
			out, err := s.c.api.writeSetting(ctx, s.z.ID, name, value, s.plan())
			if foundationUnsupported(err) && name == settingFoundationDNS {
				return noAdvancedNSError(s, err)
			}
			if err != nil {
				return s.gone(ctx, rt, err)
			}
			if got := settingText(out.Value); got != "" && got != to {
				change.Detail = from + " -> " + got
				change.Attrs["to"] = got
			}
			rt.Infof("%s of zone %s set: %s %s", name, s.name(), change.Detail, s.at.Via())
			if name == settingFoundationDNS {
				on, _ := value.(bool)
				if err := waitFoundationNS(ctx, rt, s, on, timeout); err != nil {
					return err
				}
			}
			return rt.RenderReport(platform.Report{Target: s.at, Changes: []platform.Change{change}})
		},
	}
	cmd.Flags().DurationVar(&timeout, "timeout", defaultFoundationTimeout, "foundation_dns: how long to wait for the new nameservers, such as 90s")
	return cmd
}

// waitFoundationNS waits until the nameservers of the zone follow the
// switch of the nameservers type (advanced: *.foundationdns.*; standard:
// the default ones),
// then stores the zone and prints the nameservers to set at the registrar.
func waitFoundationNS(ctx context.Context, rt *app.Runtime, s *zoneScope, on bool, timeout time.Duration) error {
	want := "advanced nameservers"
	if !on {
		want = "standard nameservers"
	}
	err := platform.WaitUntil(ctx, platform.WaitOptions{Resource: "zone/" + s.name(), Want: "served by " + want, Timeout: timeout, Interval: foundationPollInterval},
		func(ctx context.Context) (platform.WaitState, string, error) {
			z, err := s.c.api.getZone(ctx, s.z.ID)
			if err != nil {
				return platform.KeepWaiting, "", err
			}
			s.z = z
			if usesFoundationDNS(z.NameServers) == on {
				return platform.WaitDone, strings.Join(z.NameServers, ","), nil
			}
			return platform.KeepWaiting, strings.Join(z.NameServers, ","), nil
		})
	if err != nil {
		return err
	}
	storeZone(ctx, rt, s.profile, *s.z)
	rt.Infof("nameservers of zone %s are now %s; set them at the registrar: polyctl domain ns set %s %s",
		s.name(), strings.Join(s.z.NameServers, ", "), s.name(), strings.Join(s.z.NameServers, " "))
	return nil
}
