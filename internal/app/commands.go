package app

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Whoami is the result of `<platform> whoami`. It has the same shape in
// every platform tree; what differs is which Identity fields a platform can
// fill in.
type Whoami struct {
	Profile  string             `json:"profile" yaml:"profile"`
	Platform platform.ID        `json:"platform" yaml:"platform"`
	Identity *platform.Identity `json:"identity" yaml:"identity"`
}

// WhoamiCommand returns the `whoami` command of a platform tree: it checks
// the account's credentials against the platform (Client.Verify) and shows
// who they belong to. Every tree mounts it at its top level, so the
// identity check is spelled the same on all platforms. detail is the
// platform's own paragraph of the help, wrapped by the caller.
func WhoamiCommand(rt *Runtime, id platform.ID, detail string) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Verify the credentials and show who they belong to",
		Long: HelpText("docs/commands.md#platform-specific-commands",
			`Verify the stored credentials of the profile's account with the
platform, and show who they belong to.`,
			detail,
			`The command needs the network. Credentials that do not work are exit
code 3.`),
		Example: fmt.Sprintf(`  polyctl %[1]s whoami

  # the account of the profile acme, as JSON
  polyctl %[1]s whoami --profile acme -o json`, id),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if rt.Flags.Offline {
				return ErrOffline
			}
			c, prof, err := rt.OpenFor(cmd.Context(), id)
			if err != nil {
				return err
			}
			ident, err := c.Verify(cmd.Context())
			if err != nil {
				return err
			}
			if ident == nil {
				ident = &platform.Identity{}
			}
			w := Whoami{Profile: prof.Name, Platform: id, Identity: ident}
			return rt.Render(w, func() output.Grid {
				pairs := []string{"PROFILE", w.Profile, "PLATFORM", string(id), "ACCOUNT", ident.Account, "USER", ident.User}
				keys := make([]string, 0, len(ident.Extra))
				for k := range ident.Extra {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					pairs = append(pairs, strings.ToUpper(strings.ReplaceAll(k, "_", " ")), ident.Extra[k])
				}
				return output.KV(pairs...)
			})
		},
	}
}

// NameserverArgs validates the arguments of an `ns set` command: the domain
// and at least one nameserver.
func NameserverArgs(cmd *cobra.Command, args []string) error {
	switch len(args) {
	case 0:
		return UsageErrf("the domain and at least one nameserver are required: %s", cmd.UseLine())
	case 1:
		return UsageErrf("at least one nameserver is required: %s", cmd.UseLine())
	}
	return nil
}

// NameserverArgsOrInteractive is NameserverArgs, except in the interactive
// flow, where the domain and the nameservers may be left out: the command
// asks for them.
func NameserverArgsOrInteractive(rt *Runtime) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) < 2 && rt.Interactive() {
			return nil
		}
		return NameserverArgs(cmd, args)
	}
}

// Nameservers reads the <nameserver>... arguments of an `ns set` command
// (see platform.Nameservers); a malformed list is a usage error.
func Nameservers(args []string) ([]string, error) {
	ns, err := platform.Nameservers(args)
	if err != nil {
		return nil, UsageErrf("%v", err)
	}
	return ns, nil
}

// NameserverHelp is the sentence every `ns set` command shows about its
// nameserver arguments.
const NameserverHelp = "Pass one nameserver per argument, or several separated by commas."

// NameserverSetHelp is the paragraphs every `ns set` command shows about
// what it changes and what a terminal offers.
const NameserverSetHelp = `The change is made at once, without a question: --dry-run shows it
first. Both name the nameservers it replaces, and the command that sets
them again.

On a terminal:
  Leave out the nameservers to choose those of a DNS zone of the domain
  in your accounts, or to type them.`

// DomainArgHelp is the line the registrar commands of a platform show
// about a <domain> that is left out.
const DomainArgHelp = "On a terminal, leave <domain> out to choose it from a list."

// DomainAutorenewHelp is the help of the autorenew command of a registrar.
const DomainAutorenewHelp = `Switch the automatic renewal of <domain> on or off. While it is on, the
registrar renews the domain before it expires and charges your account.

On a terminal, leave out on|off to choose it, and <domain> to choose the
domain from a list.`

// DomainLockHelp is the help of the lock (or unlock) command of a
// registrar.
func DomainLockHelp(lock bool) string {
	if lock {
		return `Switch the transfer lock of <domain> on: the domain cannot be moved to
another registrar until you unlock it.

On a terminal, leave <domain> out to choose it from the unlocked domains.`
	}
	return `Switch the transfer lock of <domain> off, so that the domain can be
moved to another registrar.

On a terminal, leave <domain> out to choose it from the locked domains.`
}

// HelpText joins the paragraphs of the help of a command and ends it with
// the line that says where the details are: a page of docs/ and, most
// often, a section of it ("docs/platforms/namecom.md#commands").
func HelpText(details string, paragraphs ...string) string {
	return strings.Join(paragraphs, "\n\n") + "\n\nDetails: " + details
}

// HelpFill wraps the words of a paragraph of help at 72 columns, the width
// the paragraphs written by hand have.
func HelpFill(text string) string {
	var b strings.Builder
	col := 0
	for i, w := range strings.Fields(text) {
		switch {
		case i == 0:
		case col+1+len(w) > 72:
			b.WriteString("\n")
			col = 0
		default:
			b.WriteString(" ")
			col++
		}
		b.WriteString(w)
		col += len(w)
	}
	return b.String()
}

// inventoryTypes is the inventory type that holds what the help calls so.
// "details" and "nameservers" are of a domain or of a zone, which are kept
// equally long.
var inventoryTypes = map[string]platform.ResourceType{
	"domains": platform.ResDomain, "details": platform.ResDomain, "nameservers": platform.ResDomain,
	"zones": platform.ResZone, "records": platform.ResDNSRecord,
	"instances": platform.ResInstance, "load balancers": platform.ResLoadBalancer, "groups": platform.ResSecurityGroup,
	"static addresses": platform.ResEIP, "EIPs": platform.ResEIP, "key pairs": platform.ResKeyPair,
	"certificates": platform.ResCertificate, "buckets": platform.ResR2Bucket, "distributions": platform.ResDistribution,
}

// InventoryHelp is the paragraph of a command that shows what the local
// inventory holds, until that is stale: what are the things it shows (a key
// of inventoryTypes), from the platform as the help names it. It says how
// long they are kept unless config.yaml sets another time.
func InventoryHelp(what, from string) string {
	return HelpFill("The " + what + " come from the local inventory for " + freshFor(inventoryTypes[what]) + " after they were read; --refresh reads them from " + from + " again.")
}

// InventoryListsHelp is the paragraph of the command group of a platform
// about the lists the local inventory answers.
func InventoryListsHelp(from string) string {
	return HelpFill("Most lists come from the local inventory (instances for " + freshFor(platform.ResInstance) +
		", DNS records for " + freshFor(platform.ResDNSRecord) + ", domains and zones for " + freshFor(platform.ResZone) +
		"); --refresh reads them from " + from + " again.")
}

// freshFor is the default time a set of typ stays fresh, in words.
func freshFor(typ platform.ResourceType) string {
	for _, t := range platform.ResourceTypes() {
		if t.Type != typ {
			continue
		}
		switch d := t.DefaultTTL; {
		case d == 24*time.Hour:
			return "a day"
		case d == time.Hour:
			return "an hour"
		case d%time.Hour == 0:
			return fmt.Sprintf("%d hours", d/time.Hour)
		default:
			return fmt.Sprintf("%d minutes", d/time.Minute)
		}
	}
	panic("InventoryHelp: no inventory type")
}

// PlatformAccountHelp is the paragraph of the command group of a platform
// about the account its commands work with. account is what the help calls
// it ("name.com account", "Cloudflare login").
func PlatformAccountHelp(account string) string {
	return HelpFill("The commands use the " + account + " of --profile, else of the only profile that has one. A list covers every profile; a command on something that exists goes to the profile that holds it. A create lists the profiles on a terminal; in scripts it is exit code 5.")
}

// ProxiedArgs wraps the argument validator of a command with a boolean
// --proxied flag. `--proxied true` (the spelling of polyctl 0.1.x, where
// the flag took a value) leaves a stray "true" or "false" argument behind;
// that is reported by name instead of as an argument count, or, worse, taken
// for a record id.
func ProxiedArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if f := cmd.Flags().Lookup("proxied"); f != nil && f.Changed {
			for _, a := range args {
				if a == "true" || a == "false" {
					return UsageErrf("--proxied takes no separate value (got %q): write --proxied or --proxied=false", a)
				}
			}
		}
		return v(cmd, args)
	}
}

// ProxiedRecordArgs is ProxiedArgs for a command that takes a positional
// record of up to maxValues values (maxValues < 0: any number) after the
// <domain> or <zone>. A complete record may hold "true" or "false" as its
// name or as a value (a TXT value, say): those arguments are the record and
// go to v. Only arguments that do not form such a record are searched for
// the stray value of --proxied.
func ProxiedRecordArgs(v cobra.PositionalArgs, maxValues int) cobra.PositionalArgs {
	stray := ProxiedArgs(v)
	return func(cmd *cobra.Command, args []string) error {
		if len(args) >= 4 && (maxValues < 0 || len(args) <= 3+maxValues) {
			return v(cmd, args)
		}
		return stray(cmd, args)
	}
}

// ProxiedTargetArgs is ProxiedArgs for a command that selects an existing
// record with `<zone> [<name> [<type> [<value>]]]` (update). The fourth
// argument only selects a record there, so a "true" or "false" in that place
// beside --proxied is the stray value of the flag, not a record value: read
// as one, `--proxied false` would select nothing, or switch the proxy on for
// a record whose value is "false". A record with such a value is named with
// --id.
func ProxiedTargetArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	stray := ProxiedArgs(v)
	return func(cmd *cobra.Command, args []string) error {
		if len(args) != 4 {
			return stray(cmd, args)
		}
		if f := cmd.Flags().Lookup("proxied"); f != nil && f.Changed && (args[3] == "true" || args[3] == "false") {
			return UsageErrf("--proxied takes no separate value (got %q): write --proxied or --proxied=false; a record whose value is %q is named with --id", args[3], args[3])
		}
		return v(cmd, args)
	}
}

// CompletionFunc is the signature of cobra's argument completion.
type CompletionFunc = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective)

// CompleteDomainArg completes the first argument of a platform command with
// the zones and domains of that platform in the local inventory. Later
// arguments (nameservers, free-form values) complete to nothing rather than
// to file names.
func CompleteDomainArg(rt *Runtime, id platform.ID) CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return cachedDomains(cmd, rt, id), cobra.ShellCompDirectiveNoFileComp
	}
}

// CompleteNames completes the first argument of a platform command with
// the names of the inventory rows of kind of every profile the command
// covers (completionRows) that keep accepts (nil: all), each once.
func CompleteNames(rt *Runtime, id platform.ID, kind platform.ResourceType, keep func(ctx context.Context, r inventory.Resource) bool) CompletionFunc {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		ctx := cmd.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		out := []string{}
		for _, r := range completionRows(cmd, rt, id, inventory.Query{Type: kind}) {
			if r.Name != "" && !slices.Contains(out, r.Name) && (keep == nil || keep(ctx, r)) {
				out = append(out, r.Name)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// completionRows lists inventory rows of the accounts a platform command
// covers (the profile of --profile, else every profile with an account on
// the platform), or of every account for a command that is not tied to a
// platform (id ""). Completion never fails loudly: without an account or a
// cache there is simply nothing to offer.
func completionRows(cmd *cobra.Command, rt *Runtime, id platform.ID, q inventory.Query) []inventory.Resource {
	profiles := []string{""}
	if id != "" {
		var err error
		if profiles, err = rt.ListProfiles(id); err != nil {
			return nil
		}
		q.Platform = id
	}
	db, err := rt.DB()
	if err != nil {
		return nil
	}
	ctx := cmd.Context()
	if ctx == nil {
		// A command that was not executed (its completion called directly).
		ctx = context.Background()
	}
	var out []inventory.Resource
	for _, p := range profiles {
		q.Profile = p
		rows, err := db.List(ctx, q)
		if err != nil {
			return nil
		}
		out = append(out, rows...)
	}
	return out
}

func cachedDomains(cmd *cobra.Command, rt *Runtime, id platform.ID) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range []platform.ResourceType{platform.ResZone, platform.ResDomain} {
		for _, r := range completionRows(cmd, rt, id, inventory.Query{Type: t}) {
			if r.Name != "" && !seen[r.Name] {
				seen[r.Name] = true
				out = append(out, r.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// cachedRecords are the records of a zone in the local inventory that have
// an id, with the name the inventory holds, and the name of the zone. zone
// is what the command line names it by: its DNS name, or its id (a Route 53
// hosted zone id, a Cloud DNS managed zone, with or without its project).
func cachedRecords(cmd *cobra.Command, rt *Runtime, id platform.ID, zone string) (recs []platform.Record, zoneName string) {
	rows := completionRows(cmd, rt, id, inventory.Query{Type: platform.ResDNSRecord, Domain: platform.NormalizeDomain(zone)})
	if len(rows) == 0 {
		for _, r := range completionRows(cmd, rt, id, inventory.Query{Type: platform.ResDNSRecord}) {
			if r.ParentID == zone || strings.HasSuffix(r.ParentID, "/"+zone) {
				rows = append(rows, r)
			}
		}
	}
	for _, r := range rows {
		if r.ID == "" {
			continue
		}
		var rec platform.Record
		_ = json.Unmarshal(r.Data, &rec)
		rec.ID, rec.Name = r.ID, r.Name
		recs = append(recs, rec)
		zoneName = r.Domain
	}
	return recs, zoneName
}

// CompletePlatformArgs gives every command of a platform tree that has no
// argument completion of its own one that fits its usage line, so that no
// positional argument falls back to the shell's file name completion:
// a leading <domain> or <zone> completes from the platform's cached zones
// and domains, and everything else (nameservers, instance ids, names to
// check) completes to nothing.
func CompletePlatformArgs(rt *Runtime, id platform.ID, cmd *cobra.Command) {
	for _, c := range cmd.Commands() {
		CompletePlatformArgs(rt, id, c)
	}
	if cmd.HasSubCommands() || cmd.ValidArgsFunction != nil || len(cmd.ValidArgs) > 0 {
		return
	}
	words := strings.Fields(cmd.Use)[1:]
	switch {
	case len(words) > 0 && isDomainArg(words[0]):
		cmd.ValidArgsFunction = CompleteDomainArg(rt, id)
	default:
		cmd.ValidArgsFunction = cobra.NoFileCompletions
	}
}

func isDomainArg(word string) bool { return word == "<domain>" || word == "<zone>" }
