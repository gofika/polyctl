package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

func newAuthCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Manage profiles and their platform accounts",
		Long: `Manage the accounts polyctl works with. A profile is a named set of
accounts, at most one per platform: usually one project or customer.

Start here:
  polyctl auth login <platform>  log in and add the account to a profile
  polyctl auth list              show every profile and its accounts
  polyctl auth manage            do all of it from a menu, on a terminal

Details: docs/accounts.md`,
	}
	cmd.AddCommand(newAuthLoginCmd(rt), newAuthListCmd(rt), newAuthUseCmd(rt), newAuthStatusCmd(rt), newAuthLogoutCmd(rt),
		newAuthRenameCmd(rt), newAuthManageCmd(rt))
	// These change local configuration and secrets, which --dry-run does
	// not cover: rather than ignore the flag and change things anyway, they
	// refuse it.
	for _, c := range cmd.Commands() {
		switch c.Name() {
		case "login", "use", "logout", "rename", "manage":
			markNoDryRun(c)
		}
	}
	return cmd
}

// noDryRunAnnotation marks commands that refuse --dry-run.
const noDryRunAnnotation = app.NoDryRunAnnotation

func markNoDryRun(c *cobra.Command) { app.MarkNoDryRun(c) }

// loginPlatforms is the table of platforms of `auth login --help`: each
// with the ways to log in, in a few words.
func loginPlatforms() string {
	var b strings.Builder
	for _, p := range platform.Providers() {
		fmt.Fprintf(&b, "  %-11s %s\n", p.ID(), strings.TrimSpace(p.LoginSummary()))
	}
	return b.String()
}

// loginDocs is the section of docs/accounts.md about the login of each
// platform, for the last line of `auth login <platform> --help`.
var loginDocs = map[platform.ID]string{
	platform.Cloudflare: "docs/accounts.md#cloudflare",
	platform.NameCom:    "docs/accounts.md#namecom",
	platform.GoDaddy:    "docs/accounts.md#godaddy",
	platform.AWS:        "docs/accounts.md#aws",
	platform.GCP:        "docs/accounts.md#gcp",
	platform.Aliyun:     "docs/accounts.md#alibaba-cloud",
}

// platformLoginHelp is the help of `auth login <platform>`: what the
// command does, the provider's description of its login, and where the
// detail is.
func platformLoginHelp(p platform.Provider) string {
	doc := loginDocs[p.ID()]
	if doc == "" {
		doc = "docs/accounts.md#login-flows-per-platform"
	}
	return fmt.Sprintf("Log in to %s and add the account to a profile.\n\n%s\n\nDetails: %s",
		p.DisplayName(), strings.TrimSpace(p.LoginHelp()), doc)
}

// helpTopicsAnnotation marks a command whose help takes an argument:
// `polyctl help auth login aws` shows what `polyctl auth login aws --help`
// shows.
const helpTopicsAnnotation = "polyctl.help-topics"

// loginHelpFunc is the help of auth login. With a platform as its argument
// it shows the login of that platform; without one, or with a word that
// names no platform, the overview.
func loginHelpFunc(c *cobra.Command, args []string) {
	// From --help the arguments were parsed with the flags; the help
	// command passes the words that follow the command.
	if c.Flags().Parsed() {
		args = c.Flags().Args()
	}
	show := c.Parent().HelpFunc()
	if len(args) > 0 {
		if id, err := platform.Parse(args[0]); err == nil {
			if p, err := platform.Get(id); err == nil {
				long, example, use := c.Long, c.Example, c.Use
				c.Long, c.Example = platformLoginHelp(p), strings.Trim(p.LoginExample(), "\n")
				c.Use = "login " + string(p.ID())
				defer func() { c.Long, c.Example, c.Use = long, example, use }()
			}
		}
	}
	show(c, args)
}

// secretOptionKeys are --set keys whose value is a credential. Passing one
// on the command line exposes it to process listings and shell history, so
// polyctl warns and points at the "-" form, which reads the value from
// stdin instead (any key may use that form). GoDaddy's legacy "api_key" is
// not listed: it is the public half of the pair, and the documented
// scripted form is --set api_key=<key> --set api_secret=-.
var secretOptionKeys = map[string]bool{
	"token":             true,
	"api_secret":        true,
	"client_secret":     true,
	"access_key_secret": true,
	"secret_access_key": true,
	"session_token":     true,
	"password":          true,
}

func newAuthLoginCmd(rt *app.Runtime) *cobra.Command {
	var sets []string
	cmd := &cobra.Command{
		Use:   "login <platform>",
		Short: "Log in to a platform and add the account to a profile",
		Long: "Log in to a platform and add the account to a profile.\n\n" +
			"The credentials are verified, then stored in the system keyring, or in a\n" +
			"file only you can read when there is no keyring. The account goes to\n" +
			"--profile, else to the current profile, else to a profile named \"default\".\n\n" +
			"Platforms:\n" + loginPlatforms() +
			"\nRun \"polyctl auth login <platform> --help\" for the options of a platform.\n\n" +
			"On a terminal:\n" +
			"  - Leave the platform out to choose it from a list. The login asks for\n" +
			"    what it needs; Ctrl-C at a question ends it, and nothing is stored.\n" +
			"  - Credentials found in the environment (CLOUDFLARE_API_TOKEN, ...) are\n" +
			"    never used without asking.\n" +
			"  - A browser login opens your browser; --no-browser prints the URL.\n\n" +
			"In scripts:\n" +
			"  - Nothing is asked and no browser opens. Pass the platform, and what\n" +
			"    its login needs with --set key=value or its environment variables.\n" +
			"  - Pass a secret as --set key=- to read it from stdin instead of argv.\n" +
			"  - A value that is missing is a usage error (exit code 2) naming the key.\n\n" +
			"Details: docs/accounts.md#auth-login",
		Example: `  # log in on a terminal; the login asks for what it needs
  polyctl auth login cloudflare

  # add the account to the profile acme, created when it does not exist
  polyctl auth login aws --profile acme

  # in a script: the secret on stdin
  echo "$TOKEN" | polyctl auth login namecom --set username=alice --set token=-

  # over SSH: print the URL of a browser login instead of opening a browser
  polyctl auth login gcp --no-browser`,
		Annotations:       map[string]string{helpTopicsAnnotation: "1"},
		Args:              oneArgOrInteractive(rt, errPlatformRequired),
		ValidArgsFunction: completePlatforms,
		RunE: quietAbort(rt, func(cmd *cobra.Command, args []string) error {
			var id platform.ID
			var err error
			if len(args) == 1 {
				if id, err = platform.Parse(args[0]); err != nil {
					return usageErr("%v", err)
				}
			}
			if rt.Flags.Offline {
				// Every login flow verifies against the platform: fail
				// before asking for anything or reading a secret.
				return app.ErrOffline
			}
			if len(args) == 0 {
				if id, err = pickPlatform(rt); err != nil {
					return err
				}
			}
			prov, err := platform.Get(id)
			if err != nil {
				return err
			}
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			name := rt.Flags.Profile
			if name == "" {
				name = cfg.CurrentProfile
				if _, ok := cfg.Profiles[name]; name != "" && !ok {
					// A stale current_profile (hand-edited config) must not
					// quietly bring a profile of that name into being.
					rt.Infof("note: the current profile %q does not exist; using profile %q", name, config.DefaultProfile)
					name = ""
				}
			}
			if name == "" {
				name = config.DefaultProfile
			}
			if err := validateProfileName(name); err != nil {
				return usageErr("%v", err)
			}
			if _, exists := cfg.Profiles[name]; !exists {
				if twin := caseTwin(cfg, name); twin != "" {
					return usageErr("profile %q already exists; profile names that differ only in letter case are not allowed (use --profile %s)", twin, twin)
				}
			}
			opts := map[string]string{}
			for _, s := range sets {
				k, v, ok := strings.Cut(s, "=")
				if !ok {
					return usageErr("--set expects key=value, got %q", s)
				}
				// Before anything is read or asked: an option the platform
				// does not know must not be dropped silently, or the login
				// would go on with other credentials than the ones named.
				if err := platform.CheckLoginOption(prov, k); err != nil {
					return usageErr("%v", err)
				}
				switch {
				case v == "-":
					// One line of stdin per key, in the order given.
					if v, err = rt.StdinValue(cmd.Context(), k, secretOptionKeys[k]); err != nil {
						return err
					}
				case secretOptionKeys[k] && v != "":
					rt.Infof("warning: --set %s=... is visible in process listings and shell history; pass %s=- to read it from stdin", k, k)
				}
				opts[k] = v
			}
			return loginAccount(cmd.Context(), rt, prov, name, rt.Flags.Profile != "", opts)
		}),
	}
	cmd.Flags().StringArrayVar(&sets, "set", nil, "login option of the platform, key=value (repeatable); key=- reads the value from stdin")
	app.FlagValue(cmd.Flags(), "set", "key=value")
	addNoBrowserFlag(rt, cmd)
	cmd.SetHelpFunc(loginHelpFunc)
	return cmd
}

// addNoBrowserFlag adds --no-browser to a command that can run a login
// flow. Only auth login and auth manage do, so the flag is theirs and not a
// global one.
func addNoBrowserFlag(rt *app.Runtime, cmd *cobra.Command) {
	cmd.Flags().BoolVar(&rt.Flags.NoBrowser, "no-browser", false, "print the URL of a browser login instead of opening a browser")
}

// validateProfileName rejects names that cannot be a profile: the name is
// part of the credential key and of command lines.
func validateProfileName(name string) error {
	if name == "" {
		return errors.New("profile name must not be empty")
	}
	if strings.ContainsAny(name, " /\\\t") {
		return fmt.Errorf("profile name %q must not contain spaces or slashes", name)
	}
	return nil
}

// loginAccount runs a platform's login flow and stores the account in the
// profile name, creating the profile when needed. explicit says the user
// named the profile; without it the login refuses to add a second account
// next to one that lives in another profile only.
func loginAccount(ctx context.Context, rt *app.Runtime, prov platform.Provider, name string, explicit bool, opts map[string]string) error {
	if rt.Flags.Offline {
		return app.ErrOffline // every login flow verifies against the platform
	}
	id := prov.ID()
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	prof := cfg.Profiles[name]
	var acct *config.Account
	if prof != nil {
		acct = prof.Platforms[id]
	}
	var existing map[string]string
	if acct == nil && !explicit {
		// Without --profile, do not quietly create a second account
		// next to one that lives in another profile: the user most
		// likely wants to re-authenticate that one.
		if others := cfg.ProfilesFor(id); len(others) > 0 {
			if !rt.Interactive() {
				return usageErr("%s is already configured in profile(s) %s; pass --profile <name> to re-authenticate one of them, or --profile %s to add another %s account to this profile",
					id, strings.Join(others, ", "), name, id)
			}
			// The interactive flow asks which of these is meant.
			chosen, err := pickLoginProfile(rt, cfg, id, others, name)
			if err != nil {
				return err
			}
			name = chosen
			if prof = cfg.Profiles[name]; prof != nil {
				acct = prof.Platforms[id]
			}
		}
	}
	if acct != nil {
		// Never nil for a stored account: a provider tells a first login
		// from a later one by it, and the metadata may have been removed
		// from the config by hand.
		if existing = acct.Metadata; existing == nil {
			existing = map[string]string{}
		}
		rt.Infof("re-authenticating the %s account of profile %q", id, name)
	}
	// On a terminal a provider with several login methods, which asks for
	// none itself, is asked for here unless the options decide.
	if mc, ok := prov.(platform.LoginMethodChooser); ok && rt.Interactive() {
		if key, methods, def := mc.LoginMethods(existing, opts); key != "" {
			chosen, err := rt.Pick().Select("How do you want to log in?", methods, def)
			if err != nil {
				return err
			}
			given := opts
			opts = make(map[string]string, len(given)+1)
			for k, v := range given {
				opts[k] = v
			}
			opts[key] = chosen
		}
	}
	res, err := prov.Login(ctx, rt.LoginInput(name, opts, existing))
	if err != nil {
		return err
	}
	store, err := rt.Creds()
	if err != nil {
		return err
	}
	// The login flow can take minutes (browser, device code). Work on the
	// config as it is now, so that what another polyctl process saved in
	// the meantime is kept and the save below is not refused as stale.
	if fresh, err := rt.ReloadConfig(); err == nil {
		cfg = fresh
		prof, acct = cfg.Profiles[name], nil
		if prof != nil {
			acct = prof.Platforms[id]
		}
	} else {
		rt.Verbosef("reload config: %v", err)
	}
	key := creds.Key(name, string(id))
	isNew := acct == nil
	if err := store.Set(key, res.Secret); err != nil {
		if isNew {
			// Set may fail after writing the primary backend; an
			// account missing from the config could never be removed.
			_ = store.Delete(key)
		}
		return fmt.Errorf("store credentials: %w", err)
	}
	// What a failed save puts back, so that the config in memory keeps
	// matching the file: a later save must not write this login after all.
	newProfile, prevCurrent := prof == nil, cfg.CurrentProfile
	var before config.Account
	if !isNew {
		before = *acct
	}
	now := time.Now()
	if newProfile {
		prof = &config.Profile{Platforms: map[platform.ID]*config.Account{}}
		cfg.Profiles[name] = prof
	}
	if isNew {
		acct = &config.Account{CreatedAt: now}
		prof.Platforms[id] = acct
	}
	if acct.LegacySecret && store.Has(acct.LegacySecretBackend()) {
		// The secret now lives under the profile/platform key. When
		// the backend holding the old entry is out of reach, or the
		// removal fails, the mark stays and a later run cleans up.
		if err := store.Delete(name); err != nil && !errors.Is(err, creds.ErrNotFound) {
			rt.Verbosef("remove legacy credentials of profile %q: %v", name, err)
		} else {
			acct.ClearLegacySecret()
		}
	}
	acct.Metadata = res.Metadata
	// While the mark stays, this keeps the backend of the old entry on
	// record: it is the one that has to be within reach to clean up.
	acct.SetCredentialBackend(store.Name())
	acct.UpdatedAt = now
	if _, ok := cfg.Profiles[cfg.CurrentProfile]; !ok {
		// No current profile, or one that does not exist.
		cfg.CurrentProfile = name
	}
	if err := cfg.Save(); err != nil {
		// A new account that is not in the config cannot be removed
		// with `auth logout`, so do not leave its secret behind.
		kept := "kept"
		if isNew {
			if derr := store.Delete(key); derr == nil {
				kept = "removed"
			}
			delete(prof.Platforms, id)
			if newProfile {
				delete(cfg.Profiles, name)
			}
		} else {
			*acct = before
		}
		cfg.CurrentProfile = prevCurrent
		return fmt.Errorf("save config: %w (stored %s credentials for profile %q were %s)", err, id, name, kept)
	}
	if !isNew {
		forgetUncovered(ctx, rt, prov, name, before.Metadata, res.Metadata)
	}
	label := res.Label
	if label != "" {
		label = " (" + label + ")"
	}
	rt.Infof("logged in to %s in profile %q%s; credentials stored in %s", prov.DisplayName(), name, label, store.Name())
	return nil
}

// forgetUncovered brings the inventory in line with a re-login that changed
// what the account covers (platform.CoverageChanger: the projects of a
// Google Cloud account, or the accounts of a Cloudflare login, that are not
// disabled): the rows cached for what it
// no longer covers are dropped (the trees the provider names, and what it
// drops itself as an app.CoverageForgetter), and its cached sets are made
// due. The login has succeeded by now, so a failure here is a warning that
// says how to get there by hand.
func forgetUncovered(ctx context.Context, rt *app.Runtime, prov platform.Provider, name string, before, after map[string]string) {
	cc, ok := prov.(platform.CoverageChanger)
	if !ok {
		return
	}
	dropped, changed := cc.CoverageChange(before, after)
	if !changed {
		return
	}
	err := func() error {
		db, err := rt.DB()
		if err != nil {
			return err
		}
		for _, tree := range dropped {
			if err := db.PurgeTree(ctx, prov.ID(), name, tree); err != nil {
				return err
			}
		}
		if cf, ok := prov.(app.CoverageForgetter); ok {
			if err := cf.ForgetUncovered(ctx, rt, name, before, after); err != nil {
				return err
			}
		}
		return db.Expire(ctx, prov.ID(), name)
	}()
	if err != nil {
		rt.Infof("warning: the cached inventory of %s/%s still holds what the account covered before (%v); run `polyctl sync --platform %s --profile %s`", prov.ID(), name, err, prov.ID(), name)
	}
}

// profileRow is one row of `auth list`: an account, or a profile without
// accounts, which has no platform.
type profileRow struct {
	Name      string            `json:"name" yaml:"name"`
	Platform  platform.ID       `json:"platform,omitempty" yaml:"platform,omitempty"`
	Current   bool              `json:"current" yaml:"current"`
	Backend   string            `json:"credential_backend,omitempty" yaml:"credential_backend,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
	UpdatedAt *time.Time        `json:"updated_at,omitempty" yaml:"updated_at,omitempty"`
}

// noAccounts stands in for the account of a profile that has none.
const noAccounts = "(no accounts)"

func profileRows(cfg *config.Config) []profileRow {
	var rows []profileRow
	for _, n := range cfg.ProfileNames() {
		prof := cfg.Profiles[n]
		current := n == cfg.CurrentProfile
		if len(prof.Platforms) == 0 {
			// Listed too: it can be current, renamed, removed and logged in to.
			rows = append(rows, profileRow{Name: n, Current: current})
			continue
		}
		for _, id := range prof.PlatformIDs() {
			a := prof.Platforms[id]
			// Only a real timestamp: a pointer to the zero time is left out
			// of YAML but printed by JSON as year 1.
			var updated *time.Time
			if !a.UpdatedAt.IsZero() {
				u := a.UpdatedAt
				updated = &u
			}
			rows = append(rows, profileRow{Name: n, Platform: id, Current: current, Backend: a.CredentialBackend, Metadata: a.Metadata, UpdatedAt: updated})
		}
	}
	return rows
}

func metaSummary(m map[string]string) string {
	keys := []string{"account", "account_id", "email", "user", "username", "project", "region", "site", "method"}
	var parts []string
	for _, k := range keys {
		if v := metaFact(m, k); v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

// metaFact is "key=value" for a key of the metadata of an account, "" when
// the account does not have it.
func metaFact(m map[string]string, k string) string {
	v := m[k]
	if v == "" {
		if k == "account_id" {
			// A Cloudflare login without a default account (its
			// credentials could not list their accounts) may still hold
			// disabled ones.
			return strings.TrimSpace(noDefaultNote(m["disabled_accounts"]))
		}
		return ""
	}
	switch k {
	case "project":
		// A Google Cloud account names its default project and how many
		// projects are disabled: every other one its credentials see is
		// enabled, which only Google Cloud can count.
		v += disabledNote(m["disabled_projects"], v)
	case "account_id":
		// A Cloudflare login names its default account and how many
		// accounts are disabled, in the same way. The account of another
		// platform has no such list.
		v += disabledNote(m["disabled_accounts"], v)
	}
	return k + "=" + v
}

// metaCells is the summary of the metadata of an account as the cells of a
// selection list, one per kind of fact whatever the platform calls it: the
// account, the user, the project or region, the method and the site. A
// kind the account does not have is an empty cell.
func metaCells(m map[string]string) []string {
	var cells []string
	for _, kind := range [][]string{
		{"account", "account_id"},
		{"email", "user", "username"},
		{"project", "region"},
		{"method"},
		{"site"},
	} {
		var facts []string
		for _, k := range kind {
			if v := metaFact(m, k); v != "" {
				facts = append(facts, v)
			}
		}
		cells = append(cells, strings.Join(facts, " "))
	}
	return cells
}

// disabledNote is " (N disabled)" for the N projects or accounts of the
// comma-separated list of disabled ones other than def, the default, which
// is never disabled; "" for none.
func disabledNote(list, def string) string {
	if n := countOthers(list, def); n > 0 {
		return fmt.Sprintf(" (%d disabled)", n)
	}
	return ""
}

// noDefaultNote is "no default account (N disabled)" for the N disabled
// accounts of a Cloudflare login that has no default account; "" for none.
func noDefaultNote(list string) string {
	if note := disabledNote(list, ""); note != "" {
		return "no default account" + note
	}
	return ""
}

// countOthers counts the distinct ids of a comma-separated list other than
// def.
func countOthers(list, def string) int {
	n := 0
	seen := map[string]bool{def: true}
	for _, p := range strings.Split(list, ",") {
		if p = strings.TrimSpace(p); p != "" && !seen[p] {
			seen[p] = true
			n++
		}
	}
	return n
}

func newAuthListCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List every profile and its platform accounts",
		Long: `List every profile and its platform accounts, one row per account.

The current profile is marked with "*". A profile without accounts is
listed too. The list comes from the local configuration: nothing is
verified. "polyctl auth status" verifies the credentials.

Details: docs/accounts.md#auth-list`,
		Example: `  polyctl auth list
  polyctl auth list -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rt.Config()
			if err != nil {
				return err
			}
			rows := profileRows(cfg)
			return rt.RenderTitled(accountsTitle(rows), rows, func() output.Grid { return profileGrid(rows) })
		},
	}
}

// accountsTitle is the title of the table of `auth list`: how many
// accounts it lists, "" when there is none.
func accountsTitle(rows []profileRow) string {
	n := 0
	for _, r := range rows {
		if r.Platform != "" {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return output.Count(n, "account", "accounts")
}

// profileGrid is the table of `auth list`.
func profileGrid(rows []profileRow) output.Grid {
	// PROFILE and PLATFORM name the account of a row: they always show.
	g := output.Grid{Headers: []string{"", "PROFILE", "PLATFORM", "STORE", "DETAILS"}, Empty: "no accounts configured; run `polyctl auth login <platform> [--profile <name>]`",
		Context: []string{"STORE"}, Optional: []string{"", "DETAILS"}}
	for _, r := range rows {
		cur := ""
		if r.Current {
			cur = "*"
		}
		if r.Platform == "" {
			g.Rows = append(g.Rows, []string{cur, r.Name, "", "", noAccounts})
			continue
		}
		g.Rows = append(g.Rows, []string{cur, r.Name, string(r.Platform), r.Backend, metaSummary(r.Metadata)})
	}
	return g
}

func newAuthUseCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "use <profile>",
		Short: "Set the current profile",
		Long: `Set the current profile, the one later commands default to.

On a terminal, leave the profile out to choose it from a list. In scripts
the profile is required.

Details: docs/accounts.md#auth-use`,
		Example: `  # make acme the current profile
  polyctl auth use acme

  # on a terminal: choose the profile from a list
  polyctl auth use`,
		Args: oneArgOrInteractive(rt, errProfileRequired),
		ValidArgsFunction: func(cmd *cobra.Command, args []string, tc string) ([]string, cobra.ShellCompDirective) {
			if len(args) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			return completeProfiles(rt)(cmd, args, tc)
		},
		RunE: quietAbort(rt, func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				name, err := pickProfile(rt, "Switch to which profile?")
				if err != nil {
					return err
				}
				args = []string{name}
			}
			return useProfile(rt, args[0])
		}),
	}
}

// useProfile makes a profile the current one.
func useProfile(rt *app.Runtime, name string) error {
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	if _, err := cfg.Profile(name); err != nil {
		return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	prev := cfg.CurrentProfile
	cfg.CurrentProfile = name
	if err := cfg.Save(); err != nil {
		cfg.CurrentProfile = prev
		return fmt.Errorf("save config: %w", err)
	}
	rt.Infof("current profile set to %q", name)
	return nil
}

type statusRow struct {
	Name     string      `json:"name" yaml:"name"`
	Platform platform.ID `json:"platform" yaml:"platform"`
	Current  bool        `json:"current" yaml:"current"`
	OK       bool        `json:"ok" yaml:"ok"`
	// Verified is false under --offline: the credentials are present but
	// were not checked against the platform, and Identity is empty.
	Verified bool               `json:"verified" yaml:"verified"`
	Identity *platform.Identity `json:"identity,omitempty" yaml:"identity,omitempty"`
	Error    string             `json:"error,omitempty" yaml:"error,omitempty"`
}

func newAuthStatusCmd(rt *app.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Verify the stored credentials of every account",
		Long: `Verify the stored credentials of every account with its platform, and
show who they belong to. --profile limits the check to one profile.

With --offline nothing is verified: the command only checks that the
credentials are stored.

Exit codes:
  3  every account that failed did so for its credentials or permissions
  1  an account failed for another reason (network, platform outage)

Details: docs/accounts.md#auth-status`,
		Example: `  polyctl auth status
  polyctl auth status --profile acme -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			refs, err := rt.Accounts()
			if err != nil {
				return err
			}
			rows, failures, err := verifyAccounts(cmd.Context(), rt, refs)
			if err != nil {
				return err
			}
			if err := rt.Render(rows, func() output.Grid { return statusGrid(rows) }); err != nil {
				return err
			}
			return errVerificationFailed(failures, len(rows))
		},
	}
}

// errVerificationFailed is the error of an auth status run whose accounts
// failed with failures: an authentication error (exit code 3) when every
// one of them is a credential or permission failure, like cert deploy,
// otherwise a general error (exit code 1). A network failure, a timeout or
// a platform outage says nothing about the credentials. Its text only
// counts the failures: the row of each account already says why it failed.
func errVerificationFailed(failures []error, total int) error {
	if len(failures) == 0 {
		return nil
	}
	e := &verificationError{text: fmt.Sprintf("%d of %d account(s) failed verification", len(failures), total), cause: failures[0]}
	for _, err := range failures {
		if !errors.Is(err, platform.ErrUnauthorized) && !errors.Is(err, platform.ErrForbidden) {
			e.cause = nil
			break
		}
	}
	return e
}

// verificationError is the summary of the failed accounts of auth status.
// cause, the first failure, is set when every failure is one of credentials
// or permissions, and gives the error its exit code without being printed
// a second time.
type verificationError struct {
	text  string
	cause error
}

func (e *verificationError) Error() string { return e.text }
func (e *verificationError) Unwrap() error { return e.cause }

// statusError is the text of the row of an account that failed: the error
// without the "open <platform> profile <name>" its opening put in front,
// which the columns of the row already say.
func statusError(ref config.AccountRef, err error) string {
	return strings.TrimPrefix(err.Error(), fmt.Sprintf("open %s profile %q: ", ref.Platform, ref.Profile))
}

// verifyAccounts checks the credentials of each account and returns the
// failures. It stops when ctx is cancelled (Ctrl-C) and returns ctx's error:
// the accounts left would only fail with it.
func verifyAccounts(ctx context.Context, rt *app.Runtime, refs []config.AccountRef) (rows []statusRow, failures []error, err error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, nil, err
	}
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return rows, failures, err
		}
		row := statusRow{Name: ref.Profile, Platform: ref.Platform, Current: ref.Profile == cfg.CurrentProfile}
		id, err := verifyAccount(ctx, rt, ref)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return rows, failures, ctxErr
			}
			row.Error = statusError(ref, err)
			failures = append(failures, err)
		} else {
			row.OK = true
			row.Verified = !rt.Flags.Offline
			row.Identity = id
		}
		rows = append(rows, row)
	}
	return rows, failures, nil
}

// statusGrid is the table of `auth status`.
func statusGrid(rows []statusRow) output.Grid {
	g := output.Grid{Headers: []string{"", "PROFILE", "PLATFORM", "STATUS", "IDENTITY"}, Empty: "no accounts configured",
		Optional: []string{"", "IDENTITY"}}
	for _, r := range rows {
		cur := ""
		if r.Current {
			cur = "*"
		}
		st, id := "ok", ""
		switch {
		case !r.OK:
			st, id = "FAILED", r.Error
		case !r.Verified:
			id = "present (not verified)"
		case r.Identity != nil:
			id = identitySummary(r.Identity)
		}
		g.Rows = append(g.Rows, []string{cur, r.Name, string(r.Platform), st, id})
	}
	return g
}

func identitySummary(id *platform.Identity) string {
	var parts []string
	if id.Account != "" {
		// Extra["disabled_projects"] are the disabled projects of a Google
		// Cloud account, whose Account is the default project;
		// Extra["disabled_accounts"] the disabled accounts of a Cloudflare
		// login, or of an AWS login made with an AWS profile, whose Account
		// is the default account.
		note := disabledNote(id.Extra["disabled_projects"], id.Account)
		if note == "" {
			note = disabledNote(id.Extra["disabled_accounts"], id.Account)
		}
		parts = append(parts, id.Account+note)
	} else if note := noDefaultNote(id.Extra["disabled_accounts"]); note != "" {
		parts = append(parts, note)
	}
	if id.User != "" {
		parts = append(parts, id.User)
	}
	for _, k := range []string{"email", "name", "arn", "project"} {
		if v := id.Extra[k]; v != "" {
			parts = append(parts, v)
		}
	}
	if v := id.Extra["site"]; v != "" {
		parts = append(parts, "site="+v)
	}
	return strings.Join(parts, " ")
}

func verifyAccount(ctx context.Context, rt *app.Runtime, ref config.AccountRef) (*platform.Identity, error) {
	if rt.Flags.Offline {
		if _, err := rt.LoadProfile(ref.Profile, ref.Platform); err != nil {
			return nil, err
		}
		return nil, nil
	}
	c, _, err := rt.Open(ctx, ref.Profile, ref.Platform)
	if err != nil {
		return nil, err
	}
	return c.Verify(ctx)
}

func newAuthLogoutCmd(rt *app.Runtime) *cobra.Command {
	var keepInventory bool
	cmd := &cobra.Command{
		Use:   "logout [platform] [--profile <name>]",
		Short: "Remove a profile or one of its accounts, with the stored credentials",
		Long: `Remove accounts from polyctl, with their stored credentials and what
the local inventory holds of them.

  - Without a platform, the whole profile is removed.
  - With a platform, only that account is removed, and the profile with
    its last account.

A Cloudflare browser login is also revoked at Cloudflare. When that is not
possible (no network, --offline), a note says so and the account is removed
all the same.

On a terminal:
  Leave --profile out to tick the accounts to remove in a list. You confirm
  before anything is removed; --yes skips the confirmations.

In scripts:
  --profile is required. Naming the profile is the confirmation.

Details: docs/accounts.md#auth-logout`,
		Example: `  # remove the whole profile acme
  polyctl auth logout --profile acme

  # remove only its Cloudflare account
  polyctl auth logout cloudflare --profile acme

  # on a terminal: choose the accounts to remove from a list
  polyctl auth logout`,
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completePlatforms,
		RunE: quietAbort(rt, func(cmd *cobra.Command, args []string) error {
			name := rt.Flags.Profile
			if name == "" {
				if !rt.Interactive() {
					return usageErr("--profile <name> is required")
				}
				var only platform.ID
				if len(args) == 1 {
					id, err := platform.Parse(args[0])
					if err != nil {
						return usageErr("%v", err)
					}
					only = id
				}
				keep := keepUnset
				if cmd.Flags().Changed("keep-inventory") {
					keep = keepNo
					if keepInventory {
						keep = keepYes
					}
				}
				return removeInteractive(cmd.Context(), rt, only, keep)
			}
			var cfg *config.Config
			var ids []platform.ID
			// resolve names what to remove in the config as loaded now.
			resolve := func() error {
				var err error
				if cfg, err = rt.Config(); err != nil {
					return err
				}
				prof, err := cfg.Profile(name)
				if err != nil {
					return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
				}
				ids = prof.PlatformIDs()
				if len(args) == 1 {
					id, err := platform.Parse(args[0])
					if err != nil {
						return usageErr("%v", err)
					}
					if _, ok := prof.Platforms[id]; !ok {
						return fmt.Errorf("%w: profile %q has no %s account", platform.ErrNotFound, name, id)
					}
					ids = []platform.ID{id}
				}
				return nil
			}
			if err := resolve(); err != nil {
				return err
			}
			if _, err := rt.Creds(); err != nil {
				return err
			}
			if errors.Is(cfg.Unchanged(), config.ErrChanged) {
				// Another polyctl process saved the config since this one
				// started (two commands run together after an upgrade:
				// the other one moved the secrets). Remove from the file
				// as it is now.
				if _, err := rt.ReloadConfig(); err != nil {
					return err
				}
				if err := resolve(); err != nil {
					return err
				}
			}
			if len(ids) == 0 {
				if err := removeEmptyProfile(rt, name); err != nil {
					return err
				}
			}
			for _, id := range ids {
				if err := removeAccount(cmd.Context(), rt, config.AccountRef{Profile: name, Platform: id}, keepInventory); err != nil {
					return err
				}
			}
			_, kept := cfg.Profiles[name]
			removedProfile := !kept
			if removedProfile {
				rt.Infof("profile %q removed", name)
			} else {
				rt.Infof("%s account removed from profile %q", ids[0], name)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&keepInventory, "keep-inventory", false, "keep what the local inventory holds of the removed accounts")
	return cmd
}

// removeEmptyProfile removes a profile without accounts (hand-edited config).
func removeEmptyProfile(rt *app.Runtime, name string) error {
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	prof, had := cfg.Profiles[name]
	prevCurrent := cfg.CurrentProfile
	delete(cfg.Profiles, name)
	if cfg.CurrentProfile == name {
		cfg.CurrentProfile = ""
	}
	if err := cfg.Save(); err != nil {
		if had {
			cfg.Profiles[name] = prof
		}
		cfg.CurrentProfile = prevCurrent
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// revokeTimeout bounds the call that withdraws an authorization on the
// platform while an account is removed.
const revokeTimeout = 20 * time.Second

// revokeAuthorization withdraws the authorization an account holds on its
// platform (platform.Revoker), before its secret is removed. It is best
// effort and never keeps the account from being removed: without the
// network (--offline), or when the platform cannot be told, a note says
// that the authorization is still valid there.
func revokeAuthorization(ctx context.Context, rt *app.Runtime, ref config.AccountRef) {
	prov, err := platform.Get(ref.Platform)
	if err != nil {
		return
	}
	rv, ok := prov.(platform.Revoker)
	if !ok {
		return
	}
	p, err := rt.LoadProfile(ref.Profile, ref.Platform)
	if err != nil || !rv.CanRevoke(p) {
		// No secret within reach, or nothing on the platform to withdraw.
		return
	}
	const note = "note: the %s authorization of profile %q could not be revoked (%v); the account is removed here, but the authorization stays valid on the platform until it is withdrawn there"
	if rt.Flags.Offline {
		rt.Infof(note, ref.Platform, ref.Profile, app.ErrOffline)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	if err := rv.Revoke(rctx, p); err != nil {
		rt.Infof(note, ref.Platform, ref.Profile, err)
		return
	}
	rt.Verbosef("revoked the %s authorization of profile %q", ref.Platform, ref.Profile)
}

// removeAccount removes one account: the authorization it holds on the
// platform, where there is one (see revokeAuthorization), its cached
// resources (unless keepInventory), its secret and its config entry, and
// the profile itself when that was its last account. The config is saved before returning.
// Nothing is removed when the config file is no longer the one in memory:
// the save at the end would be refused, after the steps that cannot be
// undone.
func removeAccount(ctx context.Context, rt *app.Runtime, ref config.AccountRef, keepInventory bool) error {
	name, id := ref.Profile, ref.Platform
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	prof, err := cfg.Profile(name)
	if err != nil {
		return fmt.Errorf("%w: %v", platform.ErrNotFound, err)
	}
	a, ok := prof.Platforms[id]
	if !ok {
		return fmt.Errorf("%w: profile %q has no %s account", platform.ErrNotFound, name, id)
	}
	store, err := rt.Creds()
	if err != nil {
		return err
	}
	if err := cfg.Unchanged(); err != nil {
		if errors.Is(err, config.ErrChanged) {
			return fmt.Errorf("%w; nothing was removed, run the command again", err)
		}
		return fmt.Errorf("read config: %w", err)
	}
	// Order matters: the inventory first, the secret next and
	// the config entry right after it, so that as little as possible can
	// fail between removing the secret and the account that names it.
	db, err := rt.DB()
	if err != nil {
		return err
	}
	if !keepInventory {
		if err := db.Purge(ctx, id, name); err != nil {
			return err
		}
	}
	// The stored Windows passwords stay (no platform shows them again),
	// but leave the profile: an account logged in later under this name
	// may be another one, which must not take them for its own.
	if err := db.DetachSecrets(ctx, id, name); err != nil {
		return err
	}
	// While the secret is still there: it is what the platform is told with.
	revokeAuthorization(ctx, rt, ref)
	if err := store.Delete(creds.Key(name, string(id))); err != nil && !errors.Is(err, creds.ErrNotFound) {
		return fmt.Errorf("remove credentials: %w", err)
	}
	if !store.Has(a.CredentialBackend) {
		rt.Infof("warning: the %s credentials of profile %q are stored in the %s backend, which is not available now, and were not removed", id, name, a.CredentialBackend)
	}
	if a.LegacySecret {
		switch legacy := a.LegacySecretBackend(); {
		case store.Has(legacy):
			if err := store.Delete(name); err != nil && !errors.Is(err, creds.ErrNotFound) {
				return fmt.Errorf("remove credentials: %w", err)
			}
		case legacy != a.CredentialBackend:
			rt.Infof("warning: an older %s credentials entry of profile %q (stored by polyctl 0.1) is in the %s backend, which is not available now, and was not removed", id, name, legacy)
		}
	}
	prevCurrent := cfg.CurrentProfile
	delete(prof.Platforms, id)
	if len(prof.Platforms) == 0 {
		delete(cfg.Profiles, name)
		if cfg.CurrentProfile == name {
			cfg.CurrentProfile = ""
		}
	}
	// Save after every account, for the same reason.
	if err := cfg.Save(); err != nil {
		// Keep the config in memory equal to the file: the account is still
		// listed there, and running the command again finishes the removal.
		prof.Platforms[id] = a
		cfg.Profiles[name] = prof
		cfg.CurrentProfile = prevCurrent
		if errors.Is(err, config.ErrChanged) {
			// Changed between the check above and the save. Not the text of
			// Save, which says that nothing was saved: something was removed.
			return fmt.Errorf("%w (%s): the %s credentials of profile %q were already removed, but the account is still listed; run the command again to finish",
				config.ErrChanged, cfg.Path(), id, name)
		}
		return fmt.Errorf("save config: %w (the %s credentials of profile %q were already removed, but the account is still listed; run the command again to finish)", err, id, name)
	}
	return nil
}

// pickLoginProfile asks where a login of platform id goes when the platform
// is configured in other profiles only: re-authenticate the account of one
// of them, add another account to the target profile, or a new profile
// (its name checked as it is typed).
func pickLoginProfile(rt *app.Runtime, cfg *config.Config, id platform.ID, others []string, target string) (string, error) {
	var opts []prompt.Option
	for _, o := range others {
		opts = append(opts, prompt.Option{Label: fmt.Sprintf("Re-authenticate %s in profile %s", id, o), Value: o})
	}
	if _, ok := cfg.Profiles[target]; ok || target != "" {
		opts = append(opts, prompt.Option{Label: fmt.Sprintf("Add another %s account to profile %s", id, target), Value: target})
	}
	opts = append(opts, prompt.Option{Label: "New profile...", Value: newProfileValue})
	v, err := rt.Pick().Select(fmt.Sprintf("%s is already configured in profile(s) %s", id, strings.Join(others, ", ")), opts, others[0])
	if err != nil || v != newProfileValue {
		return v, err
	}
	return rt.AskInput("--profile", "Name of the new profile", "", func(s string) error { return checkNewProfileName(cfg, s) })
}
