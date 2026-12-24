package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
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
	cmd.AddCommand(newAuthLoginCmd(rt), newAuthListCmd(rt), newAuthStatusCmd(rt), newAuthLogoutCmd(rt),
		newAuthRenameCmd(rt), newAuthManageCmd(rt))
	// These change local configuration and secrets, which --dry-run does
	// not cover: rather than ignore the flag and change things anyway, they
	// refuse it.
	for _, c := range cmd.Commands() {
		switch c.Name() {
		case "login", "logout", "rename", "manage":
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
	width := 0
	for _, p := range platform.Providers() {
		width = max(width, len(p.ID()))
	}
	var b strings.Builder
	for _, p := range platform.Providers() {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, p.ID(), strings.TrimSpace(p.LoginSummary()))
	}
	return b.String()
}

// loginDocs is the section of docs/accounts.md about the login of each
// platform, for the last line of `auth login <platform> --help`.
var loginDocs = map[platform.ID]string{
	platform.Cloudflare: "docs/accounts.md#cloudflare",
	platform.NameCom:    "docs/accounts.md#namecom",
	platform.GoDaddy:    "docs/accounts.md#godaddy",
	platform.Spaceship:  "docs/accounts.md#spaceship",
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
// stdin instead (any key may use that form). The "api_key" of GoDaddy and
// Spaceship is not listed: it is the public half of the pair, and the
// documented scripted form is --set api_key=<key> --set api_secret=-.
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
			"The credentials are verified, then stored in the system keyring or in a\n" +
			"file only you can read. The account goes to --profile, else to the only\n" +
			"profile (a new \"default\" when there is none). Of several profiles, a\n" +
			"terminal lists them; a script without --profile is exit code 5.\n\n" +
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
  polyctl auth login cf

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
				// A flag of one platform's login (--create-key) names
				// the platform: no list to choose from.
				if id, err = loginFlagsPlatform(cmd); err != nil {
					return err
				}
				if id == "" {
					if id, err = pickPlatform(rt); err != nil {
						return err
					}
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
				if name, err = loginProfile(rt, cfg, id, false); err != nil {
					return err
				}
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
					if v, err = rt.StdinValue(cmd.Context(), k); err != nil {
						return err
					}
				case secretOptionKeys[k] && v != "":
					rt.Infof("warning: --set %s=... is visible in process listings and shell history; pass %s=- to read it from stdin", k, k)
				}
				opts[k] = v
			}
			if err := applyLoginFlags(cmd, prov, opts); err != nil {
				return err
			}
			if err := loginAccount(cmd.Context(), rt, prov, name, opts); err != nil {
				return err
			}
			rt.Infof("next: `polyctl sync` fetches what the account holds, so that `polyctl find` and `polyctl domain list` know it")
			return nil
		}),
	}
	cmd.Flags().StringArrayVar(&sets, "set", nil, "login option of the platform, key=value (repeatable); key=- reads the value from stdin")
	app.FlagValue(cmd.Flags(), "set", "key=value")
	addNoBrowserFlag(rt, cmd)
	addLoginFlags(cmd)
	cmd.SetHelpFunc(loginHelpFunc)
	return cmd
}

// addNoBrowserFlag adds --no-browser to a command that can run a login
// flow. Only auth login and auth manage do, so the flag is theirs and not a
// global one.
func addNoBrowserFlag(rt *app.Runtime, cmd *cobra.Command) {
	cmd.Flags().BoolVar(&rt.Flags.NoBrowser, "no-browser", false, "print the URL of a browser login instead of opening a browser")
}

// addLoginFlags adds the flags of the platforms' own (platform.LoginFlagger)
// to auth login.
func addLoginFlags(cmd *cobra.Command) {
	for _, p := range platform.Providers() {
		lf, ok := p.(platform.LoginFlagger)
		if !ok {
			continue
		}
		for _, f := range lf.LoginFlags() {
			if cmd.Flags().Lookup(f.Name) == nil {
				cmd.Flags().Bool(f.Name, false, f.Usage)
			}
		}
	}
}

// loginFlagsPlatform is the platform whose login flags (LoginFlagger) were
// given, "" when none was. Flags of several platforms are a usage error.
func loginFlagsPlatform(cmd *cobra.Command) (platform.ID, error) {
	var ids []string
	cmd.Flags().Visit(func(fl *pflag.Flag) {
		for _, p := range platform.Providers() {
			lf, ok := p.(platform.LoginFlagger)
			if !ok || slices.Contains(ids, string(p.ID())) {
				continue
			}
			if slices.ContainsFunc(lf.LoginFlags(), func(f platform.LoginFlag) bool { return f.Name == fl.Name }) {
				ids = append(ids, string(p.ID()))
			}
		}
	})
	switch len(ids) {
	case 0:
		return "", nil
	case 1:
		return platform.ID(ids[0]), nil
	}
	return "", usageErr("the flags given are of the logins of %s: pass the platform", strings.Join(ids, " and "))
}

// applyLoginFlags turns the platform flags given into the login options
// they stand for. A flag of another platform, or one whose option --set
// gives another value, is a usage error.
func applyLoginFlags(cmd *cobra.Command, prov platform.Provider, opts map[string]string) error {
	var own []platform.LoginFlag
	if lf, ok := prov.(platform.LoginFlagger); ok {
		own = lf.LoginFlags()
	}
	var err error
	cmd.Flags().Visit(func(fl *pflag.Flag) {
		if err != nil {
			return
		}
		for _, p := range platform.Providers() {
			lf, ok := p.(platform.LoginFlagger)
			if !ok {
				continue
			}
			for _, f := range lf.LoginFlags() {
				if f.Name != fl.Name {
					continue
				}
				i := slices.IndexFunc(own, func(o platform.LoginFlag) bool { return o.Name == f.Name })
				if i < 0 {
					err = usageErr("--%s is a flag of the %s login, not of %s", f.Name, p.ID(), prov.ID())
					return
				}
				if fl.Value.String() != "true" {
					return
				}
				f = own[i]
				if v, set := opts[f.Option]; set && strings.TrimSpace(v) != "" && !strings.EqualFold(strings.TrimSpace(v), f.Value) {
					err = usageErr("--%s and --set %s=%s contradict each other: pass one of them", f.Name, f.Option, v)
					return
				}
				opts[f.Option] = f.Value
				return
			}
		}
	})
	return err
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

// loginProfile is the profile a login without --profile goes to: with no
// profile yet, a new one named "default"; with one profile, that one,
// without a question. With several (or always, when ask is set: the menu
// of auth manage), a terminal lists them with "New profile...", and a
// script gets an AmbiguousError (exit code 5) naming them and --profile.
func loginProfile(rt *app.Runtime, cfg *config.Config, id platform.ID, ask bool) (string, error) {
	names := cfg.ProfileNames()
	switch {
	case len(names) == 0 && !ask:
		return config.DefaultProfile, nil
	case len(names) == 1 && !ask:
		return names[0], nil
	}
	amb := &app.AmbiguousError{What: fmt.Sprintf("profile for the %s login", id), Candidates: names,
		Hint: "pass --profile <name> to choose; a new name creates that profile"}
	if !rt.Interactive() {
		return "", amb
	}
	name := newProfileValue
	if opts := profileOptions(cfg); len(opts) > 0 {
		opts = append(opts, prompt.Option{Label: "New profile...", Value: newProfileValue, Open: true})
		v, err := rt.Pick().Select(fmt.Sprintf("Log in to %s in which profile?", id), opts, "")
		if err != nil {
			return "", err
		}
		name = v
	}
	if name != newProfileValue {
		return name, nil
	}
	def := ""
	if len(names) == 0 {
		def = config.DefaultProfile
	}
	name, err := rt.Pick().Input("Name of the new profile", def, func(s string) error { return checkNewProfileName(cfg, s) })
	if err != nil {
		return "", err
	}
	// The terminal picker validates already; an injected one may not.
	if err := checkNewProfileName(cfg, name); err != nil {
		return "", usageErr("%v", err)
	}
	return name, nil
}

// loginAccount runs a platform's login flow and stores the account in the
// profile name, creating the profile when needed. An account the profile
// has on the platform is re-authenticated.
func loginAccount(ctx context.Context, rt *app.Runtime, prov platform.Provider, name string, opts map[string]string) error {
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
	res, err := runLogin(ctx, rt, prov, rt.LoginInput(name, opts, existing))
	if err != nil {
		return err
	}
	var lost []platform.Owner
	if acct != nil {
		if lost, err = lostAccounts(ctx, rt, prov, name, existing, res.Sees); err != nil {
			return err
		}
		if name, err = profileForHolder(rt, cfg, id, name, existing, res.Metadata, lost); err != nil {
			return err
		}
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
	var replaced *platform.Profile
	if !isNew {
		replaced = createdByLogin(rt, prov, name, res)
	}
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
	newProfile := prof == nil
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
		return fmt.Errorf("save config: %w (stored %s credentials for profile %q were %s)", err, id, name, kept)
	}
	if !isNew {
		forgetUncovered(ctx, rt, prov, name, before.Metadata, res, lost)
	}
	switch {
	case res.AfterStore != nil:
		res.AfterStore(ctx)
	case replaced != nil:
		revokeReplaced(ctx, rt, prov, *replaced)
	}
	label := res.Label
	if label != "" {
		label = " (" + label + ")"
	}
	rt.Infof("logged in to %s in profile %q%s; credentials stored in %s", prov.DisplayName(), name, label, store.Name())
	return nil
}

// runLogin runs the login flow of prov. When the platform refuses what was
// typed in, a terminal offers to type it again: the platform, the profile
// and the way to log in stay as they were chosen, and the page a token
// comes from is not opened a second time. A credential from --set, the
// environment or a file would be refused again, and so ends the login.
func runLogin(ctx context.Context, rt *app.Runtime, prov platform.Provider, in platform.LoginInput) (*platform.LoginResult, error) {
	for {
		typed := in.Prompt.SecretsRead()
		res, err := prov.Login(ctx, in)
		refused := errors.Is(err, platform.ErrUnauthorized) || errors.Is(err, platform.ErrForbidden)
		if !refused || !in.Interactive || in.Prompt.SecretsRead() == typed || ctx.Err() != nil {
			return res, err
		}
		rt.Infof("%v", err)
		if again, aerr := in.Picker.Confirm("The login was refused. Enter the credentials again?", true); aerr != nil || !again {
			return nil, err
		}
		in.NoBrowser = true
	}
}

// profileForHolder is the profile a login goes to that turned out to be of
// another account than the one profile name holds on the platform: before
// and after are the metadata of the two logins. A terminal asks whether to
// keep both, the new one in a profile of its own, or to replace the one
// there. A script goes on as it was told, and the replacement is said. A
// login of the same account goes to name, without a word.
//
// The same is asked and said for a login that works on several accounts
// and does not see some that the one before covered (lostAccounts).
func profileForHolder(rt *app.Runtime, cfg *config.Config, id platform.ID, name string, before, after map[string]string, lost []platform.Owner) (string, error) {
	was, is := differentHolder(id, before, after)
	note := fmt.Sprintf("profile %q held %s of %s until now, this login is %s", name, was, id, is)
	title := fmt.Sprintf("Profile %s is logged in to %s of %s. Where does %s go?", name, was, id, is)
	replace := fmt.Sprintf("Profile %s, in place of %s", name, was)
	if was == "" {
		if len(lost) == 0 {
			return name, nil
		}
		names := make([]string, len(lost))
		for i, o := range lost {
			names[i] = platform.Target{Platform: id}.WithOwner(o).Holder()
		}
		gone := strings.Join(names, ", ")
		note = fmt.Sprintf("profile %q covered %s of %s until now, which this login does not see", name, gone, id)
		title = fmt.Sprintf("This login does not see %s, which profile %s covers. Where does it go?", gone, name)
		replace = fmt.Sprintf("Profile %s, which then no longer covers %s", name, gone)
	}
	if !rt.Interactive() || rt.Flags.Yes {
		rt.Infof("note: %s; to keep both, log in with --profile <new name>", note)
		return name, nil
	}
	v, err := rt.Pick().Select(title, []prompt.Option{
		{Label: "A new profile, so that polyctl manages both", Value: newProfileValue},
		{Label: replace, Value: name},
	}, newProfileValue)
	if err != nil || v != newProfileValue {
		return name, err
	}
	if v, err = rt.Pick().Input("Name of the new profile", "", func(s string) error { return checkNewProfileName(cfg, s) }); err != nil {
		return "", err
	}
	// The terminal picker validates already; an injected one may not.
	if err := checkNewProfileName(cfg, v); err != nil {
		return "", usageErr("%v", err)
	}
	return v, nil
}

// lostAccounts are the accounts (or projects) the cached inventory of a
// login holds something of, and that are not among sees, the ones the
// credentials of a new login list, by name. None when those cannot list
// them (nil).
func lostAccounts(ctx context.Context, rt *app.Runtime, prov platform.Provider, profile string, meta map[string]string, sees []string) ([]platform.Owner, error) {
	namer, ok := prov.(platform.OwnerAccounter)
	if !ok || len(sees) == 0 {
		return nil, nil
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	rows, err := db.List(ctx, inventory.Query{Platform: prov.ID(), Profile: profile})
	if err != nil {
		return nil, err
	}
	byID := map[string]platform.Owner{}
	for _, r := range rows {
		if r.Type == platform.ResDNSRecord {
			continue // its zone has a row
		}
		o := namer.OwnerAccount(meta, r.Type, r.ID, r.ParentID, r.Data)
		if o.ID != "" && !slices.Contains(sees, o.ID) && byID[o.ID].Name == "" {
			byID[o.ID] = o
		}
	}
	lost := slices.Collect(maps.Values(byID))
	slices.SortFunc(lost, func(a, b platform.Owner) int {
		return cmp.Or(cmp.Compare(a.String(), b.String()), cmp.Compare(a.ID, b.ID))
	})
	return lost, nil
}

// differentHolder names the holders of two logins of platform id
// ("account 123456789012"), when they are known to be two; "" and "" for one
// holder, and when that cannot be told (platform.LoginHolder).
func differentHolder(id platform.ID, before, after map[string]string) (was, is string) {
	prov, err := platform.Get(id)
	if err != nil {
		return "", ""
	}
	h, ok := prov.(platform.LoginHolder)
	if !ok {
		return "", ""
	}
	kindWas, nameWas := h.LoginHolder(before)
	kindIs, nameIs := h.LoginHolder(after)
	if nameWas == "" || nameIs == "" || kindWas != kindIs || nameWas == nameIs {
		return "", ""
	}
	return kindWas + " " + nameWas, kindIs + " " + nameIs
}

// forgetUncovered brings the inventory in line with a re-login that changed
// what the account covers: the projects of a Google Cloud account, or the
// accounts of a Cloudflare login, that are not disabled
// (platform.CoverageChanger), and lost, the ones the new credentials do not
// see. The rows cached for what it no longer covers are dropped (the trees
// the provider names, and what it drops itself as an app.CoverageForgetter),
// and its cached sets are made due. When the login is of another account
// and nothing says which rows are whose, all of them are dropped. The login
// has succeeded by now, so a failure here is a warning that says how to get
// there by hand.
func forgetUncovered(ctx context.Context, rt *app.Runtime, prov platform.Provider, name string, before map[string]string, res *platform.LoginResult, lost []platform.Owner) {
	after := res.Metadata
	var dropped []string
	changed := len(lost) > 0
	if cc, ok := prov.(platform.CoverageChanger); ok {
		d, c := cc.CoverageChange(before, after)
		dropped, changed = d, changed || c
	}
	for _, o := range lost {
		if !slices.Contains(dropped, o.ID) {
			dropped = append(dropped, o.ID)
		}
	}
	other, _ := differentHolder(prov.ID(), before, after)
	replaced := other != "" && len(res.Sees) == 0 && !changed
	if !changed && !replaced {
		return
	}
	err := func() error {
		db, err := rt.DB()
		if err != nil {
			return err
		}
		if replaced {
			return db.Purge(ctx, prov.ID(), name)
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
		if len(prof.Platforms) == 0 {
			// Listed too: it can be renamed, removed and logged in to.
			rows = append(rows, profileRow{Name: n})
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
			rows = append(rows, profileRow{Name: n, Platform: id, Backend: a.CredentialBackend, Metadata: a.Metadata, UpdatedAt: updated})
		}
	}
	return rows
}

func metaSummary(m map[string]string) string {
	keys := []string{"account", "account_id", "key_prefix", "email", "user", "username", "iam_user", "project", "region", "site", "method"}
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
			// A Cloudflare login that stores no account (its credentials
			// list their accounts) may hold disabled ones.
			return disabledAccountsNote(m["disabled_accounts"])
		}
		return ""
	}
	switch k {
	case "key_prefix":
		// The start of a key tells logins apart whose platform names no
		// account.
		for _, named := range []string{"account", "account_id", "email", "user", "username"} {
			if m[named] != "" {
				return ""
			}
		}
		k = "key"
	case "project":
		// A Google Cloud account names the project it checks its
		// credentials against and how many projects are disabled: every
		// other one its credentials see is enabled, which only Google
		// Cloud can count.
		v += disabledNote(m["disabled_projects"])
	case "account_id":
		// A Cloudflare login whose credentials cannot list their accounts
		// names its account and how many accounts are disabled, in the
		// same way. The account of another platform has no such list.
		v += disabledNote(m["disabled_accounts"])
	}
	return k + "=" + v
}

// disabledNote is " (N disabled)" for the N distinct projects or accounts
// of a comma-separated list of disabled ones; "" for none.
func disabledNote(list string) string { return coverageNote("", countDistinct(list)) }

// coverageNote says which accounts (or projects) a login works on beside
// the one it is named after: " (3 projects enabled, 1 disabled)". enabled
// is that part in words, "" when it is one or not known; "" for neither.
func coverageNote(enabled string, disabled int) string {
	var said []string
	if enabled != "" {
		said = append(said, enabled)
	}
	if disabled > 0 {
		said = append(said, fmt.Sprintf("%d disabled", disabled))
	}
	if len(said) == 0 {
		return ""
	}
	return " (" + strings.Join(said, ", ") + ")"
}

// disabledAccountsNote is "N disabled accounts" for the N disabled accounts
// of a login whose metadata names no account; "" for none.
func disabledAccountsNote(list string) string {
	switch n := countDistinct(list); n {
	case 0:
		return ""
	case 1:
		return "1 disabled account"
	default:
		return fmt.Sprintf("%d disabled accounts", n)
	}
}

// countDistinct counts the distinct ids of a comma-separated list.
func countDistinct(list string) int {
	n := 0
	seen := map[string]bool{}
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

A profile without accounts is listed too. The list comes from the local
configuration: nothing is verified. "polyctl auth status" verifies the
credentials.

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
	g := output.Grid{Headers: []string{"PROFILE", "PLATFORM", "STORE", "DETAILS"}, Empty: app.NoAccounts,
		Context: []string{"STORE"}, Optional: []string{"DETAILS"}}
	for _, r := range rows {
		if r.Platform == "" {
			g.Rows = append(g.Rows, []string{r.Name, "", "", noAccounts})
			continue
		}
		g.Rows = append(g.Rows, []string{r.Name, string(r.Platform), r.Backend, metaSummary(r.Metadata)})
	}
	return g
}

type statusRow struct {
	Name     string      `json:"name" yaml:"name"`
	Platform platform.ID `json:"platform" yaml:"platform"`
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
			return errVerificationFailed(failures, len(rows), refusedLogins(rows, failures))
		},
	}
}

// errVerificationFailed is the error of an auth status run whose accounts
// failed with failures: an authentication error (exit code 3) when every
// one of them is a credential or permission failure, like cert deploy,
// otherwise a general error (exit code 1). A network failure, a timeout or
// a platform outage says nothing about the credentials. Its text counts the
// failures, since the row of each account already says why it failed, and
// names the commands that log in again to the refused accounts.
func errVerificationFailed(failures []error, total int, refused []config.AccountRef) error {
	if len(failures) == 0 {
		return nil
	}
	e := &verificationError{text: fmt.Sprintf("%d of %s failed verification", len(failures), output.Count(total, "account", "accounts")), cause: failures[0]}
	if len(refused) > 0 {
		cmds := make([]string, len(refused))
		for i, ref := range refused {
			cmds[i] = "`" + app.LoginCommand(ref) + "`"
		}
		e.text += "; log in again with " + strings.Join(cmds, ", ")
	}
	for _, err := range failures {
		if !errors.Is(err, platform.ErrUnauthorized) && !errors.Is(err, platform.ErrForbidden) {
			e.cause = nil
			break
		}
	}
	return e
}

// refusedLogins are the accounts of rows whose credentials the platform
// refused: a new login puts them right. failures are the errors of the rows
// that failed, in the order of the rows.
func refusedLogins(rows []statusRow, failures []error) []config.AccountRef {
	var refs []config.AccountRef
	i := 0
	for _, r := range rows {
		if r.OK {
			continue
		}
		if errors.Is(failures[i], platform.ErrUnauthorized) {
			refs = append(refs, config.AccountRef{Profile: r.Name, Platform: r.Platform})
		}
		i++
	}
	return refs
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
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return rows, failures, err
		}
		row := statusRow{Name: ref.Profile, Platform: ref.Platform}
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
	g := output.Grid{Headers: []string{"PROFILE", "PLATFORM", "STATUS", "IDENTITY"}, Empty: app.NoAccounts,
		Optional: []string{"IDENTITY"}}
	for _, r := range rows {
		st, id := "ok", ""
		switch {
		case !r.OK:
			st, id = "FAILED", r.Error
		case !r.Verified:
			id = "present (not verified)"
		case r.Identity != nil:
			id = identitySummary(r.Identity)
		}
		g.Rows = append(g.Rows, []string{r.Name, string(r.Platform), st, id})
	}
	return g
}

func identitySummary(id *platform.Identity) string {
	var parts []string
	if id.Account != "" {
		// Extra["disabled_projects"] are the disabled projects of a Google
		// Cloud account, whose Account is the project it checks against;
		// Extra["disabled_accounts"] the disabled accounts of a Cloudflare
		// login, or of an AWS login made with an AWS profile, whose Account
		// is the account of the credentials.
		off := countDistinct(id.Extra["disabled_projects"])
		if off == 0 {
			off = countDistinct(id.Extra["disabled_accounts"])
		}
		parts = append(parts, id.Account+coverageNote(id.Enabled(), off))
	} else if id.Enabled() != "" {
		parts = append(parts, strings.Trim(coverageNote(id.Enabled(), countDistinct(id.Extra["disabled_accounts"])), " ()"))
	} else if note := disabledAccountsNote(id.Extra["disabled_accounts"]); note != "" {
		parts = append(parts, note)
	}
	// The account of a name.com login is its username.
	if id.User != "" && id.User != id.Account {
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

The access key an AWS login made with --create-key is deleted too, after
a confirmation on a terminal, or with --yes in scripts. The IAM user stays.

On a terminal:
  Leave --profile out to tick the accounts to remove in a list, and confirm.
  With --profile, one account is removed at once; a profile with several is
  removed after a confirmation that lists them. --yes skips the confirmations.

In scripts:
  Naming the profile is the confirmation. --profile may be left out with a
  platform that has one login only.

Details: docs/accounts.md#auth-logout`,
		Example: `  # remove the whole profile acme
  polyctl auth logout --profile acme

  # remove only its Cloudflare account
  polyctl auth logout cf --profile acme

  # on a terminal: choose the accounts to remove from a list
  polyctl auth logout`,
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: completePlatforms,
		RunE: quietAbort(rt, func(cmd *cobra.Command, args []string) error {
			var only platform.ID
			if len(args) == 1 {
				var err error
				if only, err = logoutPlatform(rt, args[0]); err != nil {
					return err
				}
			}
			name := rt.Flags.Profile
			if name == "" && !rt.Interactive() {
				var err error
				if name, err = onlyProfileOf(rt, only); err != nil {
					return err
				}
			}
			if name == "" {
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
			// resolve names what to remove in the config as loaded now.
			resolve := func() (refs []config.AccountRef, err error) {
				if cfg, err = rt.Config(); err != nil {
					return nil, err
				}
				prof, err := cfg.Profile(name)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", platform.ErrNotFound, err)
				}
				for _, id := range prof.PlatformIDs() {
					if only == "" || id == only {
						refs = append(refs, config.AccountRef{Profile: name, Platform: id})
					}
				}
				if only != "" && len(refs) == 0 {
					return nil, fmt.Errorf("%w: profile %q has no %s account", platform.ErrNotFound, name, only)
				}
				return refs, nil
			}
			refs, err := resolve()
			if err != nil {
				return err
			}
			// One account goes as it was named. A profile with several takes
			// them all along, which its name does not say.
			if len(refs) > 1 && rt.Interactive() && !rt.Flags.Yes {
				rt.Infof("The following will be removed, with the stored credentials:")
				for _, ref := range refs {
					rt.Infof("  account  %s", accountLabel(cfg, ref))
				}
				ok, err := rt.Pick().Confirm(fmt.Sprintf("Remove profile %s with its %d accounts?", name, len(refs)), false)
				if err != nil {
					return err
				}
				if !ok {
					rt.Infof("cancelled")
					return nil
				}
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
				now, err := resolve()
				if err != nil {
					return err
				}
				if rt.Interactive() && !slices.Equal(now, refs) {
					return fmt.Errorf("the accounts of profile %q changed meanwhile; nothing was removed, run the command again", name)
				}
				refs = now
			}
			if len(refs) == 0 {
				if err := removeEmptyProfile(rt, name); err != nil {
					return err
				}
			}
			for _, ref := range refs {
				if err := removeAccount(cmd.Context(), rt, ref, keepInventory); err != nil {
					return err
				}
				rt.Infof("%s account removed from profile %q", ref.Platform, name)
			}
			if _, kept := cfg.Profiles[name]; !kept {
				rt.Infof("profile %q removed", name)
			}
			return nil
		}),
	}
	cmd.Flags().BoolVar(&keepInventory, "keep-inventory", false, "keep what the local inventory holds of the removed accounts")
	return cmd
}

// onlyProfileOf is the profile auth logout removes the account of platform
// only from in a script that names none: the one that has a login there.
func onlyProfileOf(rt *app.Runtime, only platform.ID) (string, error) {
	if only == "" {
		return "", usageErr("--profile <name> is required")
	}
	cfg, err := rt.Config()
	if err != nil {
		return "", err
	}
	var names []string
	for _, ref := range cfg.Accounts("") {
		if ref.Platform == only {
			names = append(names, ref.Profile)
		}
	}
	switch len(names) {
	case 0:
		return "", fmt.Errorf("%w: no %s account configured", platform.ErrNotFound, only)
	case 1:
		return names[0], nil
	}
	return "", usageErr("--profile <name> is required: %s has the logins %s", only, strings.Join(names, ", "))
}

// logoutPlatform is the platform the argument of auth logout names. The
// name of a profile, the likely mistake, is told apart from a word that is
// neither.
func logoutPlatform(rt *app.Runtime, arg string) (platform.ID, error) {
	id, err := platform.Parse(arg)
	if err == nil {
		return id, nil
	}
	if cfg, cerr := rt.Config(); cerr == nil {
		if _, perr := cfg.Profile(arg); perr == nil {
			return "", usageErr("%q is a profile, not a platform; to remove it with its accounts, run `polyctl auth logout --profile %s`", arg, arg)
		}
	}
	return "", usageErr("%v", err)
}

// removeEmptyProfile removes a profile without accounts (hand-edited config).
func removeEmptyProfile(rt *app.Runtime, name string) error {
	cfg, err := rt.Config()
	if err != nil {
		return err
	}
	prof, had := cfg.Profiles[name]
	delete(cfg.Profiles, name)
	if err := cfg.Save(); err != nil {
		if had {
			cfg.Profiles[name] = prof
		}
		return fmt.Errorf("save config: %w", err)
	}
	return nil
}

// createdByLogin is the stored login of profile name when it holds what
// it created on the platform (platform.RevokeAsker: an access key) and the
// new login res does not hold the same: a re-login with another method
// would otherwise leave it on the platform without a record. It is read
// before the new secret replaces the stored one.
func createdByLogin(rt *app.Runtime, prov platform.Provider, name string, res *platform.LoginResult) *platform.Profile {
	rv, ok := prov.(platform.Revoker)
	ra, asks := prov.(platform.RevokeAsker)
	if !ok || !asks || res.AfterStore != nil {
		return nil
	}
	p, err := rt.LoadProfile(name, prov.ID())
	if err != nil || !rv.CanRevoke(p) || ra.RevokeWhat(p) == "" || maps.Equal(p.Secret, res.Secret) {
		return nil
	}
	return &p
}

// revokeReplaced offers to withdraw what the replaced login p created on
// the platform, now that the new login is stored: --yes deletes it, a
// terminal asks, a script keeps it with a note. A failure is a warning.
func revokeReplaced(ctx context.Context, rt *app.Runtime, prov platform.Provider, p platform.Profile) {
	rv := prov.(platform.Revoker)
	what := prov.(platform.RevokeAsker).RevokeWhat(p)
	if !askRevoke(rt, what, "which the earlier login created", "pass --yes at the login to delete it") {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	if err := rv.Revoke(rctx, p); err != nil {
		rt.Infof("warning: %s could not be deleted (%v); it stays valid on the platform until it is deleted there", what, err)
		return
	}
	rt.Infof("deleted %s", what)
}

// askRevoke reports whether what a login created on the platform is to be
// deleted: yes with --yes; on a terminal the answer to "Also delete <what>
// <why>?"; a script keeps it, with a note that ends in hint.
func askRevoke(rt *app.Runtime, what, why, hint string) bool {
	switch {
	case rt.Flags.Yes:
		return true
	case rt.Interactive():
		q := "Also delete " + what
		if why != "" {
			q += ", " + why
		}
		ok, err := rt.Pick().Confirm(output.Clean(q+"?"), false)
		if err != nil || !ok {
			rt.Infof("note: %s is kept", what)
			return false
		}
		return true
	}
	rt.Infof("note: %s is kept: %s", what, hint)
	return false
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
	what := fmt.Sprintf("the %s authorization of profile %q", ref.Platform, ref.Profile)
	asks := false
	if ra, ok := prov.(platform.RevokeAsker); ok {
		if w := ra.RevokeWhat(p); w != "" {
			what, asks = w, true
		}
	}
	if asks && !askRevoke(rt, what, "", "pass --yes to delete it with the account") {
		return
	}
	note := "note: %s could not be revoked (%v); the account is removed here, but the authorization stays valid on the platform until it is withdrawn there"
	if asks {
		note = "warning: %s could not be deleted (%v); the account is removed here, but it stays valid on the platform until it is deleted there"
	}
	if rt.Flags.Offline {
		rt.Infof(note, what, app.ErrOffline)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	if err := rv.Revoke(rctx, p); err != nil {
		rt.Infof(note, what, err)
		return
	}
	if asks {
		rt.Infof("deleted %s", what)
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
	delete(prof.Platforms, id)
	if len(prof.Platforms) == 0 {
		delete(cfg.Profiles, name)
	}
	// Save after every account, for the same reason.
	if err := cfg.Save(); err != nil {
		// Keep the config in memory equal to the file: the account is still
		// listed there, and running the command again finishes the removal.
		prof.Platforms[id] = a
		cfg.Profiles[name] = prof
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
