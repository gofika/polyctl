// Package cli defines the cobra command tree.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/httpx"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// Exit codes.
const (
	ExitOK           = 0
	ExitError        = 1
	ExitUsage        = 2
	ExitAuth         = 3
	ExitNotFound     = 4
	ExitAmbiguous    = 5
	ExitOffline      = 6
	ExitNotSupported = 7
)

// Version is set at build time via -ldflags "-X github.com/gofika/polyctl/internal/cli.Version=...".
var Version = "dev"

// ExitCodeFor maps an error to a process exit code.
func ExitCodeFor(err error) int {
	var amb *app.AmbiguousError
	var partial *platform.PartialError
	var invalidCfg *config.InvalidError
	var none *app.None
	switch {
	case err == nil:
		return ExitOK
	case errors.As(err, &partial):
		// A batch that went on after failed items fails as a whole with
		// the general code, whatever the first failure was: the items
		// failed for different reasons, and the report lists them. It
		// comes before "nothing to do": a first item the user declined
		// does not make the other failures a success.
		return ExitError
	case errors.Is(err, errNothingToDo), errors.As(err, &none):
		return ExitOK
	case errors.As(err, &amb), errors.Is(err, platform.ErrAmbiguous):
		return ExitAmbiguous
	case errors.Is(err, platform.ErrUnauthorized), errors.Is(err, platform.ErrForbidden):
		return ExitAuth
	case errors.Is(err, platform.ErrNotFound), errors.Is(err, app.ErrDomainUnknown), errors.Is(err, inventory.ErrNeverSynced):
		return ExitNotFound
	case errors.Is(err, app.ErrOffline):
		return ExitOffline
	case errors.Is(err, platform.ErrNotSupported):
		return ExitNotSupported
	case errors.Is(err, app.ErrUsage), errors.Is(err, prompt.ErrNotInteractive), errors.Is(err, platform.ErrInvalidInput), errors.As(err, &invalidCfg):
		// The second one is the safety net of the non-interactive flow: a
		// question that could not be asked is a value the caller left out.
		return ExitUsage
	}
	return ExitError
}

// errNothingToDo marks a command that found nothing to act on: no account to
// sync, no profile to pick from, a confirmation answered with no. That is
// not a failure. The message is printed as a note and the exit code is 0,
// because callers judge a run by "exit code is zero"; non-zero codes are
// kept for requests that could not be carried out.
var errNothingToDo = platform.ErrNothingToDo

// nothingToDo returns a note error wrapping errNothingToDo.
func nothingToDo(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errNothingToDo, fmt.Sprintf(format, args...))
}

// asksNothing reports whether cmd is help, version or shell completion
// (cobra's help, completion, __complete and __completeNoDesc commands, or
// anything below them). They never ask a question, so an invalid
// POLYCTL_NON_INTERACTIVE value does not concern them and must not break them.
func asksNothing(cmd *cobra.Command) bool {
	for c := cmd; c != nil && c.HasParent(); c = c.Parent() {
		if c.Parent().HasParent() {
			continue
		}
		switch c.Name() {
		case "help", "version", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
	}
	return false
}

// isHelp reports whether cmd is the help command.
func isHelp(cmd *cobra.Command) bool {
	return cmd.Name() == "help" && cmd.HasParent() && !cmd.Parent().HasParent()
}

// usageErr wraps an error so it maps to ExitUsage.
func usageErr(format string, args ...any) error { return app.UsageErrf(format, args...) }

// usageArgs wraps a cobra positional-args validator so its error maps to
// ExitUsage like every other command-line mistake, and says what is missing
// or not expected in the words of the usage line (argsError).
func usageArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if err := v(c, a); err != nil {
			if errors.Is(err, app.ErrUsage) {
				return err // already one, with its own message
			}
			return argsError(c, a, err)
		}
		return nil
	}
}

// wrapArgs applies usageArgs to every command of the tree that validates
// its positional arguments, so wrong argument counts exit with ExitUsage
// regardless of which tree (core or platform-specific) defined the command.
//
// A command group (one that only holds subcommands) gets the treatment the
// root has: it becomes runnable so that cobra validates its arguments.
// Without that cobra prints the group's help and exits 0 for any word it
// does not know, and a misspelled or removed subcommand would look like a
// success to a script.
func wrapArgs(cmd *cobra.Command) {
	if cmd.HasSubCommands() && !cmd.Runnable() {
		cmd.Args = unknownSubcommand
		cmd.RunE = func(c *cobra.Command, _ []string) error { return c.Help() }
		// Runnable() no longer tells a group from a command that does
		// something, so the group is marked (see isGroup).
		if cmd.Annotations == nil {
			cmd.Annotations = map[string]string{}
		}
		cmd.Annotations[groupAnnotation] = "1"
	}
	if cmd.Args != nil {
		cmd.Args = usageArgs(cmd.Args)
	}
	for _, c := range cmd.Commands() {
		wrapArgs(c)
	}
}

// groupAnnotation marks the command groups wrapArgs made runnable.
const groupAnnotation = "polyctl.group"

// isGroup reports whether cmd is a command group: run by itself it only
// prints its help, like the root.
func isGroup(cmd *cobra.Command) bool { return cmd.Annotations[groupAnnotation] != "" }

// newHelpCmd replaces cobra's help command, which prints the help of the
// deepest command it can find and exits 0 whatever words follow. Here a word
// that names no command is the same usage error as without `help`, so that
// `polyctl help dns update` and `polyctl dns update` agree.
func newHelpCmd(root *cobra.Command) *cobra.Command {
	return &cobra.Command{
		Use:   "help [command]",
		Short: "Help about any command",
		Long: "Show the help of a command: \"polyctl help dns ensure\" shows what\n" +
			"\"polyctl dns ensure --help\" shows.",
		Example: `  polyctl help dns ensure

  # the login of one platform
  polyctl help auth login aws`,
		GroupID: "core",
		ValidArgsFunction: func(c *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			target, rest, err := root.Find(args)
			if err != nil || target == nil || len(rest) > 0 {
				return nil, cobra.ShellCompDirectiveNoFileComp
			}
			var out []string
			for _, sub := range target.Commands() {
				if (sub.IsAvailableCommand() || sub == c) && strings.HasPrefix(sub.Name(), toComplete) {
					out = append(out, sub.Name()+"\t"+sub.Short)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(c *cobra.Command, args []string) error {
			target, rest, err := root.Find(args)
			if err != nil || target == nil {
				return usageErr("unknown help topic %q; see `%s --help`", strings.Join(args, " "), root.CommandPath())
			}
			if len(rest) > 0 && target.Annotations[helpTopicsAnnotation] != "" {
				// The help of this command takes the words that follow
				// it (auth login: the platform).
				target.InitDefaultHelpFlag()
				target.HelpFunc()(target, rest)
				return nil
			}
			if len(rest) > 0 {
				if target.HasSubCommands() {
					return unknownSubcommand(target, rest)
				}
				return usageErr("unknown help topic %q: %q has no subcommands; see `%s --help`", strings.Join(args, " "), target.CommandPath(), target.CommandPath())
			}
			target.InitDefaultHelpFlag()
			target.InitDefaultVersionFlag()
			return target.Help()
		},
	}
}

// boolSetFlag is a boolean flag that also records that it was given, at the
// moment it is parsed: the flow is decided while cobra validates arguments,
// before any hook could look at Flags().Changed.
type boolSetFlag struct{ value, set *bool }

func (b boolSetFlag) String() string {
	if b.value == nil {
		return "false"
	}
	return strconv.FormatBool(*b.value)
}

func (b boolSetFlag) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*b.value, *b.set = v, true
	return nil
}

func (boolSetFlag) Type() string     { return "bool" }
func (boolSetFlag) IsBoolFlag() bool { return true }

// completeList completes a flag that takes a comma-separated list: the
// values already typed stay in front of every candidate (shells keep only
// candidates that start with the word being completed), values already in
// the list are not offered again, and no space is added, so that the list
// can go on.
func completeList(candidates func() []string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		prefix := toComplete[:strings.LastIndexByte(toComplete, ',')+1]
		chosen := map[string]bool{}
		for _, v := range strings.Split(prefix, ",") {
			chosen[strings.TrimSpace(v)] = true
		}
		var out []string
		for _, c := range candidates() {
			if name, _, _ := strings.Cut(c, "\t"); !chosen[name] {
				out = append(out, prefix+c)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
	}
}

// newVersionCmd is --version as a command, which is what many tools have.
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version of polyctl",
		Long: `Print the version of polyctl, as "polyctl --version" does.

Details: docs/configuration.md#environment-variables-and-global-flags`,
		Example: `  polyctl version`,
		GroupID: "core",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "polyctl version %s\n", Version)
			return err
		},
	}
}

// unknownSubcommand is the argument validator of a command group: anything
// that reaches it is a word that names no subcommand.
func unknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return nil
	}
	msg := fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath())
	if s := suggestCommands(cmd, args[0]); len(s) > 0 {
		msg += " (did you mean " + strings.Join(s, ", ") + "?)"
	}
	return usageErr("%s; see `%s --help`", msg, cmd.CommandPath())
}

// Main runs the CLI and returns the exit code.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := interruptContext(signal.NotifyContext)
	defer stop()

	httpx.UserAgent = "polyctl/" + Version
	rt := app.New(app.Flags{}, stdin, stdout, stderr)
	rt.Context = ctx
	root := NewRoot(rt)
	root.SetArgs(rt.BareFlags(root, args))
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := root.ExecuteContext(httpx.WithWaitNotice(ctx, func(host string, wait time.Duration) {
		rt.Infof("%s limits how often it is asked; trying again in %s", host, wait.Round(time.Second))
	}))
	_ = rt.Close()
	code := Report(stderr, err)
	if note := rt.StaleNote(); note != "" {
		rt.Infof("%s", note)
	}
	for _, again := range rt.LoginAgain(err) {
		fmt.Fprintf(stderr, "next: `%s` logs in again\n", again)
	}
	return code
}

// Report prints the error a command ended with to w, its stderr, and returns
// the exit code: a note when that is 0 (nothing to do, or a query that found
// nothing), an error otherwise. The control characters are escaped: an error
// may quote remote text (an instance's stderr, an API message).
func Report(w io.Writer, err error) int {
	if err == nil {
		return ExitOK
	}
	code := ExitCodeFor(err)
	prefix := "error: "
	if code == ExitOK {
		prefix = ""
	}
	fmt.Fprintf(w, "%s%s\n", prefix, output.Clean(err.Error()))
	return code
}

// notifyFunc has the signature of signal.NotifyContext.
type notifyFunc func(parent context.Context, sigs ...os.Signal) (context.Context, context.CancelFunc)

// interruptContext returns a context cancelled by the first Ctrl-C or
// SIGTERM. Signal handling is released at once after that, so that a
// second Ctrl-C ends the process the default way while the command is
// still winding down (a failure hook, for example, waits up to its
// timeout after the cancellation).
func interruptContext(notify notifyFunc) (context.Context, context.CancelFunc) {
	ctx, stop := notify(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop()
	}()
	return ctx, stop
}

// NewRoot builds the command tree bound to rt.
func NewRoot(rt *app.Runtime) *cobra.Command {
	root := &cobra.Command{
		Use:   "polyctl",
		Short: "Manage domains, DNS and cloud resources across platforms",
		Long: `polyctl manages domains, DNS records, certificates and cloud resources on
AWS, Google Cloud, Alibaba Cloud, Cloudflare, name.com, GoDaddy and
Spaceship.

  - dns, domain and cert work on every platform: they route to the account
    that owns the domain, which they find in the local inventory.
  - aws, gcp, aliyun, cf (Cloudflare), namecom, godaddy and spaceship
    hold the commands of one platform.

Start here:
  polyctl auth login <platform>  log in and add the account to a profile
  polyctl sync                   fetch your resources into the inventory
  polyctl dns list <domain>      list the DNS records of a domain

On a terminal:
  A missing argument is asked for, a deletion is confirmed first and a
  login prompts for credentials. One DNS record is deleted at once, and
  the command that writes it again is printed. A flag given without its
  value, such as --region, lists the values to pick from.

In scripts:
  Nothing is asked. A missing argument or an unconfirmed action is a
  usage error (exit code 2) that names what to pass; --yes confirms.
  "In scripts" means: stdin or stderr is not a terminal (a pipe, CI,
  cron), or --non-interactive or POLYCTL_NON_INTERACTIVE=1 is given.

A flag wins over its environment variable, which wins over config.yaml.

Details: docs/commands.md, docs/interactive.md, docs/configuration.md`,
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if !cmd.HasParent() || isGroup(cmd) || isHelp(cmd) {
				// Bare `polyctl`, a bare group and `polyctl help ...` only
				// print help, like --help: they load no configuration,
				// create no directory and cannot fail on a setting.
				return nil
			}
			if rt.Flags.DryRun && cmd.Annotations[noDryRunAnnotation] != "" {
				return usageErr("%s does not support --dry-run: it changes local configuration only, which a dry run does not cover", cmd.CommandPath())
			}
			if asksNothing(cmd) {
				// Shell completion (and help) needs no output format and
				// must not be broken by a bad setting or config file:
				// `source <(polyctl completion zsh)` runs in every new
				// shell. The completion functions load the configuration
				// themselves when they need it, and offer nothing when
				// it cannot be loaded.
				rt.SkipNonInteractiveEnvCheck = true
				rt.NoPrompt = true
				return nil
			}
			// Init tells a bad setting (a usage error) from a config
			// directory or file it cannot create or read (exit code 1).
			if err := rt.Init(); err != nil {
				return err
			}
			readDomainArgs(rt, cmd, args)
			// A flag given without its value is asked for (BareFlags).
			return rt.AskBareFlags(cmd.Context(), cmd, args)
		},
		// A runnable root lets cobra validate its arguments, so a word
		// that names no command is reported through Args, like one after a
		// group: a usage error with the commands it may stand for.
		Args: unknownSubcommand,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}
	pf := root.PersistentFlags()
	pf.StringVar(&rt.Flags.ConfigDir, "config-dir", "", "configuration directory (default ~/.config/polyctl; env POLYCTL_CONFIG_DIR)")
	pf.StringVarP(&rt.Flags.Profile, "profile", "p", "", "profile to use, instead of the profiles a command covers and of routing by domain")
	pf.BoolVar(&rt.Flags.Refresh, "refresh", false, "fetch from the platform and update the local inventory")
	pf.BoolVar(&rt.Flags.Offline, "offline", false, "never use the network: answer from the local inventory only")
	pf.StringVarP(&rt.Flags.Output, "output", "o", "", "output format: table|json|yaml (default table; env POLYCTL_OUTPUT)")
	pf.BoolVarP(&rt.Flags.Verbose, "verbose", "v", false, "log details to stderr")
	pf.BoolVarP(&rt.Flags.Yes, "yes", "y", false, "answer yes to confirmations; in scripts they need it")
	pf.BoolVar(&rt.Flags.DryRun, "dry-run", false, "report what a command would change, and change nothing")
	pf.VarPF(boolSetFlag{&rt.Flags.NonInteractive, &rt.Flags.NonInteractiveSet}, "non-interactive", "", "ask nothing, even on a terminal (env POLYCTL_NON_INTERACTIVE=1)").NoOptDefVal = "true"
	_ = root.RegisterFlagCompletionFunc("output", cobra.FixedCompletions([]string{"table", "json", "yaml"}, cobra.ShellCompDirectiveNoFileComp))
	_ = root.RegisterFlagCompletionFunc("profile", completeProfiles(rt))
	_ = root.MarkPersistentFlagDirname("config-dir")

	root.AddGroup(&cobra.Group{ID: "core", Title: "Commands:"})
	for _, c := range []*cobra.Command{
		newAuthCmd(rt),
		newDNSCmd(rt),
		newDomainCmd(rt),
		newCertCmd(rt),
		newFindCmd(rt),
		newSyncCmd(rt),
		newInventoryCmd(rt),
	} {
		c.GroupID = "core"
		root.AddCommand(c)
	}
	root.AddGroup(&cobra.Group{ID: "platforms", Title: "Platform-specific Commands:"})
	root.AddCommand(platformCommands(rt)...)
	// The completion command is polyctl's own (newCompletionCmd).
	root.CompletionOptions.DisableDefaultCmd = true
	root.AddCommand(newCompletionCmd(), newVersionCmd())
	root.SetHelpCommand(newHelpCmd(root))
	// A group is runnable only to have its arguments validated: its usage
	// shows the subcommand form alone, not a line of its own.
	// The flags are listed by app.FlagUsages, which names their values in
	// the words of an operator instead of Go types.
	cobra.AddTemplateFunc("flagUsages", app.FlagUsages)
	usage := strings.Replace(root.UsageTemplate(), "{{if .Runnable}}", `{{if and .Runnable (not (index .Annotations "`+groupAnnotation+`"))}}`, 1)
	usage = strings.Replace(usage, "{{.LocalFlags.FlagUsages", "{{flagUsages .LocalFlags", 1)
	usage = strings.Replace(usage, "{{.InheritedFlags.FlagUsages", "{{flagUsages .InheritedFlags", 1)
	root.SetUsageTemplate(usage)

	// Mistakes caught by cobra/pflag (unknown flag or command, wrong number
	// of arguments) are usage errors too and must exit with ExitUsage.
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		if c.HasSubCommands() && c.HasParent() {
			// A flag given to a group: most often a flag of a subcommand
			// that does not exist (any more), which cobra parses first.
			return usageErr("%v for %q, which takes a subcommand; see `%s --help`", err, c.CommandPath(), c.CommandPath())
		}
		return usageErr("%v", err)
	})
	wrapArgs(root)
	wrapQueries(rt, root)
	wrapAbort(rt, root)
	return root
}

// queryVerbs are the commands that ask about the thing their first argument
// names, or about one that fits their flags, and change nothing. The value
// is the most arguments they are a query with: "cf ssl-mode <zone>" shows
// the mode, "cf ssl-mode <zone> full" sets it.
//
// A command whose output is a bare value for another program is not among
// them, as it has no way to say "none": a script would go on with an empty
// password, image id or startup script (password, image latest, and
// rawQueries).
var queryVerbs = map[string]int{
	"get": 9, "list": 9, "which": 9, "info": 9, "check": 9, "find": 9,
	"firewall": 9, "serial-output": 9, "dev-mode": 1, "ssl-mode": 1,
}

// rawQueries are the commands with a verb of queryVerbs that print a bare
// value.
var rawQueries = map[string]bool{"polyctl gcp compute instance metadata get": true}

// wrapQueries applies app.Runtime.AnswerNone to every query of the tree, so
// that one about something that is not there prints an empty answer with a
// note and exits 0.
func wrapQueries(rt *app.Runtime, cmd *cobra.Command) {
	for _, c := range cmd.Commands() {
		wrapQueries(rt, c)
	}
	limit, query := queryVerbs[cmd.Name()]
	if !query || cmd.HasSubCommands() || cmd.RunE == nil || !strings.Contains(cmd.Use, "<") || rawQueries[cmd.CommandPath()] {
		// A list that names nothing has a flag to blame for a "not
		// found": a network or a zone that is not there.
		return
	}
	run := cmd.RunE
	cmd.RunE = func(c *cobra.Command, args []string) error {
		err := run(c, args)
		if len(args) > limit {
			return err
		}
		return rt.AnswerNone(c, args, c.Name() == "list" || c.Name() == "which", err)
	}
}

// wrapAbort applies app.QuietAbort to every command of the tree, so that
// leaving a prompt ends any command (core or platform-specific) with
// "cancelled" and exit code 0.
func wrapAbort(rt *app.Runtime, cmd *cobra.Command) {
	if cmd.RunE != nil {
		cmd.RunE = app.QuietAbort(rt, cmd.RunE)
	}
	for _, c := range cmd.Commands() {
		wrapAbort(rt, c)
	}
}

func completeProfiles(rt *app.Runtime) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		cfg, err := rt.Config()
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
		var out []string
		for _, n := range cfg.ProfileNames() {
			var ids []string
			for _, id := range cfg.Profiles[n].PlatformIDs() {
				ids = append(ids, string(id))
			}
			out = append(out, fmt.Sprintf("%s\t%s", n, strings.Join(ids, ", ")))
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

func completePlatforms(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return platformCandidates(), cobra.ShellCompDirectiveNoFileComp
}

func platformCandidates() []string {
	var out []string
	for _, p := range platform.Providers() {
		out = append(out, fmt.Sprintf("%s\t%s", p.ID(), p.DisplayName()))
	}
	return out
}

// completePlatformList completes the --platform filters of sync and
// inventory list, which take a list; the routing --platform of dns and
// domain takes one platform and uses completePlatforms.
var completePlatformList = completeList(platformCandidates)

// completeDomains completes domain names from the local index.
func completeDomains(rt *app.Runtime) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		db, err := rt.DB()
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
		entries, err := db.IndexEntries(cmd.Context())
		if err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
		if entries, err = rt.ConfiguredEntries(entries); err != nil {
			return nil, cobra.ShellCompDirectiveError
		}
		seen := map[string]bool{}
		var out []string
		for _, e := range entries {
			if !seen[e.Domain] {
				seen[e.Domain] = true
				out = append(out, e.Domain)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// addRouteFlags adds --platform to a platform-neutral command group. Together
// with --profile it selects one account when a domain is known to several.
// It takes one platform, unlike the --platform filters of sync and
// inventory list, which take a list.
func addRouteFlags(rt *app.Runtime, cmd *cobra.Command) {
	cmd.PersistentFlags().StringVar(&rt.Flags.Platform, "platform", "", "only use the account on this platform")
	_ = cmd.RegisterFlagCompletionFunc("platform", completePlatforms)
}
