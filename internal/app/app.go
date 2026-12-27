// Package app wires configuration, credentials, the inventory database and
// the provider registry into a Runtime shared by every command.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/browser"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/creds"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/secrets"
)

// Flags are the global CLI flags.
type Flags struct {
	// ConfigDir is the directory that holds config.yaml, the file
	// credential store and inventory.db (--config-dir). Empty means
	// POLYCTL_CONFIG_DIR, then ~/.config/polyctl.
	ConfigDir string
	Profile   string
	// Platform restricts domain routing (dns / domain commands) to one
	// platform; it tells apart two accounts of one profile.
	Platform string
	// Project pins the Google Cloud project of one call (--project on the
	// gcp dns and gcp compute commands). No other platform reads it.
	Project string
	// Account is --account of the commands of a platform whose login
	// covers several accounts (cf zones, dns, cache, rules and r2;
	// the aws resource commands): the account of one call.
	Account   string
	Refresh   bool
	Offline   bool
	Output    string
	Verbose   bool
	NoBrowser bool
	Yes       bool
	// DryRun makes write commands report what they would change without
	// writing anything (--dry-run). Read-only commands ignore it.
	DryRun bool
	// NonInteractive forces the non-interactive flow, also on a terminal.
	NonInteractive bool
	// NonInteractiveSet says --non-interactive was given, with either
	// value: the flag then decides and POLYCTL_NON_INTERACTIVE is not
	// consulted, as for every setting (flag, then environment).
	NonInteractiveSet bool
}

// EnvNonInteractive is the environment variable that forces the non-interactive
// flow, like --non-interactive.
const EnvNonInteractive = "POLYCTL_NON_INTERACTIVE"

// nonInteractiveEnv reads EnvNonInteractive: 1, true and yes switch it on, 0, false, no
// and an empty value switch it off (case does not matter). Anything else is
// an error, and counts as on meanwhile: a command that cannot tell must not
// ask.
func nonInteractiveEnv() (bool, error) {
	v := strings.TrimSpace(os.Getenv(EnvNonInteractive))
	switch strings.ToLower(v) {
	case "", "0", "false", "no":
		return false, nil
	case "1", "true", "yes":
		return true, nil
	}
	return true, fmt.Errorf("invalid %s value %q (expected 1, true or yes to switch it on; 0, false, no or empty to switch it off)", EnvNonInteractive, v)
}

// CheckNonInteractiveEnv reports an invalid EnvNonInteractive value. Init checks it for
// every command; argument validation that runs before Init calls it too, so
// that the invalid value is what gets reported and not its consequence.
func CheckNonInteractiveEnv() error {
	_, err := nonInteractiveEnv()
	return err
}

// EnvOutput is the environment variable that selects the output format. It
// ranks below --output and above the output setting of config.yaml.
const EnvOutput = "POLYCTL_OUTPUT"

// Runtime is the shared command context.
type Runtime struct {
	Flags  Flags
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Picker answers the arrow-key prompts. Nil means the terminal one;
	// tests inject a scripted implementation.
	Picker prompt.Picker
	// terminal is the picker Pick made.
	terminal terminal
	// SkipNonInteractiveEnvCheck keeps Init from rejecting an invalid EnvNonInteractive
	// value. Help and shell completion set it: they ask nothing, and a
	// mistyped variable must not take them down.
	SkipNonInteractiveEnvCheck bool
	// NoPrompt marks a command that must never ask (help, shell
	// completion): Interactive reports false for it whatever the streams.
	NoPrompt bool
	// IPDetector finds this machine's public addresses for the login port
	// that instance create and access open. Nil means the default one
	// (checkip.amazonaws.com); tests inject their own.
	IPDetector platform.IPDetector

	// bare holds the flags of this run given without a value (BareFlags).
	bare bareFlags

	cfg       *config.Config
	store     *creds.Multi
	db        *inventory.DB
	secrets   *secrets.Store
	format    output.Format
	warned    bool
	configDir string
	// Context is the context of the command: its questions end when it is
	// interrupted (nil: they do not).
	Context context.Context
	// toldUnknownKeys says the unknown keys of config.yaml were told.
	toldUnknownKeys bool
	// staleSince is when the oldest expired data an --offline run read was
	// synced (see StaleNote).
	staleSince time.Time
	// served is the age of what the local inventory answered with last.
	served *servedAge
	// prompt is the one line reader on Stdin. It is shared because it reads
	// ahead: a second reader on the same pipe would miss what the first
	// one buffered.
	prompt *prompt.IO
	// chosenProfile holds the profiles picked by ProfileFor in this run.
	chosenProfile map[platform.ID]string
	// inRound counts, by platform, the rounds of withProfile running: the
	// profile of the round answers every question of profile.
	inRound map[platform.ID]int
	// heldBy holds the profile ProfileHolding or ProfileFinding settled for
	// each resource named in this run, by "<platform>\x00<ref>".
	heldBy map[string]string
	// settledAccount holds the account of a login of several accounts a
	// step of this run settled on, by "<platform>/<profile>"
	// (SettleAccount).
	settledAccount map[string]string
	// listing, while a list command runs, holds what each of its rounds
	// rendered, to be printed as one result (EachProfileList).
	listing *listCollector
	// pinKnowers say, by platform, whether a profile knows the account
	// (or project) of --account without the network (SetPinKnower).
	pinKnowers map[platform.ID]func(ctx context.Context, profile string) bool
	// emptyAnswers holds, by command, what a query prints when what it
	// was asked about is not there (EmptyAnswer).
	emptyAnswers map[*cobra.Command]func(args []string) any
	// routeRefreshed records the kinds whose domain index --refresh has
	// already rebuilt in this run, so that several lookups re-index once.
	routeRefreshed map[platform.ResourceType]bool
	// routeRefreshErr is the error of that indexing: every account failed.
	routeRefreshErr map[platform.ResourceType]error
	// dueIndexed holds the accounts and kinds whose set, marked due, a
	// lookup has indexed in this run, with the error of that indexing.
	dueIndexed map[dueKey]error
	// indexed is the outcome of every indexing of this run, for whatever
	// reason: nil, or why the account could not be asked.
	indexed map[dueKey]error
	// said holds the places the status lines of this run named (saidPlace).
	said *saidLines
	// names holds the account names of the logins (accountName).
	names *accountNames
	// refused are the accounts whose credentials a platform refused while
	// the run went on with the others (LoginAgain).
	refused *usedLogins
	// logins are the accounts whose credentials this run loaded (LoginAgain).
	logins *usedLogins
}

// New creates a Runtime; nothing is loaded until first use.
func New(flags Flags, stdin io.Reader, stdout, stderr io.Writer) *Runtime {
	return &Runtime{Flags: flags, Stdin: stdin, Stdout: stdout, Stderr: stderr, said: &saidLines{}, served: &servedAge{}, names: &accountNames{}, logins: &usedLogins{}, refused: &usedLogins{}}
}

// Init validates flags and loads config. Call once before running a command.
// A bad flag, setting or config file is a usage error (exit code 2); a
// config directory or file that cannot be created or read is returned as
// it is, an I/O failure (exit code 1).
func (rt *Runtime) Init() error {
	if rt.Flags.Refresh && rt.Flags.Offline {
		return UsageErrf("--refresh and --offline are mutually exclusive")
	}
	if !rt.SkipNonInteractiveEnvCheck {
		if err := CheckNonInteractiveEnv(); err != nil {
			return UsageErrf("%v", err)
		}
	}
	if _, err := rt.Config(); err != nil {
		var invalid *config.InvalidError
		if errors.As(err, &invalid) {
			return UsageErrf("%v", err)
		}
		return err
	}
	// Like every setting: flag, then environment, then config file, then
	// the built-in default.
	f := rt.Flags.Output
	if f == "" {
		f = os.Getenv(EnvOutput)
	}
	if f == "" {
		f = rt.cfg.Output
	}
	format, err := output.ParseFormat(f)
	if err != nil {
		return UsageErrf("%v", err)
	}
	rt.format = format
	return nil
}

// Close releases resources.
func (rt *Runtime) Close() error {
	if rt.db != nil {
		return rt.db.Close()
	}
	return nil
}

// Format is the resolved output format.
func (rt *Runtime) Format() output.Format { return rt.format }

// Render prints value in the resolved output format: the table of grid,
// folded as output.Grid.Fold says, or the value itself in json and yaml.
// What a table folds is said in a heading line on stderr.
func (rt *Runtime) Render(value any, grid func() output.Grid) error {
	return rt.RenderTitled("", value, grid)
}

// RenderTitled is Render under a heading line on stderr that starts with
// title: what the rows are and how many ("11 zones", see output.Count).
// The title is printed in every format; a table adds what it folded:
// "11 zones, via cf/default". An empty title prints no line of its
// own. While a list command runs (EachProfileList), what it renders is
// collected and printed at the end, merged with what the other profiles
// rendered.
func (rt *Runtime) RenderTitled(title string, value any, grid func() output.Grid) error {
	if rt.listing != nil {
		return rt.listing.add(rt, title, value, grid)
	}
	return output.Render(rt.Stdout, rt.Stderr, rt.format, title, value, grid)
}

// Verbosef prints to stderr when --verbose is set.
func (rt *Runtime) Verbosef(format string, args ...any) {
	if rt.Flags.Verbose {
		fmt.Fprintln(rt.Stderr, output.Clean(fmt.Sprintf(format, args...)))
	}
}

// Infof prints a status line to stderr (never stdout, which holds results).
// Control characters of the text (a name or comment from an instance or an
// API) are escaped, so they cannot change what the terminal shows.
func (rt *Runtime) Infof(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	rt.said.add(line)
	fmt.Fprintln(rt.Stderr, output.Clean(line))
}

// Prompt returns the line prompts on the runtime's streams, in the flow
// Interactive reports. Every call returns the same reader, so several reads
// of a piped stdin (`--set a=- --set b=-`, then a login flow) each get their
// own line.
func (rt *Runtime) Prompt() *prompt.IO {
	if rt.prompt == nil || rt.prompt.In != rt.Stdin {
		rt.prompt = prompt.New(rt.Stdin, rt.Stdout, rt.Stderr)
	}
	return rt.prompt.WithInteractive(rt.Interactive())
}

// CanConfirm returns nil when a confirmation of action ("delete 3 records")
// can be obtained: --yes was given, or the flow is interactive. Otherwise it
// is the usage error of a command that needs --yes. Commands call it before
// doing any work that a refusal would waste.
func (rt *Runtime) CanConfirm(action string) error {
	if rt.Flags.Yes || rt.Interactive() {
		return nil
	}
	return UsageErrf("confirmation required: pass --yes to proceed (would %s)", deed(action))
}

// deed turns the question of a confirmation into what it asks about: "Delete
// instance web-1?" is "delete instance web-1", and so is it with a sentence
// after the question ("... web-1? Its data is lost."). An action written as
// a deed already stays as it is.
func deed(action string) string {
	s, asked := strings.CutSuffix(action, "?")
	if !asked {
		s, _, asked = strings.Cut(action, "? ")
	}
	if !asked || s == "" {
		return action
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// Confirm is the one gate for confirmations. With --yes the answer is yes
// and nothing is asked, in both flows. In the interactive flow the question
// "action (y/N)" is asked on a line of its own; leaving it (Ctrl-C, Ctrl-D,
// Escape, an interrupted command) is a no. In the non-interactive flow nothing is
// asked and stdin is not read: it is the usage error of CanConfirm.
func (rt *Runtime) Confirm(ctx context.Context, action string, def bool) (bool, error) {
	if rt.Flags.Yes {
		return true, nil
	}
	if err := rt.CanConfirm(action); err != nil {
		return false, err
	}
	ok, err := rt.Prompt().WithContext(ctx).Confirm(output.Clean(action), def)
	if errors.Is(err, prompt.ErrAborted) {
		return false, nil
	}
	return ok, err
}

// StdinValue returns the value of `--set key=-`. The interactive flow asks
// for it on the terminal, hidden whatever the key is. The non-interactive
// flow reads one line of the piped stdin, printing nothing; a stdin that is
// a terminal, or holds no value, is a usage error.
func (rt *Runtime) StdinValue(ctx context.Context, key string) (string, error) {
	p := rt.Prompt().WithContext(ctx)
	if rt.Interactive() {
		return p.RequiredSecret(key)
	}
	v, err := p.ReadValue()
	switch {
	case errors.Is(err, prompt.ErrStdinTerminal):
		return "", UsageErrf("--set %s=- needs the value piped on stdin (stdin is a terminal)", key)
	case errors.Is(err, prompt.ErrNoValue):
		return "", UsageErrf("--set %s=- found no value on stdin (each --set key=- reads one line, in the order given)", key)
	}
	return v, err
}

// Pick returns the Picker for arrow-key prompts: the injected one, or the
// terminal implementation, which reads Stdin and draws on Stderr. In the
// non-interactive flow no picker is built: the one returned refuses every
// question with a usage error and touches neither stream.
func (rt *Runtime) Pick() prompt.Picker {
	if !rt.Interactive() {
		return refusingPicker{}
	}
	if rt.Picker != nil {
		return rt.Picker
	}
	// One picker for the questions of a command: it carries a text typed in
	// a list over to the question that asks for it.
	if t := rt.terminal; t.picker == nil || t.in != rt.Stdin || t.out != rt.Stderr || t.ctx != rt.Context {
		rt.terminal = terminal{in: rt.Stdin, out: rt.Stderr, ctx: rt.Context, picker: prompt.NewPicker(rt.Stdin, rt.Stderr)}
		if rt.Context != nil {
			rt.terminal.picker = prompt.NewPickerContext(rt.Context, rt.Stdin, rt.Stderr)
		}
	}
	return rt.terminal.picker
}

// terminal is the picker of a terminal and what it was made for.
type terminal struct {
	in     io.Reader
	out    io.Writer
	ctx    context.Context
	picker prompt.Picker
}

// refusingPicker is the Picker of the non-interactive flow.
type refusingPicker struct{}

func (refusingPicker) refuse(title string) error {
	return UsageErrf("%s: input required but polyctl is not interactive", title)
}

func (p refusingPicker) Select(title string, _ []prompt.Option, _ string) (string, error) {
	return "", p.refuse(title)
}

func (p refusingPicker) MultiSelect(title string, _ []prompt.Option) ([]string, error) {
	return nil, p.refuse(title)
}

func (p refusingPicker) Confirm(title string, _ bool) (bool, error) {
	return false, p.refuse(title)
}

func (p refusingPicker) Input(title, _ string, _ func(string) error) (string, error) {
	return "", p.refuse(title)
}

// Interactive is the one place that decides the flow of a command. The
// interactive flow, where questions may be asked, needs stdin and stderr to
// be terminals (an injected Picker stands in for them in tests) and is
// switched off by --non-interactive or POLYCTL_NON_INTERACTIVE. Everything else is the
// non-interactive flow: nothing is asked or confirmed and nothing is read
// from a terminal, so scripts never block. No other code looks at the
// streams to choose a behaviour; it asks here, or is handed the answer.
func (rt *Runtime) Interactive() bool {
	if rt == nil || rt.Flags.NonInteractive || rt.NoPrompt {
		return false
	}
	// The flag wins over the variable: --non-interactive=false leaves the
	// decision to the terminal check below. The variable is read on every
	// call: cobra validates arguments before Init runs.
	if !rt.Flags.NonInteractiveSet {
		if off, _ := nonInteractiveEnv(); off {
			return false
		}
	}
	if rt.Picker != nil {
		return true
	}
	return prompt.IsTerminal(rt.Stdin) && prompt.IsTerminal(rt.Stderr)
}

// ConfigDir returns the configuration directory.
func (rt *Runtime) ConfigDir() (string, error) {
	if rt.configDir != "" {
		return rt.configDir, nil
	}
	if rt.Flags.ConfigDir != "" {
		rt.configDir = rt.Flags.ConfigDir
		return rt.configDir, os.MkdirAll(rt.configDir, 0o700)
	}
	d, err := config.Dir()
	if err != nil {
		return "", err
	}
	rt.configDir = d
	return d, nil
}

// Config loads (once) and returns the configuration.
func (rt *Runtime) Config() (*config.Config, error) {
	if rt.cfg != nil {
		return rt.cfg, nil
	}
	dir, err := rt.ConfigDir()
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(filepath.Join(dir, config.FileName))
	if err != nil {
		return nil, err
	}
	rt.cfg = cfg
	if !rt.toldUnknownKeys {
		rt.toldUnknownKeys = true
		for _, k := range cfg.Unknown() {
			fmt.Fprintf(rt.Stderr, "warning: %s: %s\n", cfg.Path(), k)
		}
	}
	return cfg, nil
}

// ReloadConfig reads the configuration from disk again, replacing the copy
// loaded earlier; pointers into the old copy must not be used afterwards.
// Long-running interactive commands call it before acting, so that changes
// made by other polyctl processes are seen and not overwritten. When the
// file cannot be read the earlier copy stays in use and the error is
// returned.
func (rt *Runtime) ReloadConfig() (*config.Config, error) {
	old := rt.cfg
	rt.cfg = nil
	cfg, err := rt.Config()
	if err != nil {
		rt.cfg = old
		return nil, err
	}
	return cfg, nil
}

// Creds returns the credential store.
func (rt *Runtime) Creds() (*creds.Multi, error) {
	if rt.store != nil {
		return rt.store, nil
	}
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	dir, err := rt.ConfigDir()
	if err != nil {
		return nil, err
	}
	mode := cfg.CredentialStore
	if v := os.Getenv("POLYCTL_CREDENTIAL_STORE"); v != "" {
		mode = v
	}
	// An unknown home directory leaves "" as the default directory: every
	// directory then gets a keyring service of its own.
	def, _ := config.DefaultDir()
	kr, adopt, record, next := rt.keyringFor(dir, def)
	st, err := creds.OpenKeyring(mode, dir, kr)
	if err != nil {
		return nil, err
	}
	if _, ok := st.Keyring(); ok && record {
		rt.writeKeyringMarker(dir, next)
	}
	if st.Warning != "" && !rt.warned {
		rt.warned = true
		fmt.Fprintln(rt.Stderr, "warning: "+st.Warning)
	}
	rt.store = st
	if adopt {
		rt.adoptSharedKeyring(cfg, st, dir, next)
	}
	rt.migrateSecrets(cfg, st)
	return st, nil
}

// KeyringMarker is the file in a configuration directory other than the
// default one that records the keyring service of the directory (first
// line), the canonical path it had when the service was chosen (second
// line) and the services its entries were stored under before, if any
// (further lines). Markers written by earlier releases have the first line
// only. It is written once the entries this directory had under an earlier
// service were copied to its own service.
const KeyringMarker = "keyring-service"

type keyringMarker struct {
	service, path string
	// former are services the directory's entries were stored under
	// before: an earlier release used the service of the path the
	// directory is reached by, which changes when it moves or is spelled
	// another way. They are read for a data key (and adopted from) but
	// never written.
	former []string
}

func readKeyringMarker(dir string) (keyringMarker, bool) {
	b, err := os.ReadFile(filepath.Join(dir, KeyringMarker))
	if err != nil {
		return keyringMarker{}, false
	}
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	m := keyringMarker{service: strings.TrimSpace(lines[0])}
	if !creds.IsDirService(m.service) {
		return keyringMarker{}, false
	}
	if len(lines) > 1 {
		m.path = lines[1]
	}
	for _, l := range lines[min(2, len(lines)):] {
		if l = strings.TrimSpace(l); creds.IsDirService(l) && l != m.service && !slices.Contains(m.former, l) {
			m.former = append(m.former, l)
		}
	}
	return m, true
}

func (rt *Runtime) writeKeyringMarker(dir string, m keyringMarker) {
	marker := filepath.Join(dir, KeyringMarker)
	body := m.service + "\n" + m.path + "\n"
	for _, f := range m.former {
		body += f + "\n"
	}
	if err := os.WriteFile(marker, []byte(body), 0o600); err != nil {
		rt.Verbosef("write %s: %v", marker, err)
	}
}

// sourcesAfter returns the services a keyring adopts entries from (and
// reads other data keys from): the former services of the directory, then
// the shared service of earlier releases. nil (the default, the shared
// service only) when there are no former services.
func sourcesAfter(former ...string) []string {
	if len(former) == 0 {
		return nil
	}
	return append(slices.Clone(former), creds.Service)
}

// keyringFor returns the keyring backend of the configuration directory
// dir, whether its entries must still be adopted from where they were
// stored before (adoptSharedKeyring), whether the marker should be
// rewritten now, and the marker to write (now, or once the adoption
// succeeded).
//
// The marker is the record of the directory's service: the service it
// names is kept when the directory is reached by another spelling (another
// case on a case-insensitive file system, another symbolic link) or was
// moved, so its entries and the data key of its instance passwords stay in
// reach. A copy of a directory that still exists at the recorded path gets a
// service of its own, starting with copies of the original's entries.
//
// A marker of an earlier release records no path. Those releases used the
// service of whatever path the directory was reached by, so a mismatch
// means the directory moved, is spelled another way or is a copy, and the
// path's own service is where that release kept the entries it wrote
// since (a login again after a move, the entries of a copy): it stays in
// use, the marker's service becomes a former one, and the entries the
// path's service lacks are copied from it.
func (rt *Runtime) keyringFor(dir, def string) (kr creds.Keyring, adopt, record bool, next keyringMarker) {
	svc := creds.ServiceFor(dir, def)
	if svc == creds.Service {
		if m, ok := readKeyringMarker(dir); ok {
			// An earlier release reached the default directory by another
			// spelling (another letter case) and gave it a service of its
			// own: the entries the shared service lacks are copied from
			// it, and a data key there still opens its rows. The marker
			// stays as the record of that service.
			return creds.Keyring{Sources: append([]string{m.service}, m.former...)}, true, false, keyringMarker{}
		}
		return creds.Keyring{}, false, false, keyringMarker{}
	}
	here := creds.CanonicalDir(dir)
	m, ok := readKeyringMarker(dir)
	if !ok {
		return creds.Keyring{Service: svc}, true, false, keyringMarker{service: svc, path: here}
	}
	keep := func() (creds.Keyring, bool, bool, keyringMarker) {
		return creds.Keyring{Service: m.service, Sources: sourcesAfter(m.former...)}, false, m.path != here, keyringMarker{service: m.service, path: here, former: m.former}
	}
	switch {
	case m.service == svc:
		return keep()
	case m.path == "":
		rt.Verbosef("%s was marked by an earlier release with the keyring service %q: it keeps the service of its path, %q", dir, m.service, svc)
		former := append([]string{m.service}, m.former...)
		return creds.Keyring{Service: svc, Sources: sourcesAfter(former...)}, true, false, keyringMarker{service: svc, path: here, former: former}
	case m.path != here:
		fi, err := os.Stat(m.path)
		if err != nil {
			rt.Verbosef("%s moved from %s: it keeps the keyring service %q", dir, m.path, m.service)
			return keep()
		}
		if di, err := os.Stat(dir); err == nil && os.SameFile(fi, di) {
			// The same directory, spelled another way.
			kr, _, _, next := keep()
			return kr, false, false, next
		}
		rt.Verbosef("%s is a copy of %s: it gets the keyring service %q", dir, m.path, svc)
		return creds.Keyring{Service: svc, Sources: sourcesAfter(append([]string{m.service}, m.former...)...)}, true, false, keyringMarker{service: svc, path: here}
	}
	return keep()
}

// adoptSharedKeyring copies, once per configuration directory other than
// the default one, the keyring entries of its accounts (and the data key of
// instance secrets) that earlier releases stored under the service shared
// by every directory (or that the directory it was copied from has under
// its service), to the directory's own service. The source entries are
// left in place: they may belong to the default directory. It retries on a
// later run while the keyring is out of reach or a copy fails.
func (rt *Runtime) adoptSharedKeyring(cfg *config.Config, st *creds.Multi, dir string, next keyringMarker) {
	kr, ok := st.Keyring()
	if !ok || (kr.Shared() && len(kr.Sources) == 0) {
		return
	}
	var keys []string
	for _, ref := range cfg.Accounts("") {
		a := cfg.Profiles[ref.Profile].Platforms[ref.Platform]
		if a.CredentialBackend != "" && a.CredentialBackend != kr.Name() {
			continue
		}
		keys = append(keys, creds.Key(ref.Profile, string(ref.Platform)))
		if a.LegacySecret {
			keys = append(keys, ref.Profile)
		}
	}
	// The data key of instance secrets. It is copied whether or not the
	// inventory (which POLYCTL_INVENTORY_DB may put anywhere) has secrets,
	// and also when credentials.json holds a data key: that one may be
	// another key (a store forked while the keyring was out of reach), and
	// earlier releases read the keyring's first.
	keys = append(keys, secrets.DataKeyName)
	copied, err := kr.Adopt(keys)
	if len(copied) > 0 {
		rt.Verbosef("copied %d keyring entries of %s to the service %q", len(copied), dir, kr.Service)
	}
	if err != nil {
		rt.Verbosef("copy keyring entries from an earlier service: %v", err)
		return
	}
	if next.service != "" {
		rt.writeKeyringMarker(dir, next)
	}
}

// migrateSecrets moves the secrets of accounts converted from the legacy
// one-platform-per-profile layout from the bare profile name to their
// profile/platform key, then rewrites the config in the current layout.
// It is best effort: an account whose secret could not be moved keeps its
// legacy_secret mark and is still readable through LoadProfile. An account
// that has no secret at all, in a backend that can be asked, loses the mark:
// there is nothing to move and nothing that could be left behind.
func (rt *Runtime) migrateSecrets(cfg *config.Config, st *creds.Multi) {
	pending := false
	for _, ref := range cfg.Accounts("") {
		if a := cfg.Profiles[ref.Profile].Platforms[ref.Platform]; a.LegacySecret && st.Has(a.LegacySecretBackend()) {
			pending = true
		}
	}
	if !pending {
		// The usual case: no lock is taken and nothing is read again.
		return
	}
	// Several polyctl processes started together would all find the same
	// work. The lock makes them take turns, and each looks at the files as
	// the one before it left them.
	if err := st.Locked(func() error { rt.migrateSecretsLocked(cfg, st); return nil }); err != nil {
		rt.Verbosef("migrate credentials: %v", err)
	}
}

func (rt *Runtime) migrateSecretsLocked(cfg *config.Config, st *creds.Multi) {
	// What another process finished since this one loaded its config.
	disk, err := config.Load(cfg.Path())
	if err != nil {
		disk = nil
	}
	onDisk := func(ref config.AccountRef) *config.Account {
		if disk == nil {
			return nil
		}
		if p := disk.Profiles[ref.Profile]; p != nil {
			return p.Platforms[ref.Platform]
		}
		return nil
	}
	var changed []config.AccountRef
	for _, ref := range cfg.Accounts("") {
		a := cfg.Profiles[ref.Profile].Platforms[ref.Platform]
		if !a.LegacySecret {
			continue
		}
		if d := onDisk(ref); d != nil && !d.LegacySecret {
			a.CredentialBackend = d.CredentialBackend
			a.ClearLegacySecret()
			continue
		}
		if rt.migrateSecret(ref, a, st) {
			changed = append(changed, ref)
		}
	}
	if len(changed) == 0 {
		return
	}
	err = cfg.Save()
	if errors.Is(err, config.ErrChanged) && disk != nil {
		// Another process wrote the config since this one loaded it. Save
		// the file as it is now with these accounts updated; the older copy
		// in memory stays as it is and still cannot be saved over the file.
		for _, ref := range changed {
			if d := onDisk(ref); d != nil {
				a := cfg.Profiles[ref.Profile].Platforms[ref.Platform]
				d.LegacySecret, d.LegacyBackend, d.CredentialBackend = a.LegacySecret, a.LegacyBackend, a.CredentialBackend
			}
		}
		err = disk.Save()
	}
	if err != nil {
		rt.Verbosef("save migrated config: %v", err)
	}
}

// migrateSecret moves the secret of one account marked LegacySecret and
// reports whether the account's config entry changed.
func (rt *Runtime) migrateSecret(ref config.AccountRef, a *config.Account, st *creds.Multi) (changed bool) {
	if !st.Has(a.LegacySecretBackend()) {
		// The backend that holds the legacy secret is not reachable in
		// this run (keyring unavailable): nothing can be moved or
		// removed there, so keep the mark and retry on a later run.
		return false
	}
	// record notes where the secret is stored now. It runs after a failed
	// Set too, which may have written the primary backend before it failed
	// to remove the copy in another one.
	key := creds.Key(ref.Profile, string(ref.Platform))
	record := func() {
		if b := st.Backend(key); b != "" && b != a.CredentialBackend {
			a.SetCredentialBackend(b)
			changed = true
		}
	}
	_, err := st.Get(key)
	switch {
	case err == nil:
		// Already under the new key (an interrupted migration, or a
		// token refreshed since): never overwrite it with the old copy.
	case errors.Is(err, creds.ErrNotFound):
		secret, err := st.Get(ref.Profile)
		if errors.Is(err, creds.ErrNotFound) {
			// Not found by the store as a whole does not prove there is
			// nothing to move: a backend that failed to answer counts as
			// not found there, and when the backend of the old entry is
			// not on record it may be one this run cannot reach. Only the
			// backend itself saying so does: the account then simply has
			// no secret (lost, or the config was copied without it), and
			// keeping the mark would have every later run look again and
			// `auth rename` refuse for an entry that does not exist.
			if st.Lacks(a.LegacySecretBackend(), ref.Profile) && st.Backend(key) == "" {
				a.ClearLegacySecret()
				return true
			}
			return false
		}
		if err != nil {
			rt.Verbosef("migrate credentials of %s: %v", ref.Label(), err)
			return false
		}
		if err := st.Set(key, secret); err != nil {
			rt.Verbosef("migrate credentials of %s: %v", ref.Label(), err)
			record()
			return changed
		}
	default:
		rt.Verbosef("migrate credentials of %s: %v", ref.Label(), err)
		return false
	}
	record()
	if err := st.Delete(ref.Profile); err != nil && !errors.Is(err, creds.ErrNotFound) {
		// Keep the mark so the removal is retried on a later run.
		rt.Verbosef("remove legacy credentials of %s: %v", ref.Label(), err)
		return changed
	}
	a.ClearLegacySecret()
	return true
}

// InventoryPath returns the inventory database path: POLYCTL_INVENTORY_DB
// when set, otherwise inventory.db in the config directory.
func (rt *Runtime) InventoryPath() (string, error) {
	if p := os.Getenv("POLYCTL_INVENTORY_DB"); p != "" {
		return p, nil
	}
	dir, err := rt.ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "inventory.db"), nil
}

// DB opens (once) the inventory database.
func (rt *Runtime) DB() (*inventory.DB, error) {
	if rt.db != nil {
		return rt.db, nil
	}
	path, err := rt.InventoryPath()
	if err != nil {
		return nil, err
	}
	db, err := inventory.Open(path)
	if err != nil {
		return nil, err
	}
	if rt.Flags.Offline {
		db.OnState = rt.noteStale
	}
	rt.db = db
	return db, nil
}

// noteStale remembers the oldest expired data an --offline run was answered
// from. Any other run fetches a set that expired.
func (rt *Runtime) noteStale(st *inventory.State) {
	if !st.Fresh(time.Now()) && (rt.staleSince.IsZero() || st.SyncedAt.Before(rt.staleSince)) {
		rt.staleSince = st.SyncedAt
	}
}

// StaleNote says how old the data is that an --offline command answered
// from, once it is past its freshness; "" when it is not.
func (rt *Runtime) StaleNote() string {
	if rt.staleSince.IsZero() {
		return ""
	}
	return "note: --offline answered from data synced up to " + Ago(rt.staleSince, time.Now()) + "; without it, polyctl fetches what is out of date"
}

// StaleTold says that the command told the age of its data itself.
func (rt *Runtime) StaleTold() { rt.staleSince = time.Time{} }

// LoginInput builds the input for a provider login flow. It carries the flow
// of the command, and never lets a non-interactive login open a browser.
func (rt *Runtime) LoginInput(profileName string, opts map[string]string, existing map[string]string) platform.LoginInput {
	interactive := rt.Interactive()
	var picker prompt.Picker
	if interactive {
		picker = rt.Pick()
	}
	return platform.LoginInput{
		Interactive: interactive,
		Prompt:      rt.Prompt(),
		Picker:      picker,
		ProfileName: profileName,
		Options:     opts,
		Existing:    existing,
		Stdin:       rt.Stdin,
		Stdout:      rt.Stdout,
		Stderr:      rt.Stderr,
		OpenBrowser: browser.Open,
		NoBrowser:   rt.Flags.NoBrowser || !interactive,
		Yes:         rt.Flags.Yes,
		Owner:       rt.AccessOwner,
	}
}

// LoadProfile returns a profile's account on a platform with its secret
// attached.
func (rt *Runtime) LoadProfile(name string, id platform.ID) (platform.Profile, error) {
	cfg, err := rt.Config()
	if err != nil {
		return platform.Profile{}, err
	}
	a, err := cfg.Account(name, id)
	if err != nil {
		// A profile or account missing from the config is a not-found
		// selection (exit code 4), as an unknown --profile is in Accounts.
		return platform.Profile{}, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
	}
	rt.logins.add(config.AccountRef{Profile: name, Platform: id})
	st, err := rt.Creds()
	if err != nil {
		return platform.Profile{}, err
	}
	key := creds.Key(name, string(id))
	secret, err := st.Get(key)
	if errors.Is(err, creds.ErrNotFound) && a.LegacySecret {
		secret, err = st.Get(name)
	}
	if err != nil {
		if errors.Is(err, creds.ErrNotFound) {
			return platform.Profile{}, fmt.Errorf("%w: no stored %s credentials for profile %q (run `polyctl auth login %s --profile %s`)", platform.ErrUnauthorized, id, name, id, name)
		}
		return platform.Profile{}, err
	}
	update := func(s map[string]string) error {
		if err := st.Set(key, s); err != nil {
			return err
		}
		rt.recordBackend(cfg, a, st.Name())
		return nil
	}
	legacy := a.LegacySecret
	return platform.Profile{Name: name, Platform: id, Metadata: a.Metadata, Secret: secret,
		UpdateSecret: update,
		RefreshSecret: func(fn func(map[string]string) (map[string]string, error)) error {
			// The lock is the one every write of the store takes, so the
			// read, fn and the write are one step for other processes.
			return st.Locked(func() error {
				cur, err := st.Get(key)
				if errors.Is(err, creds.ErrNotFound) && legacy {
					cur, err = st.Get(name)
				}
				if err != nil {
					return err
				}
				next, err := fn(cur)
				if err != nil || next == nil {
					return err
				}
				return update(next)
			})
		}}, nil
}

// recordBackend notes in the config that an account's secret was written to
// another backend than the recorded one (a token refreshed after the keyring
// became available moves from the file to the keyring). Commands rely on the
// record to tell whether the secret is within reach. A failure to save is
// not an error of the write that led here.
func (rt *Runtime) recordBackend(cfg *config.Config, a *config.Account, backend string) {
	if a.CredentialBackend == backend {
		return
	}
	prev, prevLegacy := a.CredentialBackend, a.LegacyBackend
	a.SetCredentialBackend(backend)
	if err := cfg.Save(); err != nil {
		a.CredentialBackend, a.LegacyBackend = prev, prevLegacy
		rt.Verbosef("record the credential backend: %v", err)
	}
}

// ProfileFor picks the one profile a command works with on a platform:
// --profile (which must have an account on the platform) > the only profile
// that has one, without a question > on a terminal, the one picked from a
// list of those profiles (asked once per run) > an AmbiguousError (exit
// code 5) listing them. Commands that create something, and commands that
// change the settings of one login, use it; lists and lookups of what
// exists cover every profile instead (ListProfiles).
func (rt *Runtime) ProfileFor(id platform.ID) (string, error) {
	cfg, err := rt.Config()
	if err != nil {
		return "", err
	}
	if rt.Flags.Profile != "" {
		if _, err := cfg.Profile(rt.Flags.Profile); err != nil {
			return "", platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
		}
		if _, err := cfg.Account(rt.Flags.Profile, id); err != nil {
			return "", fmt.Errorf("%w: %v", platform.ErrUnauthorized, err)
		}
		return rt.Flags.Profile, nil
	}
	names := cfg.ProfilesFor(id)
	switch len(names) {
	case 0:
		return "", fmt.Errorf("%w: no %s account configured (run `polyctl auth login %s`)", platform.ErrUnauthorized, id, id)
	case 1:
		return names[0], nil
	}
	if p, ok := rt.chosenProfile[id]; ok {
		return p, nil
	}
	amb := &AmbiguousError{What: fmt.Sprintf("profile for %s", id), Candidates: names}
	// The interactive flow asks once per command run; the answer holds for
	// every later lookup of the same platform.
	p, err := OneOfBy(rt, amb, names, func(n string) string { return n }, func(n string) string { return n + "  (" + string(id) + " account)" })
	if err != nil {
		return "", err
	}
	rt.settleProfile(id, p)
	return p, nil
}

// AmbiguousError is returned when more than one account or resource could
// serve a request. Hint says how to choose; it defaults to --profile.
type AmbiguousError struct {
	What       string
	Candidates []string
	Hint       string
	// Options are the candidates as picker options (value: what resolves
	// the request, label: Candidates' text), for Runtime.Disambiguate.
	Options []prompt.Option
}

func (e *AmbiguousError) Error() string {
	hint := e.Hint
	if hint == "" {
		hint = "pass --profile <name> to choose"
	}
	// Names read as a list by themselves; candidates of several words
	// ("cf/a, account Acme, zone z1") need a separator.
	sep := " "
	if slices.ContainsFunc(e.Candidates, func(c string) bool { return strings.Contains(c, " ") }) {
		sep = "; "
	}
	return fmt.Sprintf("ambiguous %s: candidates are [%s]; %s", e.What, strings.Join(e.Candidates, sep), hint)
}

// Open creates an authenticated client for a profile's account on a platform.
func (rt *Runtime) Open(ctx context.Context, name string, id platform.ID) (platform.Client, platform.Profile, error) {
	if rt.Flags.Offline {
		return nil, platform.Profile{}, ErrOffline
	}
	p, err := rt.LoadProfile(name, id)
	if err != nil {
		return nil, p, err
	}
	prov, err := platform.Get(p.Platform)
	if err != nil {
		return nil, p, err
	}
	c, err := prov.Open(ctx, p)
	if err != nil {
		return nil, p, fmt.Errorf("open %s profile %q: %w", p.Platform, name, err)
	}
	if pa, ok := c.(platform.PeerAware); ok {
		pa.SetPeers(func(ctx context.Context) ([]platform.Peer, error) { return rt.peers(ctx, name, id) })
	}
	if sa, ok := c.(platform.SettingsAware); ok {
		sa.SetSettings(func(key string) (string, error) { return rt.Setting(name, id, key, "") })
	}
	if ma, ok := c.(platform.MemoAware); ok {
		ma.SetMemo(rt.Memo(id, p.Name))
	}
	return c, p, nil
}

// Memo returns the memo of a profile's account on a platform (see
// platform.Memo), kept in the inventory database. It also serves the
// commands that read it without opening the account (--offline). Without
// a database it holds nothing and keeps nothing.
func (rt *Runtime) Memo(id platform.ID, profile string) platform.Memo {
	return dbMemo{rt: rt, id: id, profile: profile}
}

// dbMemo is a platform.Memo over the login_memo table of the inventory.
type dbMemo struct {
	rt      *Runtime
	id      platform.ID
	profile string
}

func (m dbMemo) Get(ctx context.Context, key string) (string, time.Time, bool, error) {
	db, err := m.rt.DB()
	if err != nil {
		return "", time.Time{}, false, err
	}
	return db.GetMemo(ctx, m.id, m.profile, key)
}

func (m dbMemo) Put(ctx context.Context, key, value string) error {
	db, err := m.rt.DB()
	if err != nil {
		return err
	}
	return db.PutMemo(ctx, m.id, m.profile, key, value)
}

// peers opens the accounts on platform id of every profile but self, in
// profile order. An account that cannot be opened is left out (with a
// verbose note): the peers are a fallback, not the subject of the command.
func (rt *Runtime) peers(ctx context.Context, self string, id platform.ID) ([]platform.Peer, error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	var out []platform.Peer
	for _, name := range cfg.ProfilesFor(id) {
		if name == self {
			continue
		}
		c, _, err := rt.Open(ctx, name, id)
		if err != nil {
			rt.Verbosef("%s/%s: %v", id, name, err)
			continue
		}
		out = append(out, platform.Peer{Profile: name, Client: c})
	}
	return out, nil
}

// Unselected returns a runtime that shares the configuration, the
// credential store, the inventory and the streams of rt but ignores
// --profile and --platform. cert deploy selects the accounts it deploys to
// with those flags, while the DNS account that issues a certificate is
// found among every account. rt keeps owning what they share: the copy is
// never closed.
func (rt *Runtime) Unselected() (*Runtime, error) { return rt.Pinned("", "") }

// Pinned returns a runtime like Unselected whose --profile and --platform
// are profile and id instead (either may be empty): cert.dns_accounts
// routes a root domain to the DNS account it names this way.
func (rt *Runtime) Pinned(profile string, id platform.ID) (*Runtime, error) {
	if _, err := rt.Config(); err != nil {
		return nil, err
	}
	if _, err := rt.Creds(); err != nil {
		return nil, err
	}
	if _, err := rt.DB(); err != nil {
		return nil, err
	}
	c := *rt
	c.Flags.Profile, c.Flags.Platform = profile, string(id)
	return &c, nil
}

// OpenFor resolves the profile for a platform and opens it.
func (rt *Runtime) OpenFor(ctx context.Context, id platform.ID) (platform.Client, platform.Profile, error) {
	name, err := rt.ProfileFor(id)
	if err != nil {
		return nil, platform.Profile{}, err
	}
	return rt.Open(ctx, name, id)
}

// ErrOffline is returned when a network operation is attempted with --offline.
var ErrOffline = errors.New("network access disabled by --offline")

// ErrUsage marks command-line usage errors (exit code 2).
var ErrUsage = errors.New("usage error")

// UsageErrf returns an error wrapping ErrUsage.
func UsageErrf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUsage, fmt.Sprintf(format, args...))
}

// SyncReport summarises one Replace.
type SyncReport struct {
	Platform platform.ID           `json:"platform" yaml:"platform"`
	Profile  string                `json:"profile" yaml:"profile"`
	Type     platform.ResourceType `json:"resource_type" yaml:"resource_type"`
	Count    int                   `json:"count" yaml:"count"`
	Error    string                `json:"error,omitempty" yaml:"error,omitempty"`
	Duration time.Duration         `json:"-" yaml:"-"`
	// Err is the error behind Error, for callers that map it to an exit
	// code.
	Err error `json:"-" yaml:"-"`
}

// SyncAccount fetches the given resource types (nil = all supported) of one
// account and replaces them in the inventory.
func (rt *Runtime) SyncAccount(ctx context.Context, ref config.AccountRef, types []platform.ResourceType) ([]SyncReport, error) {
	client, p, err := rt.Open(ctx, ref.Profile, ref.Platform)
	if err != nil {
		return nil, err
	}
	return rt.SyncClient(ctx, p, client, types)
}

// SyncClient is SyncAccount with the account already open. It may run for
// several accounts at the same time.
//
// A type whose sync failed in some regions only (platform.RegionSyncError)
// is stored with what the other regions returned, the rows stored before
// for the failed regions are kept, and its report carries the failures.
func (rt *Runtime) SyncClient(ctx context.Context, p platform.Profile, client platform.Client, types []platform.ResourceType) ([]SyncReport, error) {
	name := p.Name
	prov, err := platform.Get(p.Platform)
	if err != nil {
		return nil, err
	}
	if types == nil {
		types = prov.ResourceTypes()
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	cfg, _ := rt.Config()
	var reports []SyncReport
	for _, t := range types {
		if !platform.Supports(prov, t) {
			continue
		}
		start := time.Now()
		rep := SyncReport{Platform: p.Platform, Profile: name, Type: t}
		rt.Verbosef("sync %s/%s %s ...", p.Platform, name, t)
		res, err := client.Sync(ctx, t)
		if err != nil {
			rep.Error, rep.Err = err.Error(), err
			if platform.AsRegionSyncError(err) == nil {
				reports = append(reports, rep)
				if errors.Is(err, platform.ErrUnauthorized) {
					if !saysLogin(err.Error()) {
						rt.refused.add(config.AccountRef{Profile: name, Platform: p.Platform})
					}
					return reports, err
				}
				continue
			}
		}
		if err := storeSynced(ctx, db, cfg, inventory.Set{Platform: p.Platform, Profile: name, Type: t}, res, err); err != nil {
			return reports, err
		}
		rep.Count = len(res)
		rep.Duration = time.Since(start)
		reports = append(reports, rep)
	}
	return reports, nil
}

// storeSynced replaces a set with what its sync returned (res), keeping
// the stored rows of the regions and trees a partial failure (syncErr, a
// platform.RegionSyncError) names.
func storeSynced(ctx context.Context, db *inventory.DB, cfg *config.Config, s inventory.Set, res []platform.Resource, syncErr error) error {
	keep, trees := failedRegions(syncErr)
	return db.ReplaceKeepingTrees(ctx, s, res, cfg.TTLFor(s.Type), keep, trees)
}

// StoreSync stores what a sync of one set returned outside of SyncClient
// and EnsureSet (a lookup that read a whole set live): with a plain error
// nothing is stored and the error is returned; with a partial failure the
// rows of the failed regions and trees are kept and the failure is told
// as a warning.
func (rt *Runtime) StoreSync(ctx context.Context, s inventory.Set, res []platform.Resource, syncErr error) error {
	if syncErr != nil && platform.AsRegionSyncError(syncErr) == nil {
		return syncErr
	}
	if syncErr != nil {
		rt.Infof("warning: %s/%s %s: %v", s.Platform, s.Profile, s.Type, syncErr)
	}
	db, err := rt.DB()
	if err != nil {
		return err
	}
	cfg, _ := rt.Config()
	return storeSynced(ctx, db, cfg, s, res, syncErr)
}

// failedRegions returns the regions of a sync that failed in some regions
// only, whose stored rows are kept (nil for any other error or none): the
// parents to keep, and the trees of parents (platform.RegionError.Tree). A
// partial failure (the region's resources were read, some of their
// details were not) keeps nothing: the new rows replace the old ones.
func failedRegions(err error) (keep, trees []string) {
	rse := platform.AsRegionSyncError(err)
	if rse == nil {
		return nil, nil
	}
	for _, f := range rse.Failures {
		switch {
		case f.Partial:
		case f.Tree:
			trees = append(trees, f.Region)
		default:
			keep = append(keep, f.Region)
		}
	}
	return keep, trees
}

// NeedsRefresh decides whether a set must be re-fetched given the flags and
// TTL. When it need not, the local inventory answers, and CacheNote tells
// the age of the set.
func (rt *Runtime) NeedsRefresh(ctx context.Context, s inventory.Set) (bool, error) {
	if rt.Flags.Offline {
		rt.NoteServed(ctx, s)
		return false, nil
	}
	if rt.Flags.Refresh {
		return true, nil
	}
	db, err := rt.DB()
	if err != nil {
		return false, err
	}
	st, err := db.GetState(ctx, s)
	if err != nil {
		return false, err
	}
	if !st.Fresh(time.Now()) {
		return true, nil
	}
	rt.served.note(s, st)
	return false, nil
}

// EnsureSet makes a set available locally: it refreshes when required and
// otherwise serves the cached contents. fetch is called only when a refresh
// is needed. It returns the (possibly stale) cached rows and whether the
// data came from the cache.
func (rt *Runtime) EnsureSet(ctx context.Context, s inventory.Set, fetch func(ctx context.Context) ([]platform.Resource, error)) ([]inventory.Resource, bool, error) {
	db, err := rt.DB()
	if err != nil {
		return nil, false, err
	}
	need, err := rt.NeedsRefresh(ctx, s)
	if err != nil {
		return nil, false, err
	}
	cfg, _ := rt.Config()
	if need {
		rt.Verbosef("refreshing %s/%s %s %s", s.Platform, s.Profile, s.Type, s.Scope)
		res, err := fetch(ctx)
		if err != nil && platform.AsRegionSyncError(err) == nil {
			return nil, false, err
		}
		if err != nil {
			// Some regions failed: the others are stored, the failed
			// ones keep what the inventory held for them.
			rt.Infof("warning: %s/%s %s: %v", s.Platform, s.Profile, s.Type, err)
		}
		if err := storeSynced(ctx, db, cfg, s, res, err); err != nil {
			return nil, false, err
		}
	} else if rt.Flags.Offline {
		st, err := db.GetState(ctx, s)
		if err != nil {
			return nil, false, err
		}
		if st == nil {
			what := string(s.Type)
			if s.Scope != "" {
				what += " " + s.Scope
			}
			return nil, true, fmt.Errorf("%w: %s for %s/%s is not in the local inventory", inventory.ErrNeverSynced, what, s.Platform, s.Profile)
		}
	}
	rows, err := db.List(ctx, inventory.Query{Platform: s.Platform, Profile: s.Profile, Type: s.Type, ParentID: s.Scope})
	if err != nil {
		return nil, false, err
	}
	return rows, !need, nil
}

// RoutePlatform returns the platform given with --platform on a dns or
// domain command, or "" when the flag is not set.
func (rt *Runtime) RoutePlatform() (platform.ID, error) {
	if rt.Flags.Platform == "" {
		return "", nil
	}
	id, err := platform.Parse(rt.Flags.Platform)
	if err != nil {
		return "", UsageErrf("%v", err)
	}
	return id, nil
}

// Accounts returns the configured accounts, restricted to --profile and to
// the routing --platform when they are set (an unknown profile is an error).
func (rt *Runtime) Accounts() ([]config.AccountRef, error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	if rt.Flags.Profile != "" {
		if _, err := cfg.Profile(rt.Flags.Profile); err != nil {
			return nil, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
		}
	}
	only, err := rt.RoutePlatform()
	if err != nil {
		return nil, err
	}
	var out []config.AccountRef
	for _, ref := range cfg.Accounts(rt.Flags.Profile) {
		if only == "" || ref.Platform == only {
			out = append(out, ref)
		}
	}
	return out, nil
}

// NoAccounts is what a command that reads what polyctl keeps says when
// nothing is there because nobody logged in to anything yet.
const NoAccounts = "no accounts configured; run `polyctl auth login <platform>`"

// HasAccount reports whether config.yaml holds an account of any platform.
func (rt *Runtime) HasAccount() bool {
	cfg, err := rt.Config()
	return err != nil || len(cfg.Accounts("")) > 0
}

// NeedAccount is the error of a command that has to ask a platform when no
// account is configured at all, of any platform; nil when there is one.
func (rt *Runtime) NeedAccount() error {
	if rt.HasAccount() {
		return nil
	}
	return fmt.Errorf("%w: no account configured (run `polyctl auth login <platform>`)", platform.ErrUnauthorized)
}

// AccountsFor returns the accounts from Accounts whose provider supports at
// least one of the given resource types.
func (rt *Runtime) AccountsFor(kinds ...platform.ResourceType) ([]config.AccountRef, error) {
	all, err := rt.Accounts()
	if err != nil {
		return nil, err
	}
	var out []config.AccountRef
	for _, ref := range all {
		prov, err := platform.Get(ref.Platform)
		if err != nil {
			continue
		}
		for _, k := range kinds {
			if platform.Supports(prov, k) {
				out = append(out, ref)
				break
			}
		}
	}
	return out, nil
}

// DomainAccounts returns the accounts that can hold zones or registered
// domains.
func (rt *Runtime) DomainAccounts() ([]config.AccountRef, error) {
	return rt.AccountsFor(platform.ResZone, platform.ResDomain)
}

// CoverageForgetter is implemented by providers that hold cached rows of
// what an account no longer covers which the trees of
// platform.CoverageChanger do not name (the rows of a disabled Cloudflare
// account that were stored before the rows had their account as parent).
// After a re-login replaced
// the metadata before by after, ForgetUncovered drops those rows.
type CoverageForgetter interface {
	ForgetUncovered(ctx context.Context, rt *Runtime, profile string, before, after map[string]string) error
}
