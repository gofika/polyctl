package gcp

import (
	"context"
	"fmt"
	"math"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/api/compute/v1"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// metadataKeyRe matches a key of instance metadata: letters, digits, "-"
// and "_", at most 128 characters.
var metadataKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// metadataPatternRe matches a key or a pattern of keys of metadata remove:
// a key that may hold the wildcards * and ?.
var metadataPatternRe = regexp.MustCompile(`^[A-Za-z0-9_*?-]{1,128}$`)

// metadataValueMax is the most a metadata value holds, in bytes.
const metadataValueMax = 256 << 10

// Keys of the startup script of an instance, Linux and Windows.
const (
	startupScriptKey        = "startup-script"
	windowsStartupScriptKey = "windows-startup-script-ps1"
)

// managedMetadata are the keys other commands write, with the command.
var managedMetadata = map[string]string{
	sshKeysItem:    "polyctl gcp compute instance ssh-key add",
	legacySSHKeys:  "polyctl gcp compute instance ssh-key add",
	windowsKeysKey: "polyctl gcp compute instance password --reset",
}

// metadataRow is one item of the metadata of an instance, as list and
// get print it.
type metadataRow struct {
	Profile  string `json:"profile" yaml:"profile"`
	Project  string `json:"project" yaml:"project"`
	Zone     string `json:"zone" yaml:"zone"`
	Instance string `json:"instance" yaml:"instance"`
	Key      string `json:"key" yaml:"key"`
	Value    string `json:"value" yaml:"value"`
}

// metadataPair is one key and value to set; from names the file it was
// read from ("" for the command line).
type metadataPair struct {
	key, value, from string
}

// parseMetadataPairs reads <key>=<value> values and <key>=<path> files
// (flag names them in messages). A key given twice, a malformed or managed
// key and a value over 256 KB are usage errors.
func parseMetadataPairs(values []string, valueArg string, files []string, fileArg string) ([]metadataPair, error) {
	var out []metadataPair
	seen := map[string]bool{}
	add := func(arg, raw string, file bool) error {
		key, value, ok := strings.Cut(raw, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return app.UsageErrf("%s %q: expected <key>=<value>", arg, raw)
		}
		if err := checkMetadataKey(key, arg); err != nil {
			return err
		}
		if cmd, ok := managedMetadata[key]; ok {
			return app.UsageErrf("%s %s: this key is written by `%s`", arg, key, cmd)
		}
		if seen[key] {
			return app.UsageErrf("%s: the key %s is given twice", arg, key)
		}
		seen[key] = true
		p := metadataPair{key: key, value: value}
		if file {
			b, err := os.ReadFile(platform.ExpandHome(value))
			if err != nil {
				return app.UsageErrf("%s %s: %v", arg, raw, err)
			}
			p.value, p.from = string(b), value
		}
		if len(p.value) > metadataValueMax {
			return app.UsageErrf("%s %s: %d bytes, more than the 256 KB a metadata value holds", arg, key, len(p.value))
		}
		out = append(out, p)
		return nil
	}
	for _, v := range values {
		if err := add(valueArg, v, false); err != nil {
			return nil, err
		}
	}
	for _, f := range files {
		if err := add(fileArg, f, true); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkMetadataKey validates a metadata key (arg names it in messages).
func checkMetadataKey(key, arg string) error {
	if metadataKeyRe.MatchString(key) {
		return nil
	}
	return app.UsageErrf("%s %q is not a metadata key: letters, digits, - and _, at most 128 characters", arg, key)
}

// byteSize writes a number of bytes: 312B, 1.2KB, 3.4MB.
func byteSize(n int) string {
	switch {
	case n < 1<<10:
		return strconv.Itoa(n) + "B"
	case n < 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + "KB"
	}
	return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + "MB"
}

// valuePreview is the start of a value for a table: its first line, cut
// at 60 characters, "..." marking what is left out.
func valuePreview(v string) string {
	line, rest, more := strings.Cut(v, "\n")
	line = strings.TrimRight(line, "\r")
	if r := []rune(line); len(r) > 60 {
		line, more = string(r[:60]), true
	}
	if more && strings.TrimSpace(rest+line) != "" {
		line += "..."
	}
	return line
}

func computeMetadataCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "metadata",
		Short: "List, show, set and remove the metadata of an instance",
		Long: help(docMetadata,
			`Manage the metadata of an instance: the items its guest agent and
startup scripts read, such as startup-script.`,
			`Start here:
  polyctl gcp compute instance metadata list <name|id>   list the items
  polyctl gcp compute instance metadata set <name|id> <key>=<value>`),
	}
	cmd.AddCommand(metadataListCmd(rt), metadataGetCmd(rt), metadataSetCmd(rt), metadataRemoveCmd(rt))
	return cmd
}

// metadataItems are the items of the metadata of the instance of l,
// sorted by key.
func metadataItems(l *locatedInstance) []metadataRow {
	out := []metadataRow{}
	if l.inst.Metadata == nil {
		return out
	}
	for _, it := range l.inst.Metadata.Items {
		if it == nil {
			continue
		}
		v := ""
		if it.Value != nil {
			v = *it.Value
		}
		out = append(out, metadataRow{Profile: l.profile, Project: l.c.project, Zone: l.zone, Instance: l.name(), Key: it.Key, Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func metadataListCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "list <name|id>",
		Short: "List the metadata of an instance",
		Long: help(docMetadata,
			`List the metadata items of an instance: the key, the size and the start
of the value. -o json prints every value whole.`,
			instanceArgHelp,
			readLiveHelp),
		Example: `  polyctl gcp compute instance metadata list app-prod

  # every value whole, as JSON
  polyctl gcp compute instance metadata list app-prod -o json`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			l, err := metadataInstance(cmd.Context(), rt, args, zone)
			if err != nil {
				return err
			}
			rows := metadataItems(l)
			title := fmt.Sprintf("%s of instance %s %s", output.CountOrNo(len(rows), "metadata item", "metadata items", "metadata items"), l.name(), l.target().Via())
			return rt.RenderTitled(title, rows, func() output.Grid {
				g := output.Grid{Headers: []string{"KEY", "SIZE", "VALUE"}, Empty: "no metadata"}
				for _, it := range rows {
					g.Rows = append(g.Rows, []string{it.Key, byteSize(len(it.Value)), dash(valuePreview(it.Value))})
				}
				return g
			})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}

// metadataInstance finds the instance of a metadata command (args[0], or
// a pick on a terminal), read live.
func metadataInstance(ctx context.Context, rt *app.Runtime, args []string, zone string) (*locatedInstance, error) {
	args, err := instanceArg(ctx, rt, args, zone, "GCP instance", nil)
	if err != nil {
		return nil, err
	}
	return resolveInstance(ctx, rt, args[0], zone, false)
}

func metadataGetCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "get <name|id> <key>",
		Short: "Print one metadata value of an instance",
		Long: help(docMetadata,
			`Print the value of one metadata item of an instance as it is, for
scripts; a newline is added when it does not end with one. A key the
instance does not have is exit code 4.`,
			instanceArgHelp,
			`On a terminal, leave <key> out to choose it from a list.`),
		Example: `  polyctl gcp compute instance metadata get app-prod startup-script

  # keep a copy of the script
  polyctl gcp compute instance metadata get app-prod startup-script > setup.sh`,
		Args: app.ArgsOrInteractive(rt, 2, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := strings.TrimSpace(app.Arg(args, 1))
			if key != "" {
				if err := checkMetadataKey(key, "<key>"); err != nil {
					return err
				}
			}
			l, err := metadataInstance(cmd.Context(), rt, args, zone)
			if err != nil {
				return err
			}
			items := metadataItems(l)
			if key == "" {
				it, err := app.PickOf(rt, app.Choice{Title: "Metadata of " + l.name(), Arg: "<key>", What: "metadata item of " + l.name()}, items,
					func(it metadataRow) string {
						return prompt.Cells(it.Key, byteSize(len(it.Value)), valuePreview(it.Value))
					})
				if err != nil {
					return err
				}
				key = it.Key
			}
			for _, it := range items {
				if it.Key != key {
					continue
				}
				if f := rt.Format(); f == output.Table || f == "" {
					return printValue(rt, it.Value)
				}
				return rt.Render(it, func() output.Grid { return output.KV("key", it.Key, "value", it.Value) })
			}
			return fmt.Errorf("%w: instance %s has no metadata key %s", platform.ErrNotFound, l.label(), key)
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}

func metadataSetCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	var files []string
	cmd := &cobra.Command{
		Use:   "set <name|id> <key>=<value>...",
		Short: "Set metadata items of an instance",
		Long: help(docMetadata,
			`Set metadata items of an instance, running or stopped; the other items
are kept. A value that is set already is reported unchanged.`,
			`Values:
  <key>=<value>            the value given
  --from-file <key>=<path> the content of a file, such as a startup
                           script (repeatable)`,
			`ssh-keys and windows-keys are not set here: "instance ssh-key add" and
"instance password --reset" write them. A startup script runs whenever
the instance boots.`,
			instanceArgHelp,
			`On a terminal, without a value, one key and value are asked for.`),
		Example: `  polyctl gcp compute instance metadata set web-1 env=prod

  # the startup script of a Linux instance, from a file
  polyctl gcp compute instance metadata set web-1 \
    --from-file startup-script=./setup.sh`,
		Args: app.RangeArgsOrInteractive(rt, 1, math.MaxInt32, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var values []string
			if len(args) > 1 {
				values = args[1:]
			}
			pairs, err := parseMetadataPairs(values, "<key>=<value>", files, "--from-file")
			if err != nil {
				return err
			}
			if len(pairs) == 0 && !rt.Interactive() {
				return app.UsageErrf("nothing to set: pass <key>=<value> or --from-file <key>=<path>")
			}
			l, err := metadataInstance(ctx, rt, args, zone)
			if err != nil {
				return err
			}
			if len(pairs) == 0 {
				if pairs, err = askMetadataPair(rt); err != nil {
					return err
				}
			}
			current := map[string]string{}
			for _, it := range metadataItems(l) {
				current[it.Key] = it.Value
			}
			var changes []platform.Change
			write := false
			for _, p := range pairs {
				detail := byteSize(len(p.value))
				if p.from != "" {
					detail += ", from " + p.from
				}
				ch := platform.Change{Resource: metadataResource(l, p.key), Action: platform.Created, ID: p.key, Detail: detail}
				if v, ok := current[p.key]; ok {
					ch.Action = platform.Updated
					if v == p.value {
						ch.Action = platform.Unchanged
					}
				}
				write = write || ch.Action != platform.Unchanged
				changes = append(changes, ch)
			}
			if !write {
				return rt.RenderReport(platform.Report{Target: l.target(), DryRun: rt.DryRun(), Changes: changes})
			}
			if done, err := rt.WouldWrite(l.target(), changes...); done || err != nil {
				return err
			}
			if err := l.c.editInstanceMetadata(ctx, l.zone, l.name(), func(md *compute.Metadata) bool {
				changed := false
				for _, p := range pairs {
					if v, ok := metadataValue(md, p.key); !ok || v != p.value {
						setMetadataItem(md, p.key, p.value)
						changed = true
					}
				}
				return changed
			}); err != nil {
				return err
			}
			scriptNotes(rt, l, pairs)
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: changes})
		},
	}
	cmd.Flags().StringArrayVar(&files, "from-file", nil, "set <key> to the content of a file, <key>=<path> (repeatable)")
	app.FlagValue(cmd.Flags(), "from-file", "key=path")
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}

// printValue writes a metadata value to stdout as it is, ending it with a
// newline. On a terminal its control characters are escaped (see
// output.Clean); redirected to a file, its bytes are kept.
func printValue(rt *app.Runtime, v string) error {
	if !strings.HasSuffix(v, "\n") {
		v += "\n"
	}
	if prompt.IsTerminal(rt.Stdout) {
		v = output.Clean(v)
	}
	_, err := fmt.Fprint(rt.Stdout, v)
	return err
}

// scriptKey is the key of the startup script of an instance.
func scriptKey(windows bool) string {
	if windows {
		return windowsStartupScriptKey
	}
	return startupScriptKey
}

// scriptMismatch is the end of a warning about a startup script for the
// other system ("runs Windows, ..."), "" when key is not one.
func scriptMismatch(windows bool, key string) string {
	switch {
	case key == startupScriptKey && windows:
		return fmt.Sprintf("runs Windows, which runs %s and not %s", windowsStartupScriptKey, startupScriptKey)
	case key == windowsStartupScriptKey && !windows:
		return fmt.Sprintf("does not run Windows; it runs %s and not %s", startupScriptKey, windowsStartupScriptKey)
	}
	return ""
}

// scriptNotes are the notes of metadata set about a startup script: when
// it runs, and that an instance runs only the one of its system.
func scriptNotes(rt *app.Runtime, l *locatedInstance, pairs []metadataPair) {
	windows := instanceWindows(l.inst)
	for _, p := range pairs {
		if w := scriptMismatch(windows, p.key); w != "" {
			rt.Infof("warning: instance %s %s", l.name(), w)
		} else if p.key == scriptKey(windows) && l.inst.Status == statusRunning {
			rt.Infof("note: the startup script runs whenever instance %s boots; `polyctl gcp compute instance reboot %s` runs it now", l.name(), l.name())
		}
	}
}

// readMetadata reads --metadata and --startup-script-file of create into
// o.items and the script, whose key waits for the image (scriptKey).
func (o *createOptions) readMetadata() (*metadataPair, error) {
	items, err := parseMetadataPairs(o.metadata, "--metadata", nil, "")
	if err != nil {
		return nil, err
	}
	o.items = items
	if o.startupScriptFile == "" {
		return nil, nil
	}
	for _, it := range items {
		if it.key == startupScriptKey || it.key == windowsStartupScriptKey {
			return nil, app.UsageErrf("--startup-script-file and --metadata %s both set the startup script: pass one", it.key)
		}
	}
	p, err := readScriptFile(o.startupScriptFile)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// readScriptFile reads the file of --startup-script-file; the key of the
// pair is the caller's.
func readScriptFile(path string) (metadataPair, error) {
	b, err := os.ReadFile(platform.ExpandHome(path))
	if err != nil {
		return metadataPair{}, app.UsageErrf("--startup-script-file: %v", err)
	}
	if len(b) > metadataValueMax {
		return metadataPair{}, app.UsageErrf("--startup-script-file %s: %d bytes, more than the 256 KB a metadata value holds", path, len(b))
	}
	return metadataPair{value: string(b), from: path}, nil
}

// metadataResource names an item of the metadata of an instance in a
// report.
func metadataResource(l *locatedInstance, key string) string {
	return "instance/" + l.name() + "/metadata/" + key
}

// askMetadataPair asks for one key and value on a terminal.
func askMetadataPair(rt *app.Runtime) ([]metadataPair, error) {
	key, err := rt.AskInput("<key>=<value>", "Metadata key", "", func(s string) error {
		s = strings.TrimSpace(s)
		if err := checkMetadataKey(s, "key"); err != nil {
			return err
		}
		if cmd, ok := managedMetadata[s]; ok {
			return fmt.Errorf("%s is written by `%s`", s, cmd)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	value, err := rt.AskInput("<key>=<value>", "Value of "+key, "", nil)
	if err != nil {
		return nil, err
	}
	return []metadataPair{{key: key, value: value}}, nil
}

func metadataRemoveCmd(rt *app.Runtime) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:   "remove <name|id> <key>...",
		Short: "Remove metadata items of an instance",
		Long: help(docMetadata,
			`Remove metadata items of an instance; the other items are kept. A key
may hold * and ? wildcards, such as windows-startup-script-*. Keys that
match nothing are skipped; nothing to remove is not an error.`,
			instanceArgHelp,
			confirmHelp(`  The items that match are listed, and you confirm their removal. Leave
  <key> out to choose them from a list.`)),
		Example: `  polyctl gcp compute instance metadata remove web-1 env

  # the items of Windows, before the instance boots Linux
  polyctl gcp compute instance metadata remove app-prod windows-keys \
    'windows-startup-script-*' 'sysprep-specialize-script-*' --yes`,
		Args: app.RangeArgsOrInteractive(rt, 2, math.MaxInt32, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			var patterns []string
			if len(args) > 1 {
				patterns = args[1:]
			}
			for _, p := range patterns {
				if !metadataPatternRe.MatchString(p) {
					return app.UsageErrf("<key> %q is not a metadata key or pattern: letters, digits, - and _, with * and ?", p)
				}
			}
			l, err := metadataInstance(ctx, rt, args, zone)
			if err != nil {
				return err
			}
			items := metadataItems(l)
			var keys []string
			if len(patterns) == 0 {
				opts := make([]prompt.Option, 0, len(items))
				for _, it := range items {
					opts = append(opts, prompt.Option{Label: prompt.Cells(it.Key, byteSize(len(it.Value)), valuePreview(it.Value)), Value: it.Key})
				}
				if keys, err = rt.ChooseMany(app.Choice{Title: "Metadata items to remove from " + l.name(), Options: opts, Arg: "<key>",
					What: "metadata item of " + l.name()}); err != nil {
					return err
				}
				patterns = keys
			}
			matches := func(key string) bool {
				for _, p := range patterns {
					if ok, _ := path.Match(p, key); ok {
						return true
					}
				}
				return false
			}
			var changes []platform.Change
			for _, it := range items {
				if matches(it.Key) {
					changes = append(changes, platform.Change{Resource: metadataResource(l, it.Key), Action: platform.Deleted, ID: it.Key, Detail: byteSize(len(it.Value))})
				}
			}
			if len(changes) == 0 {
				return app.NothingToDof("instance %s has no metadata key matching %s", l.label(), strings.Join(patterns, ", "))
			}
			rt.Infof("metadata of instance %s %s:", l.name(), l.target().Via())
			for _, ch := range changes {
				rt.Infof("  %s (%s)", ch.ID, ch.Detail)
			}
			if done, err := rt.WouldWrite(l.target(), changes...); done || err != nil {
				return err
			}
			ok, err := rt.Confirm(ctx, fmt.Sprintf("Remove %s from instance %s?", output.CountOrNo(len(changes), "metadata item", "metadata items", "metadata items"), l.label()), false)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: cancelled; the metadata of instance %s was not changed", platform.ErrNothingToDo, l.name())
			}
			// The items listed and confirmed, not those a pattern matches by
			// the time of the write.
			listed := map[string]bool{}
			for _, ch := range changes {
				listed[ch.ID] = true
			}
			if err := l.c.editInstanceMetadata(ctx, l.zone, l.name(), func(md *compute.Metadata) bool {
				return removeMetadata(md, func(key string) bool { return listed[key] })
			}); err != nil {
				return err
			}
			return rt.RenderReport(platform.Report{Target: l.target(), Changes: changes})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", instanceZoneFlag)
	return cmd
}

// removeMetadata deletes the items of md whose key matches, reporting
// whether any was there.
func removeMetadata(md *compute.Metadata, matches func(string) bool) bool {
	var gone []string
	for _, it := range md.Items {
		if it != nil && matches(it.Key) {
			gone = append(gone, it.Key)
		}
	}
	for _, k := range gone {
		deleteMetadataItem(md, k)
	}
	return len(gone) > 0
}
