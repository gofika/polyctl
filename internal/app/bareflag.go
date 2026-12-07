package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/prompt"
)

// A flag given without its value ("--region" at the end of the line, or
// followed by another flag) asks for the value on a terminal: you need not
// remember what the values are. In scripts it stays the usage error
// "flag needs an argument". Three kinds of flags take part:
//
//   - a flag the command asks for itself when it has no value (AskFlag):
//     given bare, it is treated as not given, its config.yaml default
//     included, and the command asks;
//   - a flag with an asker (SetFlagAsker), such as --region of the AWS and
//     Alibaba Cloud commands: the asker lists the values and the flag is
//     set before the command runs;
//   - a flag with a shell completion function: its candidates are listed.

// askFlagAnnotation marks a flag of AskFlag; its value is the config.yaml
// key of the flag's default ("" for none).
const askFlagAnnotation = "polyctl_ask_flag"

// AskFlag marks flag name of cmd as one cmd asks for on a terminal when it
// has no value; key is the config.yaml setting (defaults.<platform>.<key>)
// that would otherwise give it, "" for none.
func AskFlag(cmd *cobra.Command, name, key string) {
	if err := cmd.Flags().SetAnnotation(name, askFlagAnnotation, []string{key}); err != nil {
		panic(fmt.Sprintf("AskFlag %s --%s: %v", cmd.CommandPath(), name, err))
	}
}

// FlagAsker asks for the value of a flag given bare.
type FlagAsker func(ctx context.Context, cmd *cobra.Command) (string, error)

// bareFlags is the state of the flags given bare in a run.
type bareFlags struct {
	// names are the flags given bare.
	names []string
	// keys are the config.yaml keys of the AskFlag ones: Setting skips
	// their defaults.
	keys map[string]bool
	// askers are the askers by command (they cover its subcommands) and
	// flag.
	askers map[*cobra.Command]map[string]FlagAsker
}

// SetFlagAsker makes ask list the values of flag name of cmd and of every
// subcommand of cmd that has the flag, when it is given bare.
func (rt *Runtime) SetFlagAsker(cmd *cobra.Command, name string, ask FlagAsker) {
	if rt.bare.askers == nil {
		rt.bare.askers = map[*cobra.Command]map[string]FlagAsker{}
	}
	if rt.bare.askers[cmd] == nil {
		rt.bare.askers[cmd] = map[string]FlagAsker{}
	}
	rt.bare.askers[cmd][name] = ask
}

// asker is the asker of flag name for cmd: its own, else of a parent.
func (rt *Runtime) asker(cmd *cobra.Command, name string) FlagAsker {
	for c := cmd; c != nil; c = c.Parent() {
		if a := rt.bare.askers[c][name]; a != nil {
			return a
		}
	}
	return nil
}

// BareFlag reports whether flag name was given without a value.
func (rt *Runtime) BareFlag(name string) bool { return slices.Contains(rt.bare.names, name) }

// skipsDefault reports whether the config.yaml default key is not to be
// used: its flag was given bare, to be asked for.
func (rt *Runtime) skipsDefault(key string) bool { return rt.bare.keys[key] }

// lookupFlag finds the flag name (or shorthand) of cmd, local or
// inherited.
func lookupFlag(cmd *cobra.Command, name string, short bool) *pflag.Flag {
	for _, fs := range []*pflag.FlagSet{cmd.Flags(), cmd.InheritedFlags()} {
		var f *pflag.Flag
		if short {
			f = fs.ShorthandLookup(name)
		} else {
			f = fs.Lookup(name)
		}
		if f != nil {
			return f
		}
	}
	return nil
}

// BareFlags returns args without the flags that can be asked for and are
// given without a value, and records them for AskBareFlags (and Setting,
// which then skips their defaults). Other flags without a value are left to
// the flag parser's error. Help and shell completion are left alone.
func (rt *Runtime) BareFlags(root *cobra.Command, args []string) []string {
	cmd, _, err := root.Find(args)
	if err != nil || cmd == nil || slices.Contains(args, "--help") || slices.Contains(args, "-h") {
		return args
	}
	for c := cmd; c != nil && c.HasParent(); c = c.Parent() {
		if !c.Parent().HasParent() {
			switch c.Name() {
			case "help", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
				return args
			}
		}
	}
	out := make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return append(out, args[i:]...)
		}
		name, short := "", false
		switch {
		case strings.HasPrefix(a, "--") && !strings.Contains(a, "="):
			name = a[2:]
		case len(a) == 2 && a[0] == '-' && a[1] != '-':
			name, short = a[1:], true
		}
		next := i+1 < len(args)
		if name == "" || (next && !(strings.HasPrefix(args[i+1], "-") && args[i+1] != "-")) {
			out = append(out, a)
			continue
		}
		f := lookupFlag(cmd, name, short)
		if f == nil || f.NoOptDefVal != "" || !rt.canAsk(cmd, f) {
			out = append(out, a)
			continue
		}
		rt.bare.names = append(rt.bare.names, f.Name)
		if key, ok := f.Annotations[askFlagAnnotation]; ok && len(key) == 1 && key[0] != "" {
			if rt.bare.keys == nil {
				rt.bare.keys = map[string]bool{}
			}
			rt.bare.keys[key[0]] = true
		}
	}
	return out
}

// canAsk reports whether flag f of cmd can be asked for: a string flag
// with an asker or a completion function, or one cmd asks for itself.
func (rt *Runtime) canAsk(cmd *cobra.Command, f *pflag.Flag) bool {
	if _, ok := f.Annotations[askFlagAnnotation]; ok {
		return true
	}
	if f.Value.Type() != "string" {
		return false
	}
	if rt.asker(cmd, f.Name) != nil {
		return true
	}
	_, ok := cmd.GetFlagCompletionFunc(f.Name)
	return ok
}

// AskBareFlags asks for the flags of cmd given bare, before it runs: in
// scripts that is the usage error of a flag without its value; on a
// terminal the values of an asker or of the completion function are
// listed and the flag is set. A flag cmd asks for itself (AskFlag) is
// left to cmd.
func (rt *Runtime) AskBareFlags(ctx context.Context, cmd *cobra.Command, args []string) error {
	for _, name := range rt.bare.names {
		if !rt.Interactive() {
			return UsageErrf("flag needs an argument: --%s", name)
		}
		f := lookupFlag(cmd, name, false)
		if f == nil {
			continue
		}
		if _, ok := f.Annotations[askFlagAnnotation]; ok {
			continue
		}
		var v string
		var err error
		if ask := rt.asker(cmd, name); ask != nil {
			v, err = ask(ctx, cmd)
		} else {
			v, err = rt.chooseCompletion(cmd, f, args)
		}
		if err != nil {
			return err
		}
		if err := cmd.Flags().Set(name, v); err != nil {
			return UsageErrf("--%s %q: %v", name, v, err)
		}
	}
	return nil
}

// chooseCompletion lists the shell completion candidates of flag f.
func (rt *Runtime) chooseCompletion(cmd *cobra.Command, f *pflag.Flag, args []string) (string, error) {
	fn, _ := cmd.GetFlagCompletionFunc(f.Name)
	cands, _ := fn(cmd, args, "")
	opts := make([]prompt.Option, 0, len(cands))
	for _, c := range cands {
		v, desc, _ := strings.Cut(string(c), "\t")
		if v == "" {
			continue
		}
		label := v
		if desc != "" {
			label = prompt.Cells(v, desc)
		}
		opts = append(opts, prompt.Option{Label: label, Value: v})
	}
	return rt.Choose(Choice{Title: "Value of --" + f.Name, Options: opts, Default: f.DefValue, Arg: "--" + f.Name, Required: true, What: "value of --" + f.Name})
}

// AskFlags marks flags of the command at path (words under root, such as
// "ec2 instance create") with AskFlag; each spec is "name" or
// "name=<config key>".
func AskFlags(root *cobra.Command, path string, specs ...string) {
	cmd, rest, err := root.Find(strings.Fields(path))
	if err != nil || len(rest) > 0 || cmd.CommandPath() != root.CommandPath()+" "+path {
		panic(fmt.Sprintf("AskFlags: no command %q under %s", path, root.CommandPath()))
	}
	for _, s := range specs {
		name, key, _ := strings.Cut(s, "=")
		AskFlag(cmd, name, key)
	}
}
