package cli

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/platform"
)

// verbSynonyms are the words other tools use for what a subcommand does. A
// group that has one of a row is offered for the others of the row: "dns
// update" for "dns ensure", "zone show" for "zone get".
var verbSynonyms = [][]string{
	{"list", "ls"},
	{"get", "show", "info", "describe", "view"},
	{"add", "create", "new"},
	{"ensure", "upsert", "update", "set", "edit"},
	{"delete", "remove", "rm", "destroy"},
}

// suggestMost is how many places of a command name are suggested: "instance"
// is a command of every cloud, and their list is what --help is for.
const suggestMost = 4

// suggestCommands are the commands word may stand for where cmd expects a
// subcommand: the one spelled like it, one that does what the word says,
// and at the root a platform by another name ("google") or the commands of
// this name further down ("aws ec2" for "ec2").
func suggestCommands(cmd *cobra.Command, word string) []string {
	word = strings.ToLower(word)
	var names []string
	for _, c := range cmd.Commands() {
		if c.IsAvailableCommand() {
			names = append(names, c.Name())
		}
	}
	if near := platform.Nearest(word, names); near != "" {
		return []string{near}
	}
	verb := false
	for _, row := range verbSynonyms {
		if !slices.Contains(row, word) {
			continue
		}
		verb = true
		for _, n := range names {
			if slices.Contains(row, n) {
				return []string{n}
			}
		}
	}
	var out []string
	if len(word) > 2 {
		for _, n := range names {
			if strings.HasPrefix(n, word) {
				out = append(out, n)
			}
		}
	}
	if len(out) > 0 || cmd.HasParent() || verb {
		return out
	}
	if id, err := platform.Parse(word); err == nil && slices.Contains(names, string(id)) {
		return []string{string(id)}
	}
	if strings.TrimSuffix(word, "s") == "record" {
		// The commands of the platforms are the longer way.
		return []string{"dns"}
	}
	if out = commandsNamed(cmd, word); len(out) == 0 {
		out = commandsNamed(cmd, strings.TrimSuffix(word, "s"))
	}
	return out
}

// commandsNamed are the commands called name anywhere below root, without
// the name of the root, those of the fewest words first; at most
// suggestMost.
func commandsNamed(root *cobra.Command, name string) []string {
	var out []string
	for level := root.Commands(); len(level) > 0 && len(out) < suggestMost; {
		var next []*cobra.Command
		for _, c := range level {
			if !c.IsAvailableCommand() {
				continue
			}
			if c.Name() == name && len(out) < suggestMost {
				out = append(out, strings.TrimPrefix(c.CommandPath(), root.Name()+" "))
			}
			next = append(next, c.Commands()...)
		}
		level = next
	}
	return out
}
