package app

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/platform"
)

// The texts below are the sections of help the record commands share, the
// neutral ones and those of every platform. They follow "Writing help" in
// docs/development.md: headed sections, at most 80 columns. A command puts
// a blank line between them. first is what the command calls its first
// argument ("zone", "domain").

// RecordNameHelp is the rows every record command shows about its <name>
// and <type>, under "Arguments:".
func RecordNameHelp(first string) string {
	return strings.ReplaceAll(`  <name>   relative to the {first} (www, a.b), @ for the apex, or a full
           name in the {first} (www.example.com)
  <type>   the record type, in upper or lower case`, "{first}", first)
}

// RecordArgsHelp is the "Arguments:" section of the commands that write a
// record: RecordNameHelp, and how a value is typed.
func RecordArgsHelp(first string) string {
	return "Arguments:\n" + RecordNameHelp(first) + `
  <value>  one argument: quote a value that contains spaces, and put
           "--" before a value that starts with "-"`
}

// Help is the "Arguments:" section of an update or delete command of the
// form: how it finds its record. list is the command that shows the ids.
func (f RecordTargetForm) Help(first, list string) string {
	text := "Arguments:\n" + RecordNameHelp(first)
	if f.NoValue {
		return text + `

<type> is needed only to tell the record sets of a name apart.`
	}
	return text + `
  <value>  the value of one record

<type> and <value> are needed only to tell the records of a name apart.
--id <id> names one record instead, by its id in the output of
"` + list + `".`
}

// RecordUpdateHelp is the sections of an update command about the one
// record it changes and what it asks.
func RecordUpdateHelp(first string) string {
	return strings.ReplaceAll(`Exactly one record is updated.

On a terminal:
  - Leave out <name>, or the {first} too, to pick the record from a
    list. Several matching records are listed in the same way.
  - Without a flag that changes something, the new value is asked for.

In scripts:
  - Several matching records are exit code 5: add <type> or <value>,
    or use --id.
  - A flag that changes something is required (exit code 2 without).`, "{first}", first)
}

// RecordDeleteHelp is the sections of a delete command about the records
// it deletes and when it asks.
func RecordDeleteHelp(first string) string {
	return strings.ReplaceAll(`What it deletes:
  - One matching record is deleted at once. The command that writes it
    again is printed.
  - Several matching records are listed and confirmed first; in scripts
    that needs --yes. Add <value> or use --id to delete only one.
  - A name with records of several types is not deleted as a whole:
    give <type>. In scripts a missing <type> is exit code 5, even with
    --yes.

On a terminal:
  Leave out <name>, or the {first} too, to tick the records to delete
  in a list. A name with records of several types lists them the same
  way.`, "{first}", first)
}

// RecordSetDeleteHelp is RecordDeleteHelp for a platform that keeps the
// records of a name and type as one record set (Route 53, Cloud DNS).
func RecordSetDeleteHelp(first string) string {
	return strings.ReplaceAll(`What it deletes:
  - A name with one record set needs no <type>.
  - A name with record sets of several types is not deleted as a whole:
    give <type>. In scripts a missing <type> is exit code 5, even with
    --yes.
  - The SOA and NS sets of the {first} apex are never meant by the name
    alone.

On a terminal:
  Leave out <name>, or the {first} too, to pick the record set from a
  list. A name with record sets of several types lists them the same
  way.`, "{first}", first)
}

// RecordChanges reports whether one of flags, the flags of an update
// command that change the record, was given. Without any the interactive
// flow goes on (the command asks for the new value, see AskNewRecordValue)
// and the non-interactive flow gets a usage error that names the flags.
func (rt *Runtime) RecordChanges(cmd *cobra.Command, flags ...string) (bool, error) {
	for _, f := range flags {
		if cmd.Flags().Changed(f) {
			return true, nil
		}
	}
	if !rt.Interactive() {
		return false, UsageErrf("nothing to change: pass --%s", strings.Join(flags, ", --"))
	}
	return false, nil
}

// AskNewRecordValue asks for the new value of cur, the record on platform
// p an update command was given no change for, checked as CheckRecordUpdate
// checks it; its value is the default, in the form the record check takes
// (platform.RecordAddValue: an MX priority and the SRV fields a platform
// keeps apart put back). The same value again, as dns ensure compares
// values (platform.RecordValueMatches), is "nothing to do" (exit code 0).
func (rt *Runtime) AskNewRecordValue(p platform.ID, cur platform.Record) (string, error) {
	def := platform.RecordAddValue(cur)
	// The record keeps its type: an MX record keeps its priority.
	value, err := rt.AskRecordValue(cur.Name, platform.RecordCheck{Platform: p, Type: cur.Type, New: !strings.EqualFold(cur.Type, "MX")}, def)
	if err != nil {
		return "", err
	}
	if value == def || platform.RecordValueMatches(cur, value) {
		return "", NothingToDof("%s %s keeps the value %s", cur.Name, cur.Type, def)
	}
	return value, nil
}

// helpWidth is the width of a line of help ("Writing help").
const helpWidth = 80

// HelpWrap joins words with spaces into lines of at most 80 columns, for
// a list in the help of a command: the first line follows first, the
// others indent.
func HelpWrap(first, indent string, words []string) string {
	var b strings.Builder
	b.WriteString(first)
	col := len(first) - strings.LastIndex(first, "\n") - 1
	for i, w := range words {
		switch {
		case i == 0:
		case col+1+len(w) > helpWidth:
			b.WriteString("\n" + indent)
			col = len(indent)
		default:
			b.WriteString(" ")
			col++
		}
		b.WriteString(w)
		col += len(w)
	}
	return b.String()
}

// helpExample is the example value of a record type as the help shows it:
// a long run of hex digits or of base64 is cut short, so that the line
// fits.
func helpExample(example string) string {
	words := strings.Fields(example)
	for i, w := range words {
		hex := strings.Trim(w, "0123456789abcdefABCDEF") == ""
		switch {
		case hex && len(w) >= 32:
			words[i] = fmt.Sprintf("<%d hex digits>", len(w))
		case len(w) > 28:
			words[i] = w[:12] + "..."
		}
	}
	return strings.Join(words, " ")
}

// helpValueForms are the record types whose value form `polyctl dns --help`
// shows: the ones written most often that take more than an address or a
// host name. docs/commands.md, "Record types", has every type.
var helpValueForms = []string{"MX", "TXT", "SRV", "CAA", "HTTPS"}

// RecordTypesHelp is the table of the record types each platform writes and
// of the value forms of the common ones, shown once, by `polyctl dns
// --help`. It is made from what polyctl knows (platform.RecordType) and
// what the providers say they write, so it cannot drift from the checks.
func RecordTypesHelp() string {
	var b strings.Builder
	b.WriteString("Record types each platform writes:\n")
	for _, p := range platform.Providers() {
		types := platform.WritableRecordTypes(p.ID())
		if len(types) == 0 {
			continue
		}
		b.WriteString(HelpWrap(fmt.Sprintf("  %-11s ", p.ID()), strings.Repeat(" ", 14), types) + "\n")
	}
	b.WriteString("\nValue forms of common types, each with an example:\n")
	for _, t := range helpValueForms {
		info, _ := platform.RecordType(t)
		form, example := info.Form, helpExample(info.Example)
		if t == "TXT" {
			// The quoted form of several strings is in docs/, and the
			// example of the checks is too long for the line.
			form, example = "<text>", `"v=spf1 -all"`
		}
		fmt.Fprintf(&b, "  %-6s %-39s %s\n", t, form, example)
	}
	b.WriteString("All types and value forms: docs/commands.md#record-types")
	return b.String()
}

// PlatformRecordTypesHelp is the lines a record command of platform id
// shows about the types it writes.
func PlatformRecordTypesHelp(id platform.ID) string {
	return HelpWrap("Record types: ", strings.Repeat(" ", 14), platform.WritableRecordTypes(id)) +
		"\nValue forms:  see \"polyctl dns --help\""
}
