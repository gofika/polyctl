package app

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// RecordListName lets a command that lists the records of a zone take the
// name after the zone, as the commands that add and delete records do:
// `dns list example.com www` is `dns list example.com --name www`. cmd is
// the finished command, name what its --name sets.
func RecordListName(cmd *cobra.Command, name *string) *cobra.Command {
	cmd.Use += " [<name>]"
	args, run := cmd.Args, cmd.RunE
	cmd.Args = func(cmd *cobra.Command, given []string) error {
		if len(given) > 2 {
			return cobra.RangeArgs(1, 2)(cmd, given)
		}
		if len(given) == 2 && cmd.Flags().Changed("name") {
			return UsageErrf("give the name once: %q, or --name %q", given[1], *name)
		}
		return args(cmd, given[:min(len(given), 1)])
	}
	cmd.RunE = func(cmd *cobra.Command, given []string) error {
		if len(given) == 2 {
			*name = given[1]
			given = given[:1]
		}
		return run(cmd, given)
	}
	return cmd
}

// FilterRecords is what a list of the records of zone shows for a <name> and
// a --type, either of which may be empty. The name is read as the commands
// that write records read it: a name outside the zone is a usage error.
func FilterRecords(recs []platform.Record, zone, name, typ string) ([]platform.Record, error) {
	if name != "" {
		fqdn, err := platform.ZoneName(zone, name)
		if err != nil {
			return nil, UsageErrf("%v", err)
		}
		return MatchRecords(recs, fqdn, typ, ""), nil
	}
	if typ != "" {
		recs = slices.DeleteFunc(recs, func(r platform.Record) bool { return !strings.EqualFold(r.Type, typ) })
	}
	return recs, nil
}

// Searched says in a table of what FilterRecords left what was looked for,
// when that is nothing: "no TXT records of www.example.com". The zone may
// well have other records.
func Searched(g output.Grid, zone, name, typ string) output.Grid {
	what := "no records"
	if typ != "" {
		what = "no " + strings.ToUpper(typ) + " records"
	}
	if fqdn, err := platform.ZoneName(zone, name); name != "" && err == nil {
		what += " of " + fqdn
	}
	if name != "" || typ != "" {
		g.Empty = what
	}
	return g
}
