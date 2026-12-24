package app

import (
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// RestoreCommand is the command that writes r, a record of zone, again:
// `polyctl dns add` with its value, TTL and proxy setting, routed to the
// account at it was deleted from.
func RestoreCommand(at platform.Target, zone string, r platform.Record) string {
	args := []string{"polyctl", "dns", "add", zone, platform.InputName(zone, r.Name), strings.ToUpper(r.Type)}
	value := platform.RecordAddValue(r)
	var flags []string
	if r.TTL > 1 || (r.TTL == 1 && at.Platform != platform.Cloudflare) {
		flags = append(flags, "--ttl", strconv.Itoa(r.TTL))
	}
	if r.Proxied != nil && *r.Proxied {
		flags = append(flags, "--proxied")
	}
	flags = append(flags, "--platform", string(at.Platform), "--profile", at.Profile)
	if strings.HasPrefix(value, "-") {
		// Read as a flag otherwise.
		args = append(append(args, flags...), "--", value)
	} else {
		args = append(append(args, value), flags...)
	}
	return shellquote.Join(args...)
}

// NoteRestore prints the commands that write recs, the records of zone a
// command has deleted, again: a deletion that turns out to be a mistake is
// taken back without having to know what the record said. A record dns add
// cannot write (platform.RestoreValue) is left out.
func (rt *Runtime) NoteRestore(at platform.Target, zone string, recs []platform.Record) {
	var cmds []string
	for _, r := range recs {
		if _, err := platform.RestoreValue(at.Platform, r); err == nil {
			cmds = append(cmds, RestoreCommand(at, zone, r))
		}
	}
	switch len(cmds) {
	case 0:
	case 1:
		rt.Infof("to write it again: %s", cmds[0])
	default:
		rt.Infof("to write them again:")
		for _, c := range cmds {
			rt.Infof("  %s", c)
		}
	}
}
