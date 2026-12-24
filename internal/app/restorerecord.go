package app

import (
	"slices"
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/shellquote"
)

// RestoreCommand is the command that writes r, a record of zone, again:
// `polyctl dns add` with its value, TTL and proxy setting, routed to the
// account at it was deleted from.
func RestoreCommand(at platform.Target, zone string, r platform.Record) string {
	var flags []string
	if r.TTL > 1 || (r.TTL == 1 && at.Platform != platform.Cloudflare) {
		flags = append(flags, "--ttl", strconv.Itoa(r.TTL))
	}
	if r.Proxied != nil && *r.Proxied {
		flags = append(flags, "--proxied")
	}
	return recordCommand("add", at, zone, r, flags)
}

// revertCommand is the command that turns now, a record of zone that `dns
// ensure` has updated, back into what it was: `polyctl dns ensure` with the
// value, and the TTL and proxy setting where they changed (dns ensure keeps
// what it is not given).
func revertCommand(at platform.Target, zone string, was, now platform.Record) string {
	var flags []string
	if ttl := platform.TTLLabel(at.Platform, was); was.TTL > 0 && ttl != platform.TTLLabel(at.Platform, now) {
		flags = append(flags, "--ttl", ttl)
	}
	on := func(r platform.Record) bool { return r.Proxied != nil && *r.Proxied }
	switch {
	case on(was) && !on(now):
		flags = append(flags, "--proxied")
	case !on(was) && on(now):
		flags = append(flags, "--proxied=false")
	}
	return recordCommand("ensure", at, zone, was, flags)
}

// recordCommand is `polyctl dns <verb>` for the value of r, with flags,
// routed to the account at.
func recordCommand(verb string, at platform.Target, zone string, r platform.Record, flags []string) string {
	args := []string{"polyctl", "dns", verb, zone, platform.InputName(zone, r.Name), strings.ToUpper(r.Type)}
	value := platform.RecordAddValue(r)
	flags = append(flags, "--platform", string(at.Platform), "--profile", at.Profile)
	if strings.HasPrefix(value, "-") {
		// Read as a flag otherwise.
		args = append(append(args, flags...), "--", value)
	} else {
		args = append(append(args, value), flags...)
	}
	return shellquote.Join(args...)
}

// restoreMost is how many commands NoteRestore prints.
const restoreMost = 50

// NoteRestore prints the commands that write recs, the records of zone a
// command has deleted, again: a deletion that turns out to be a mistake is
// taken back without having to know what the record said. A record dns add
// cannot write (platform.RestoreValue) is left out, and of many only the
// first ones are printed: the report of the command has the others.
func (rt *Runtime) NoteRestore(at platform.Target, zone string, recs []platform.Record) {
	var cmds []string
	for _, r := range recs {
		if _, err := platform.RestoreValue(at.Platform, r); err == nil {
			cmds = append(cmds, RestoreCommand(at, zone, r))
		}
	}
	more := len(cmds) - restoreMost
	rt.noteCommands("to write it again", "to write them again", cmds[:min(len(cmds), restoreMost)])
	if more > 0 {
		rt.Infof("  and %d more, whose values are in the report above", more)
	}
}

// UpdatedRecord is a record a command has updated: what it was, and what it
// is now.
type UpdatedRecord struct{ Was, Now platform.Record }

// NoteRevert prints the commands that turn updated, records of zone that
// are each the only one of their name and type, back into what they were,
// as NoteRestore does for deleted ones.
func (rt *Runtime) NoteRevert(at platform.Target, zone string, updated []UpdatedRecord) {
	var cmds []string
	for _, u := range updated {
		if _, err := platform.RestoreValue(at.Platform, u.Was); err == nil {
			cmds = append(cmds, revertCommand(at, zone, u.Was, u.Now))
		}
	}
	rt.noteCommands("to go back", "to go back", cmds)
}

// noteCommands prints one command after the words one, several below the
// words many, and none at all without a command.
func (rt *Runtime) noteCommands(one, many string, cmds []string) {
	switch len(cmds) {
	case 0:
	case 1:
		rt.Infof("%s: %s", one, cmds[0])
	default:
		rt.Infof("%s:", many)
		for _, c := range cmds {
			rt.Infof("  %s", c)
		}
	}
}

// ReplacedSet is the record set an upsert replaces.
type ReplacedSet struct {
	// Args are the words of the upsert in front of the values: "aws",
	// "route53", "record", "upsert", the zone, the name and the type.
	Args []string
	// Flags come behind the values, such as "--set-identifier", "us".
	Flags []string
	// Was are the records of the set before, one per value; none when the
	// upsert creates it.
	Was []platform.Record
}

// values are the values of recs in the form an upsert takes them.
func (s ReplacedSet) values(recs []platform.Record) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = platform.RecordAddValue(r)
	}
	return out
}

// Detail says in a dry run what the set becomes, and what it is.
func (s ReplacedSet) Detail(values []string) string {
	to := "set to " + strings.Join(values, ",")
	if len(s.Was) == 0 {
		return to
	}
	return to + "; now " + strings.Join(s.values(s.Was), ",")
}

// NoteSetBack prints the command that gives the set the values and the TTL
// it had, when now, its records after the upsert, differ from them.
func (rt *Runtime) NoteSetBack(at platform.Target, s ReplacedSet, now []platform.Record) {
	if len(s.Was) == 0 {
		return
	}
	was, is := s.values(s.Was), s.values(now)
	slices.Sort(is)
	if sorted := slices.Sorted(slices.Values(was)); slices.Equal(sorted, is) && (len(now) == 0 || now[0].TTL == s.Was[0].TTL) {
		return
	}
	for _, r := range s.Was {
		// An upsert writes one TTL for the whole set.
		if _, err := platform.RestoreValue(at.Platform, r); err != nil || r.TTL != s.Was[0].TTL {
			return
		}
	}
	flags := slices.Clone(s.Flags)
	if ttl := s.Was[0].TTL; ttl > 0 {
		flags = append(flags, "--ttl", strconv.Itoa(ttl))
	}
	flags = append(flags, "--profile", at.Profile)
	args := append([]string{"polyctl"}, s.Args...)
	if slices.ContainsFunc(was, func(v string) bool { return strings.HasPrefix(v, "-") }) {
		// Read as a flag otherwise.
		args = append(append(append(args, flags...), "--"), was...)
	} else {
		args = append(append(args, was...), flags...)
	}
	rt.noteCommands("to go back", "", []string{shellquote.Join(args...)})
}
