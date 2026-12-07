package platform

import (
	"context"
	"net/netip"
	"os"
	"os/user"
	"sort"
	"strings"
)

// ManagedName is the name of a group or firewall rule polyctl creates by
// itself, without the user naming it: polyctl-{scope}-{role}. The name is
// fixed, so polyctl finds the one it created before by name (and its
// managed tag where the platform has tags) and never creates a second one.
func ManagedName(scope, role string) string { return "polyctl-" + scope + "-" + role }

// BastionRole is a login port polyctl opens to the operator's public
// address on the instances it creates: SSH on Linux, RDP on Windows.
type BastionRole struct {
	// Role is the last part of the group name ("ssh", "rdp").
	Role string
	// Port is the TCP port.
	Port int
}

// The bastion roles.
var (
	BastionSSH = BastionRole{Role: "ssh", Port: 22}
	BastionRDP = BastionRole{Role: "rdp", Port: 3389}
)

// BastionRoleFor is the role of an instance: RDP on Windows, SSH on Linux.
func BastionRoleFor(windows bool) BastionRole {
	if windows {
		return BastionRDP
	}
	return BastionSSH
}

// Name is the name of the role's group or firewall rule
// (polyctl-bastion-ssh, polyctl-bastion-rdp).
func (r BastionRole) Name() string { return ManagedName("bastion", r.Role) }

// Rule is the ingress rule that lets source reach the role's port.
func (r BastionRole) Rule(source string) (IngressRule, error) {
	src, kind, err := ParseRuleSource(source)
	if err != nil {
		return IngressRule{}, err
	}
	return IngressRule{Protocol: "tcp", FromPort: r.Port, ToPort: r.Port, Source: src, SourceKind: kind}, nil
}

// AccessEntry is one source of a bastion group and the machine it belongs
// to.
type AccessEntry struct {
	// Source is a masked CIDR: /32 for IPv4, /128 for IPv6.
	Source string `json:"source" yaml:"source"`
	// Owner is "<user>@<hostname>" of the machine, "" when nothing names
	// one (an entry somebody added by hand).
	Owner string `json:"owner" yaml:"owner"`
}

// String renders the entry as a change report shows it:
// "203.0.113.7/32 (akira@host)".
func (e AccessEntry) String() string {
	if e.Owner == "" {
		return e.Source
	}
	return e.Source + " (" + e.Owner + ")"
}

// AccessSource is the machine that runs polyctl and the public addresses
// its traffic leaves from.
type AccessSource struct {
	// Owner names the machine: the stored SourceIdentity() of its first
	// run (app.Runtime.AccessOwner).
	Owner string
	// Sources are masked CIDRs, IPv4 first.
	Sources []string
}

// Entries are the entries the source wants in a bastion group.
func (s AccessSource) Entries() []AccessEntry {
	out := make([]AccessEntry, 0, len(s.Sources))
	for _, src := range s.Sources {
		out = append(out, AccessEntry{Source: src, Owner: s.Owner})
	}
	return out
}

// WithoutIPv6 is the source without its IPv6 addresses.
func (s AccessSource) WithoutIPv6() AccessSource {
	out := AccessSource{Owner: s.Owner}
	for _, src := range s.Sources {
		if isIPv4CIDR(src) {
			out.Sources = append(out.Sources, src)
		}
	}
	return out
}

// NewAccessSource builds the source of owner from addresses: each becomes
// a /32 or /128, IPv4 first, repeated ones dropped.
func NewAccessSource(owner string, addrs []netip.Addr) AccessSource {
	s := AccessSource{Owner: owner}
	seen := map[string]bool{}
	sorted := append([]netip.Addr(nil), addrs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Is4() && !sorted[j].Is4() })
	for _, a := range sorted {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap().WithZone("")
		p := netip.PrefixFrom(a, a.BitLen()).String()
		if !seen[p] {
			seen[p] = true
			s.Sources = append(s.Sources, p)
		}
	}
	return s
}

// IPDetector finds the public addresses of this machine.
type IPDetector interface {
	// PublicAddrs returns the public IPv4 address this machine's traffic
	// leaves from and, when there is one, its IPv6 egress address. An
	// error means no address is known.
	PublicAddrs(ctx context.Context) ([]netip.Addr, error)
}

// SourceIdentity names this machine in the entries it owns:
// "<user>@<hostname>", the hostname without its domain. Characters other
// than letters, digits, '.', '_' and '-' become '-', so the identity fits
// the rule descriptions of every platform.
func SourceIdentity() string {
	name := ""
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if name == "" {
		name = os.Getenv("USER")
	}
	if name == "" {
		name = os.Getenv("USERNAME")
	}
	host, _ := os.Hostname()
	return MakeIdentity(name, host)
}

// MakeIdentity is SourceIdentity for a user and a hostname: a Windows
// domain ("CORP\akira") and the domain of the hostname are left out.
func MakeIdentity(userName, host string) string {
	if i := strings.LastIndexAny(userName, `\/`); i >= 0 {
		userName = userName[i+1:]
	}
	if h, _, ok := strings.Cut(host, "."); ok {
		host = h
	}
	return identityPart(userName, "user") + "@" + identityPart(host, "host")
}

func identityPart(s, fallback string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// AccessOwner returns the owner a rule description names: the description
// itself when it is "<user>@<hostname>", "" otherwise.
func AccessOwner(description string) string {
	d := strings.TrimSpace(description)
	u, h, ok := strings.Cut(d, "@")
	if !ok || u == "" || h == "" || strings.ContainsAny(d, " \t") || strings.Count(d, "@") != 1 {
		return ""
	}
	return d
}

// AccessDiff is what bringing one source into a bastion group changes.
type AccessDiff struct {
	// Add are the source's entries to add.
	Add []AccessEntry
	// Remove are the source's former entries: its earlier address of a
	// family it now has another one of.
	Remove []AccessEntry
	// Keep are the source's entries that are present already.
	Keep []AccessEntry
	// Covered are the wanted entries whose address another owner's entry
	// already holds (two machines behind one NAT): nothing is added, as
	// platforms refuse a second rule of the same source.
	Covered []AccessEntry
}

// Changes reports whether the diff writes anything.
func (d AccessDiff) Changes() bool { return len(d.Add) > 0 || len(d.Remove) > 0 }

// DiffAccess compares the entries of a bastion group with the ones src
// wants. Each machine owns one entry per address family: an entry of
// src.Owner whose family src has another address of is replaced, the
// entries of other machines are kept, and so are the owner's entries of a
// family src has no address of (an IPv6 address that was not detected
// this time).
func DiffAccess(have []AccessEntry, src AccessSource) AccessDiff {
	var d AccessDiff
	bySource := map[string]AccessEntry{}
	for _, e := range have {
		if _, dup := bySource[e.Source]; !dup || e.Owner == src.Owner {
			bySource[e.Source] = e
		}
	}
	want := map[string]bool{}
	families := map[bool]bool{}
	for _, s := range src.Sources {
		want[s] = true
		families[isIPv4CIDR(s)] = true
		e, ok := bySource[s]
		switch {
		case !ok:
			d.Add = append(d.Add, AccessEntry{Source: s, Owner: src.Owner})
		case e.Owner == src.Owner:
			d.Keep = append(d.Keep, e)
		default:
			d.Covered = append(d.Covered, e)
		}
	}
	for _, e := range have {
		if e.Owner == src.Owner && !want[e.Source] && families[isIPv4CIDR(e.Source)] {
			d.Remove = append(d.Remove, e)
		}
	}
	return d
}

// Apply returns the entries of the group once the diff is written: have
// without Remove, with Add. Platforms that store a group as one list
// (a GCP firewall rule) write it whole.
func (d AccessDiff) Apply(have []AccessEntry) []AccessEntry {
	drop := map[AccessEntry]bool{}
	for _, e := range d.Remove {
		drop[e] = true
	}
	var out []AccessEntry
	for _, e := range have {
		if !drop[e] {
			out = append(out, e)
		}
	}
	return append(out, d.Add...)
}

func isIPv4CIDR(s string) bool {
	p, err := netip.ParsePrefix(s)
	return err == nil && p.Addr().Is4()
}

// RuleAllows reports whether an ingress rule lets TCP traffic from addr
// reach port: a tcp rule (or one of every protocol) whose ports hold port
// and whose CIDR holds addr. Rules whose source is a group or a prefix
// list allow nothing here: their addresses are not known.
func RuleAllows(r SecurityGroupRule, port int, addr netip.Addr) bool {
	switch strings.ToLower(r.Protocol) {
	case "tcp", "6", "all", "-1":
	default:
		return false
	}
	if r.FromPort >= 0 && (port < r.FromPort || port > r.ToPort) {
		return false
	}
	p, err := netip.ParsePrefix(r.Source)
	if err != nil {
		return false
	}
	return p.Contains(addr.Unmap())
}

// AllowedBy returns the name of the first group whose rules let source (a
// /32 or /128) reach port, "" when none does.
func AllowedBy(groups []SecurityGroup, port int, source string) string {
	p, err := netip.ParsePrefix(source)
	if err != nil {
		return ""
	}
	for _, g := range groups {
		for _, r := range g.Ingress {
			if RuleAllows(r, port, p.Addr()) {
				if g.Name != "" {
					return g.Name
				}
				return g.ID
			}
		}
	}
	return ""
}

// accessMapPrefix starts the description of a firewall rule that holds
// the owners of its sources.
const accessMapPrefix = "polyctl access:"

// FormatAccessMap renders the owners of the entries of a group that keeps
// its sources as one list (a GCP firewall rule), for its description:
// "polyctl access: akira@host=203.0.113.7/32 bob@pc=198.51.100.2/32".
// Entries without an owner are left out.
func FormatAccessMap(entries []AccessEntry) string {
	parts := []string{accessMapPrefix}
	for _, e := range entries {
		if e.Owner != "" {
			parts = append(parts, e.Owner+"="+e.Source)
		}
	}
	return strings.Join(parts, " ")
}

// ParseAccessMap reads a description FormatAccessMap wrote: the owner of
// each source. Any other description maps nothing.
func ParseAccessMap(description string) map[string]string {
	out := map[string]string{}
	rest, ok := strings.CutPrefix(strings.TrimSpace(description), accessMapPrefix)
	if !ok {
		return out
	}
	for _, f := range strings.Fields(rest) {
		owner, src, ok := strings.Cut(f, "=")
		if !ok || AccessOwner(owner) == "" {
			continue
		}
		if p, err := netip.ParsePrefix(src); err == nil {
			out[p.Masked().String()] = owner
		}
	}
	return out
}

// AccessEntriesOf pairs the sources of a list-shaped group with their
// owners from its description.
func AccessEntriesOf(sources []string, description string) []AccessEntry {
	owners := ParseAccessMap(description)
	out := make([]AccessEntry, 0, len(sources))
	for _, s := range sources {
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.Masked().String()
		}
		out = append(out, AccessEntry{Source: s, Owner: owners[s]})
	}
	return out
}

// IsAccessMap reports whether a description is one FormatAccessMap wrote:
// on a platform without tags (a GCP firewall rule) it marks the group as
// polyctl's.
func IsAccessMap(description string) bool {
	return strings.HasPrefix(strings.TrimSpace(description), accessMapPrefix)
}

// FormatAccessMapWithin is FormatAccessMap bounded to limit bytes: while
// the description is too long, the owner of the earliest entry is left out
// of it. That entry's source stays in the group, owned by no machine, so
// it is never replaced and never removed.
func FormatAccessMapWithin(entries []AccessEntry, limit int) string {
	out := FormatAccessMap(entries)
	if len(out) <= limit {
		return out
	}
	trimmed := append([]AccessEntry(nil), entries...)
	for i := range trimmed {
		if trimmed[i].Owner == "" {
			continue
		}
		trimmed[i].Owner = ""
		if out = FormatAccessMap(trimmed); len(out) <= limit {
			break
		}
	}
	return out
}
