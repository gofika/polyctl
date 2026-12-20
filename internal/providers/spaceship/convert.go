package spaceship

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

// ---- domains ----

// The providers of the nameservers of a domain: Spaceship's own, which take
// no hosts, or others.
const (
	nsBasic  = "basic"
	nsCustom = "custom"
)

// basicHosts are the nameservers of Spaceship itself. A domain that uses them
// may come back without its hosts.
var basicHosts = []string{"launch1.spaceship.net", "launch2.spaceship.net"}

// eppTransferLock is the EPP status of a domain locked against transfers.
const eppTransferLock = "clientTransferProhibited"

// The keys of Domain.Extra.
const (
	extraNSProvider = "nameserver_provider"
	extraStatuses   = "epp_statuses"
)

// domainFromAPI converts a Spaceship domain into the neutral representation.
func domainFromAPI(d apiDomain) platform.Domain {
	out := platform.Domain{
		Name:      platform.NormalizeDomain(d.Name),
		Status:    d.LifecycleStatus,
		ExpiresAt: d.ExpirationDate,
		AutoRenew: d.AutoRenew,
	}
	extra := map[string]any{}
	if ns := d.Nameservers; ns != nil {
		out.Nameservers = ns.hosts()
		if ns.Provider != "" {
			extra[extraNSProvider] = ns.Provider
		}
	}
	if d.EPPStatuses != nil {
		locked := slices.Contains(d.EPPStatuses, eppTransferLock)
		out.Locked = &locked
		if len(d.EPPStatuses) > 0 {
			extra[extraStatuses] = d.EPPStatuses
		}
	}
	if p := d.PrivacyProtection; p != nil && p.Level != "" {
		private := p.Level == "high"
		out.Privacy = &private
	}
	if d.RegistrationDate != "" {
		extra["created_at"] = d.RegistrationDate
	}
	if d.VerificationStatus != "" {
		extra["verification"] = d.VerificationStatus
	}
	if d.IsPremium {
		extra["premium"] = true
	}
	if d.UnicodeName != "" && d.UnicodeName != out.Name {
		extra["unicode_name"] = d.UnicodeName
	}
	var suspended []string
	for _, s := range d.Suspensions {
		suspended = append(suspended, s.ReasonCode)
	}
	if len(suspended) > 0 {
		extra["suspensions"] = suspended
	}
	if len(extra) > 0 {
		out.Extra = extra
	}
	return out
}

// hosts are the host names of the nameservers, those of Spaceship itself
// when the answer leaves them out.
func (ns apiNameservers) hosts() []string {
	out := make([]string, 0, len(ns.Hosts))
	for _, h := range ns.Hosts {
		out = append(out, platform.NormalizeDomain(h))
	}
	if len(out) == 0 && ns.Provider == nsBasic {
		return slices.Clone(basicHosts)
	}
	return out
}

// nameserversToAPI is ns as Spaceship takes it: its own nameservers are set
// by their name, without hosts.
func nameserversToAPI(ns []string) (apiNameservers, error) {
	if err := platform.CheckNameservers(platform.Spaceship, ns); err != nil {
		return apiNameservers{}, err
	}
	if platform.SameNS(platform.NormalizeNS(ns), platform.NormalizeNS(basicHosts)) {
		return apiNameservers{Provider: nsBasic}, nil
	}
	out := apiNameservers{Provider: nsCustom}
	for _, n := range ns {
		// The order given is kept.
		if n = platform.NormalizeDomain(n); n != "" && !slices.Contains(out.Hosts, n) {
			out.Hosts = append(out.Hosts, n)
		}
	}
	return out, nil
}

// asciiName is a domain name as the API takes it: lower case, an
// internationalized name in punycode. A name that is none is left to the API,
// which says so.
func asciiName(name string) string {
	name = platform.NormalizeDomain(name)
	if a, err := idna.Lookup.ToASCII(name); err == nil {
		return a
	}
	return name
}

// priceFromAPI is the price of the shortest period in years, or of the first
// period when none is in years; nil when there is no price.
func priceFromAPI(list []apiPeriodPrice) *Price {
	var best *apiPeriodPrice
	for i, p := range list {
		if best == nil || inYears(p) && (!inYears(*best) || p.Period.Value < best.Period.Value) {
			best = &list[i]
		}
	}
	if best == nil || best.Price.Final.Amount == "" {
		return nil
	}
	out := &Price{Price: best.Price.Final.Amount, Currency: best.Price.Final.Currency}
	if r := best.Price.Regular; r.Amount != "" && r.Amount != out.Price {
		out.RegularPrice = r.Amount
	}
	if p := best.Period; p != nil {
		switch p.Unit {
		case "y":
			out.Period = output.Count(p.Value, "year", "years")
		case "m":
			out.Period = output.Count(p.Value, "month", "months")
		default:
			out.Period = fmt.Sprintf("%d %s", p.Value, p.Unit)
		}
	}
	return out
}

func inYears(p apiPeriodPrice) bool { return p.Period != nil && p.Period.Unit == "y" }

// deadStatuses are the lifecycle statuses of a domain that is not registered
// yet, or that expired long enough ago for Spaceship to park it.
var deadStatuses = []string{"creating", "grace2", "redemption"}

// zoneFromDomain exposes a domain as a DNS zone: Spaceship keeps one zone
// per domain, and both go by the domain name. A domain whose nameservers are
// elsewhere, or that does not resolve any more, is an inactive zone.
func zoneFromDomain(d platform.Domain) platform.Zone {
	z := platform.Zone{ID: d.Name, Name: d.Name, Nameservers: d.Nameservers, Status: registrar.ZoneActive}
	if !hostedHere(d) || slices.Contains(deadStatuses, strings.ToLower(d.Status)) {
		z.Status = registrar.ZoneInactive
	}
	return z
}

// hostedHere reports whether Spaceship serves the DNS of d: it uses
// Spaceship's own nameservers, or one of its nameservers is one of them.
func hostedHere(d platform.Domain) bool {
	return d.Extra[extraNSProvider] == nsBasic || platform.OverlapNS(d.Nameservers, basicHosts)
}

// ---- records ----

// defaultTTL is the TTL of a record written without one: the longest
// Spaceship takes. Its API documents no default.
const defaultTTL = 3600

// customGroup is the group of the records of a zone that the API changes.
// The others belong to something set up at Spaceship, such as a URL
// redirect, and are only listed.
const customGroup = "custom"

// metaGroup is the key of Record.Meta that holds the group of a record of
// another group than customGroup.
const metaGroup = "group"

// apiRecord is a DNS record as Spaceship has it: its fields by the names the
// API gives them, as text. The first two labels of a name are fields too for
// some types (nameLabels); Name is the rest, relative to the zone.
type apiRecord struct {
	Type, Name string
	TTL        int
	// Group is read only.
	Group  string
	Fields map[string]string
}

// typeFields are the fields of a record of each type polyctl writes, in the
// order a record id has them.
var typeFields = map[string][]string{
	"A":     {"address"},
	"AAAA":  {"address"},
	"ALIAS": {"aliasName"},
	"CNAME": {"cname"},
	"NS":    {"nameserver"},
	"PTR":   {"pointer"},
	"MX":    {"exchange", "preference"},
	"TXT":   {"value"},
	"CAA":   {"flag", "tag", "value"},
	"SRV":   {"priority", "weight", "port", "target", "service", "protocol"},
	"TLSA":  {"usage", "selector", "matching", "associationData", "port", "protocol"},
	"HTTPS": {"svcPriority", "targetName", "svcParams", "port", "scheme"},
	"SVCB":  {"svcPriority", "targetName", "svcParams", "port", "scheme"},
}

// numberFields are the fields the API takes as numbers; the port of an SRV
// record is one too, where that of the other types is a label (_443).
var numberFields = map[string]bool{
	"flag": true, "preference": true, "priority": true, "weight": true,
	"usage": true, "selector": true, "matching": true, "svcPriority": true,
}

func isNumber(typ, field string) bool { return numberFields[field] || typ == "SRV" && field == "port" }

// nameLabels are the fields that hold the first two labels of the name of a
// record. An HTTPS or SVCB record may have none.
var nameLabels = map[string][2]string{
	"SRV":   {"service", "protocol"},
	"TLSA":  {"port", "protocol"},
	"HTTPS": {"port", "scheme"},
	"SVCB":  {"port", "scheme"},
}

// optionalLabels reports whether a record of type typ may lack the fields of
// nameLabels.
func optionalLabels(typ string) bool { return typ == "HTTPS" || typ == "SVCB" }

// managed reports whether the record belongs to something set up at
// Spaceship, so that the API does not change it.
func (r apiRecord) managed() bool { return r.Group != "" && r.Group != customGroup }

// MarshalJSON writes the record as the API takes it, without its group.
func (r apiRecord) MarshalJSON() ([]byte, error) {
	out := map[string]any{"type": r.Type, "name": r.Name}
	if r.TTL > 0 {
		out["ttl"] = r.TTL
	}
	for k, v := range r.Fields {
		if !isNumber(r.Type, k) {
			out[k] = v
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("the %s %q of a %s record is not a number", k, v, r.Type)
		}
		out[k] = n
	}
	return json.Marshal(out)
}

// UnmarshalJSON reads a record as the API gives it, of any type.
func (r *apiRecord) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	*r = apiRecord{Fields: map[string]string{}}
	for k, v := range raw {
		switch k {
		case "type":
			r.Type = strings.ToUpper(fieldText(v))
		case "name":
			r.Name = fieldText(v)
		case "ttl":
			r.TTL, _ = strconv.Atoi(fieldText(v))
		case "group":
			if g, ok := v.(map[string]any); ok {
				r.Group = fieldText(g["type"])
			}
		default:
			if v != nil {
				r.Fields[k] = fieldText(v)
			}
		}
	}
	if r.Name == "" {
		r.Name = "@"
	}
	// A port comes back as a number or as text, whatever the type.
	if p, ok := r.Fields["port"]; ok {
		p = strings.TrimPrefix(p, "_")
		if r.Type != "SRV" && p != "*" && p != "" {
			p = "_" + p
		}
		r.Fields["port"] = p
	}
	return nil
}

// fieldText is a JSON value as text.
func fieldText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// recordFromAPI converts a record of zone into the neutral form: Name
// becomes the FQDN, with the labels Spaceship keeps apart, and the fields of
// the type one value.
func recordFromAPI(zone string, r apiRecord) platform.Record {
	zone = platform.NormalizeDomain(zone)
	out := platform.Record{
		ID:     recordID(zone, r),
		ZoneID: zone,
		Name:   recordName(zone, r),
		Type:   r.Type,
		Value:  recordValue(r),
		TTL:    r.TTL,
	}
	if r.Type == "MX" {
		if n, err := strconv.Atoi(r.Fields["preference"]); err == nil {
			out.Priority = &n
		}
	}
	if r.managed() {
		out.Meta = map[string]any{metaGroup: r.Group}
	}
	return out
}

// recordName is the FQDN of r in zone.
func recordName(zone string, r apiRecord) string {
	var labels []string
	for _, k := range nameLabels[r.Type] {
		if l := r.Fields[k]; l != "" {
			labels = append(labels, l)
		}
	}
	if r.Name != "@" {
		labels = append(labels, r.Name)
	}
	return platform.FQDN(strings.Join(labels, "."), zone)
}

// recordValue is the value of r as platform.CheckRecord takes it.
func recordValue(r apiRecord) string {
	host := func(k string) string {
		if h := r.Fields[k]; h != "." {
			return strings.TrimSuffix(h, ".")
		}
		return "."
	}
	switch f := r.Fields; r.Type {
	case "ALIAS", "CNAME", "NS", "PTR", "MX":
		return host(typeFields[r.Type][0])
	case "TXT":
		return platform.TXTValue(f["value"])
	case "CAA":
		return fmt.Sprintf("%s %s %s", f["flag"], f["tag"], strconv.Quote(f["value"]))
	case "SRV":
		return fmt.Sprintf("%s %s %s %s", f["priority"], f["weight"], f["port"], host("target"))
	case "TLSA":
		return fmt.Sprintf("%s %s %s %s", f["usage"], f["selector"], f["matching"], f["associationData"])
	case "HTTPS", "SVCB":
		return strings.TrimSpace(fmt.Sprintf("%s %s %s", f["svcPriority"], host("targetName"), f["svcParams"]))
	}
	if len(r.Fields) == 1 {
		for _, v := range r.Fields {
			return v
		}
	}
	return strings.Join(otherFields(r), " ")
}

// otherFields are the fields of a record of a type polyctl does not write,
// as key=value.
func otherFields(r apiRecord) []string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(r.Fields)) {
		out = append(out, k+"="+r.Fields[k])
	}
	return out
}

// recordToAPI converts a record of zone into the form the API takes, once it
// is checked. Its TTL is the one given: 0 is left to the caller.
func recordToAPI(zone string, r platform.Record) (apiRecord, error) {
	zone = platform.NormalizeDomain(zone)
	v, err := platform.CheckRecord(platform.RecordCheck{Platform: platform.Spaceship, Type: r.Type, Value: r.Value, Priority: r.Priority})
	if err != nil {
		return apiRecord{}, err
	}
	if err := platform.CheckTTL(platform.Spaceship, r.TTL); err != nil {
		return apiRecord{}, err
	}
	name := platform.FQDN(r.Name, zone)
	if err := platform.CheckRecordName(platform.Spaceship, zone, name, v.Type); err != nil {
		return apiRecord{}, err
	}
	out := apiRecord{Type: v.Type, Name: platform.RelativeName(name, zone), TTL: r.TTL, Fields: map[string]string{}}
	values, err := platform.RecordFields(v.Type, v.Value)
	if err != nil {
		return apiRecord{}, err
	}
	switch v.Type {
	case "MX":
		n := 0
		if v.Priority != nil {
			n = *v.Priority
		}
		values = append(values, strconv.Itoa(n))
	case "HTTPS", "SVCB":
		// The parameters are one field, in the form a zone file has them,
		// which the API wants even when there are none.
		f := append(strings.SplitN(v.Value, " ", 3), "")
		values = f[:3]
	}
	for i, val := range values {
		out.Fields[typeFields[v.Type][i]] = val
	}
	if l, rest, ok := splitLabels(v.Type, out.Name); ok {
		for i, k := range nameLabels[v.Type] {
			out.Fields[k] = l[i]
		}
		out.Name = rest
	}
	return out, nil
}

// splitLabels takes the two labels Spaceship keeps apart off the name of a
// record, relative to its zone. ok is false for a type without such fields,
// and for an HTTPS or SVCB record whose name has no port and scheme in front
// (_8443._https.www), which is its name as a whole.
func splitLabels(typ, name string) (labels [2]string, rest string, ok bool) {
	if _, has := nameLabels[typ]; !has {
		return labels, "", false
	}
	l := strings.SplitN(name, ".", 3)
	if len(l) < 2 {
		return labels, "", false
	}
	if optionalLabels(typ) && (!platform.IsPortLabel(l[0]) || !isScheme(typ, l[1])) {
		return labels, "", false
	}
	rest = "@"
	if len(l) == 3 {
		rest = l[2]
	}
	return [2]string{l[0], l[1]}, rest, true
}

// isScheme reports whether s is the scheme label of the name of an HTTPS or
// SVCB record.
func isScheme(typ, s string) bool {
	if typ == "HTTPS" {
		return s == "_https"
	}
	return len(s) > 1 && s[0] == '_'
}
