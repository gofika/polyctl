package spaceship

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

// client is an authenticated Spaceship session. It implements
// platform.Client, platform.DNSService and platform.RegistrarService.
type client struct {
	api  *api
	cred credentials
	// written holds the domain settings this run wrote, by account.
	written *settings
	account string
}

var (
	_ platform.Client              = (*client)(nil)
	_ platform.DNSService          = (*client)(nil)
	_ platform.RegistrarService    = (*client)(nil)
	_ platform.RecordIDMatcher     = (*client)(nil)
	_ platform.SystemRecordMatcher = (*client)(nil)
	_ registrar.Client             = (*client)(nil)
)

// Verify checks the credentials by asking for one domain: the API does not
// say whose key it is.
func (c *client) Verify(ctx context.Context) (*platform.Identity, error) {
	first, total, err := c.api.domainsPage(ctx, 1, 0)
	if err != nil {
		return nil, err
	}
	id := &platform.Identity{Account: c.cred.label(), Extra: map[string]string{"domains": strconv.Itoa(total)}}
	if len(first) > 0 {
		id.Extra["first_domain"] = platform.NormalizeDomain(first[0].Name)
	}
	return id, nil
}

// Sync fetches all resources of a type. Spaceship answers hundreds of
// requests for records in a row, and httpx waits when it has had enough.
func (c *client) Sync(ctx context.Context, rt platform.ResourceType) ([]platform.Resource, error) {
	return registrar.Sync(ctx, c, rt, 0)
}

// ---- RegistrarService ----

// ListDomains returns every domain of the account, whatever its status.
func (c *client) ListDomains(ctx context.Context) ([]platform.Domain, error) {
	raw, err := c.api.listDomains(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Domain, 0, len(raw))
	for _, d := range raw {
		c.written.over(c.account, &d)
		out = append(out, domainFromAPI(d))
	}
	return out, nil
}

// GetDomain returns the registrar view of one domain.
func (c *client) GetDomain(ctx context.Context, name string) (*platform.Domain, error) {
	raw, err := c.api.getDomain(ctx, platform.NormalizeDomain(name))
	if err != nil {
		return nil, err
	}
	c.written.over(c.account, raw)
	d := domainFromAPI(*raw)
	return &d, nil
}

// SetNameservers replaces the nameservers of a domain.
func (c *client) SetNameservers(ctx context.Context, name string, ns []string) error {
	want, err := nameserversToAPI(ns)
	if err != nil {
		return err
	}
	return c.set(ctx, name,
		func(domain string) error { return c.api.setNameservers(ctx, domain, want) },
		func(d *platform.Domain) bool {
			return platform.SameNS(platform.NormalizeNS(d.Nameservers), platform.NormalizeNS(want.hosts()))
		},
		func(s *setting) { s.nameservers = &want })
}

// SetLocked enables or disables the transfer lock.
func (c *client) SetLocked(ctx context.Context, name string, locked bool) error {
	return c.set(ctx, name,
		func(domain string) error { return c.api.setLocked(ctx, domain, locked) },
		func(d *platform.Domain) bool { return d.Locked != nil && *d.Locked == locked },
		func(s *setting) { s.locked = &locked })
}

// SetAutoRenew enables or disables automatic renewal.
func (c *client) SetAutoRenew(ctx context.Context, name string, on bool) error {
	return c.set(ctx, name,
		func(domain string) error { return c.api.setAutoRenew(ctx, domain, on) },
		func(d *platform.Domain) bool { return d.AutoRenew != nil && *d.AutoRenew == on },
		func(s *setting) { s.autoRenew = &on })
}

// set writes a setting of a domain and remembers it (settings). Spaceship
// may refuse a setting the domain has already: after a refusal the domain is
// read, and one that has the setting is as it should be.
func (c *client) set(ctx context.Context, name string, write func(domain string) error, is func(*platform.Domain) bool, note func(*setting)) error {
	name = platform.NormalizeDomain(name)
	if err := write(name); err != nil {
		if !hasStatus(err, http.StatusBadRequest, http.StatusConflict, http.StatusUnprocessableEntity) {
			return err
		}
		if d, derr := c.GetDomain(ctx, name); derr != nil || !is(d) {
			return err
		}
	}
	c.written.note(c.account, name, note)
	return nil
}

// Availability is the answer about one name of a check: whether it can be
// registered and, when it can, what that and a renewal cost.
type Availability struct {
	Domain    string `json:"domain" yaml:"domain"`
	Available bool   `json:"available" yaml:"available"`
	// Result is Spaceship's own word: available, taken, invalidDomainName,
	// tldNotSupported or unexpectedError.
	Result   string `json:"result" yaml:"result"`
	Premium  bool   `json:"premium" yaml:"premium"`
	Register *Price `json:"register,omitempty" yaml:"register,omitempty"`
	Renew    *Price `json:"renew,omitempty" yaml:"renew,omitempty"`
}

// Price is what an operation on a domain name costs. The amounts are decimal
// numbers as Spaceship writes them.
type Price struct {
	Price string `json:"price" yaml:"price"`
	// RegularPrice is the price without the promotion, when there is one.
	RegularPrice string `json:"regular_price,omitempty" yaml:"regular_price,omitempty"`
	Currency     string `json:"currency" yaml:"currency"`
	// Period is what the price is for: "1 year".
	Period string `json:"period,omitempty" yaml:"period,omitempty"`
}

// The result of a name that can be registered, and of one Spaceship could
// not look up.
const (
	resultAvailable = "available"
	resultUnknown   = "unexpectedError"
)

// CheckAvailable asks whether names can be registered and what they cost, in
// the order given. The answer without the prices is returned when only these
// cannot be had; warn is told why.
func (c *client) CheckAvailable(ctx context.Context, names []string, warn func(format string, args ...any)) ([]Availability, error) {
	var ascii []string
	for _, n := range names {
		if n = asciiName(n); n != "" && !slices.Contains(ascii, n) {
			ascii = append(ascii, n)
		}
	}
	var out []Availability
	for batch := range slices.Chunk(ascii, checkBatch) {
		answers, err := c.api.available(ctx, batch)
		if err != nil {
			return nil, err
		}
		result := map[string]string{}
		for _, a := range answers {
			result[platform.NormalizeDomain(a.Domain)] = a.Result
		}
		var free []string
		for _, n := range batch {
			if result[n] == resultAvailable {
				free = append(free, n)
			}
		}
		prices := map[string]apiPricing{}
		if len(free) > 0 {
			list, err := c.api.pricing(ctx, free)
			if err != nil {
				warn("warning: the prices are not known: %v", err)
			}
			for _, p := range list {
				prices[platform.NormalizeDomain(p.Domain)] = p
			}
		}
		for _, n := range batch {
			a := Availability{Domain: n, Result: result[n], Available: result[n] == resultAvailable}
			if a.Result == "" {
				a.Result = resultUnknown
			}
			p := prices[n]
			a.Premium = p.PriceClass == "premium"
			a.Register, a.Renew = priceFromAPI(p.Prices["register"]), priceFromAPI(p.Prices["renew"])
			out = append(out, a)
		}
	}
	return out, nil
}

// ---- DNSService ----

// ListZones exposes every domain as a zone (Zone.ID == Zone.Name == domain).
// Domains whose DNS Spaceship does not serve are returned with Status
// "inactive"; Sync leaves them out of the inventory.
func (c *client) ListZones(ctx context.Context) ([]platform.Zone, error) {
	domains, err := c.ListDomains(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Zone, 0, len(domains))
	for _, d := range domains {
		out = append(out, zoneFromDomain(d))
	}
	return out, nil
}

// ListRecords returns the records of a zone with FQDN names.
func (c *client) ListRecords(ctx context.Context, zoneID string) ([]platform.Record, error) {
	zone := platform.NormalizeDomain(zoneID)
	raw, err := c.api.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Record, 0, len(raw))
	for _, r := range raw {
		out = append(out, recordFromAPI(zone, r))
	}
	return out, nil
}

// CreateRecord adds a record. Spaceship takes a record that is there already
// as a change of its TTL, so the zone is read first and such a record
// refused.
func (c *client) CreateRecord(ctx context.Context, zoneID string, r platform.Record) (*platform.Record, error) {
	zone := platform.NormalizeDomain(zoneID)
	ar, err := recordToAPI(zone, r)
	if err != nil {
		return nil, err
	}
	have, err := c.api.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	if findRecord(have, zone, ar) >= 0 {
		return nil, fmt.Errorf("the record %s already exists", describe(zone, ar))
	}
	ar.TTL = ttlOr(ar.TTL, defaultTTL)
	if err := c.api.putRecords(ctx, zone, []apiRecord{ar}, false); err != nil {
		return nil, err
	}
	out := recordFromAPI(zone, ar)
	return &out, nil
}

// UpdateRecord replaces the record identified by r.ID with r; a TTL of 0
// keeps the one it has. The id of a record is made of its values, so the
// returned record has a new one whenever they change.
func (c *client) UpdateRecord(ctx context.Context, zoneID string, r platform.Record) (*platform.Record, error) {
	zone := platform.NormalizeDomain(zoneID)
	ar, err := recordToAPI(zone, r)
	if err != nil {
		return nil, err
	}
	have, err := c.api.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(have, func(h apiRecord) bool { return sameRecord(r.ID, recordFromAPI(zone, h)) })
	if i < 0 {
		return nil, fmt.Errorf("%w: record %s in zone %s", platform.ErrNotFound, r.ID, zone)
	}
	old := have[i]
	if old.managed() {
		return nil, managedError(zone, old)
	}
	ar.TTL = ttlOr(ar.TTL, old.TTL)
	if same(zone, old, ar) {
		// The values stay as Spaceship has them, and so does the id.
		old.TTL = ar.TTL
		if err := c.api.putRecords(ctx, zone, []apiRecord{old}, true); err != nil {
			return nil, err
		}
		out := recordFromAPI(zone, old)
		return &out, nil
	}
	if findRecord(have, zone, ar) >= 0 {
		return nil, fmt.Errorf("the record %s already exists", describe(zone, ar))
	}
	if err := c.replace(ctx, zone, []apiRecord{old}, []apiRecord{ar}); err != nil {
		return nil, err
	}
	out := recordFromAPI(zone, ar)
	return &out, nil
}

// DeleteRecord removes one record, which its id describes in full.
func (c *client) DeleteRecord(ctx context.Context, zoneID, recordID string) error {
	zone := platform.NormalizeDomain(zoneID)
	r, err := parseRecordID(recordID, zone)
	if err != nil {
		return err
	}
	if r.managed() {
		return managedError(zone, r)
	}
	return c.api.deleteRecords(ctx, zone, []apiRecord{r})
}

// ReplaceRecords sets the records of one name and type to recs, which all
// have that name and type, and returns them. A record that has one of the
// values already is kept, with its TTL where recs gives none (0).
func (c *client) ReplaceRecords(ctx context.Context, zoneID string, recs []platform.Record) ([]platform.Record, error) {
	zone := platform.NormalizeDomain(zoneID)
	want := make([]apiRecord, 0, len(recs))
	for _, r := range recs {
		ar, err := recordToAPI(zone, r)
		if err != nil {
			return nil, err
		}
		if findRecord(want, zone, ar) < 0 {
			want = append(want, ar)
		}
	}
	if len(want) > 1 && standsAlone(want[0].Type) {
		return nil, fmt.Errorf("%w: a name has at most one %s record, not %d", platform.ErrInvalidInput, want[0].Type, len(want))
	}
	have, err := c.api.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	var gone, ttls, add []apiRecord
	for i, w := range want {
		k := findRecord(have, zone, w)
		if k < 0 {
			want[i].TTL = ttlOr(w.TTL, defaultTTL)
			add = append(add, want[i])
			continue
		}
		kept := have[k]
		if w.TTL != 0 && w.TTL != kept.TTL {
			if kept.managed() {
				return nil, managedError(zone, kept)
			}
			kept.TTL = w.TTL
			ttls = append(ttls, kept)
		}
		want[i] = kept
	}
	for _, h := range have {
		if len(want) == 0 || h.Type != want[0].Type || recordName(zone, h) != recordName(zone, want[0]) || findRecord(want, zone, h) >= 0 {
			continue
		}
		if h.managed() {
			return nil, managedError(zone, h)
		}
		gone = append(gone, h)
	}
	if err := c.replace(ctx, zone, gone, add); err != nil {
		return nil, err
	}
	if len(ttls) > 0 {
		if err := c.api.putRecords(ctx, zone, ttls, true); err != nil {
			return nil, err
		}
	}
	out := make([]platform.Record, 0, len(want))
	for _, r := range want {
		out = append(out, recordFromAPI(zone, r))
	}
	return out, nil
}

// restoreTimeout bounds the write that puts deleted records back.
const restoreTimeout = time.Minute

// replace writes add and deletes gone. The new records come first, so that a
// refused write changes nothing and a name is never left empty. Where they
// cannot stand beside the old ones (clash), these are deleted first, and
// written back when the new ones are refused.
func (c *client) replace(ctx context.Context, zone string, gone, add []apiRecord) error {
	if !clash(zone, gone, add) {
		if err := c.api.putRecords(ctx, zone, add, false); err != nil {
			return err
		}
		if err := c.remove(ctx, zone, gone); err != nil {
			return fmt.Errorf("%s written, but what it replaces was not deleted (delete %s with `polyctl dns delete`): %w", describe(zone, add...), describe(zone, gone...), err)
		}
		return nil
	}
	if err := c.remove(ctx, zone, gone); err != nil {
		return err
	}
	err := c.api.putRecords(ctx, zone, add, false)
	if err == nil {
		return nil
	}
	// The records go back even when the command was interrupted.
	back, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
	defer cancel()
	if berr := c.api.putRecords(back, zone, gone, false); berr != nil {
		return fmt.Errorf("%w; what it replaces was deleted and could not be written back (%v): add %s again with `polyctl dns add`", err, berr, describe(zone, gone...))
	}
	return fmt.Errorf("%w; what it replaces was written back: %s", err, describe(zone, gone...))
}

// remove deletes recs; a record that is gone already is as good as deleted.
// Spaceship does not say what becomes of the others when one of a request is
// gone, so they are deleted one by one then.
func (c *client) remove(ctx context.Context, zone string, recs []apiRecord) error {
	err := c.api.deleteRecords(ctx, zone, recs)
	if !hasStatus(err, http.StatusNotFound) {
		return err
	}
	if len(recs) > 1 {
		for _, r := range recs {
			if err := c.api.deleteRecords(ctx, zone, []apiRecord{r}); err != nil && !hasStatus(err, http.StatusNotFound) {
				return err
			}
		}
	}
	return nil
}

// clash reports whether a record of add cannot stand beside one of gone.
func clash(zone string, gone, add []apiRecord) bool {
	for _, g := range gone {
		name := recordName(zone, g)
		for _, a := range add {
			if recordName(zone, a) != name {
				continue
			}
			if g.Type == a.Type && standsAlone(a.Type) || platform.RecordTypesConflict(platform.Spaceship, name == zone, g.Type, a.Type) {
				return true
			}
		}
	}
	return false
}

// standsAlone reports whether a name has at most one record of type typ.
func standsAlone(typ string) bool { return typ == "CNAME" || typ == "ALIAS" }

// same reports whether a and b are one record to Spaceship, which tells
// records apart by type, name and values: the case of a host name, or the
// spelling of an address, makes no difference.
func same(zone string, a, b apiRecord) bool {
	if a.Type != b.Type || recordName(zone, a) != recordName(zone, b) {
		return false
	}
	return platform.RecordValueMatches(recordFromAPI(zone, a), platform.RecordAddValue(recordFromAPI(zone, b)))
}

// findRecord returns the index of the first record of recs that is r, -1
// when there is none. One of yours is found before one that is managed.
func findRecord(recs []apiRecord, zone string, r apiRecord) int {
	found := -1
	for i, h := range recs {
		if !same(zone, h, r) {
			continue
		}
		if !h.managed() {
			return i
		}
		if found < 0 {
			found = i
		}
	}
	return found
}

// describe names records in a message: www.example.com A 203.0.113.10.
func describe(zone string, recs ...apiRecord) string {
	var out []string
	for _, r := range recs {
		rec := recordFromAPI(zone, r)
		out = append(out, fmt.Sprintf("%s %s %s", rec.Name, rec.Type, platform.RecordAddValue(rec)))
	}
	return strings.Join(out, ", ")
}

func ttlOr(ttl, other int) int {
	if ttl == 0 {
		return other
	}
	return ttl
}

// groups say what a record of a group the API does not change is.
var groups = map[string]string{
	"product":    "record of a Spaceship product (such as a URL redirect)",
	"personalNs": "record of a personal nameserver",
	"mxe":        "record of the MXE mail service",
	"dynamicDns": "dynamic DNS record",
}

func groupReason(group string) string {
	if s := groups[group]; s != "" {
		return s
	}
	return fmt.Sprintf("record of the group %q of Spaceship", group)
}

// managedError is the refusal to change or delete a record the API of
// Spaceship only lists.
func managedError(zone string, r apiRecord) error {
	return fmt.Errorf("%w: %s is a %s, which the DNS API does not change: change or remove it on spaceship.com where it was set up", platform.ErrNotSupported, describe(zone, r), groupReason(r.Group))
}

// SystemRecord names the records the API only lists: those of another group
// than the custom records of the zone.
func (c *client) SystemRecord(_ platform.Zone, rec platform.Record) (string, bool) {
	group, _ := rec.Meta[metaGroup].(string)
	if group == "" {
		return "", false
	}
	return groupReason(group), true
}

// RecordIDMatches reports whether id names r: besides r.ID itself, an id
// with the same values spelled another way.
func (c *client) RecordIDMatches(id string, r platform.Record) bool { return sameRecord(id, r) }
