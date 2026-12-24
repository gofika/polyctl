package app

import (
	"cmp"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// resourceDetailWidth is how much of a value the DETAIL column shows: a TXT
// record or the name of a load balancer would make the table unreadable.
const resourceDetailWidth = 60

// ResourceFacts is what the inventory knows of a resource besides its name
// and its id, for a table; "" for what a row does not say.
type ResourceFacts struct {
	// Detail is the type and value of a DNS record, the state and the
	// addresses of an instance, the day a domain or a certificate expires.
	Detail string
	// Account is the account or the project of the platform that holds it,
	// Where its zone or region: they tell apart two instances of one name.
	Account, Where string
}

// ResourceFacts reads the facts of each row from the stored data alone.
func (rt *Runtime) ResourceFacts(rows []inventory.Resource) []ResourceFacts {
	cfg, err := rt.Config()
	if err != nil {
		cfg = &config.Config{}
	}
	out := make([]ResourceFacts, len(rows))
	for i, r := range rows {
		out[i] = rt.resourceFacts(cfg, r)
		out[i].Detail = ansi.Truncate(out[i].Detail, resourceDetailWidth, "…")
	}
	return out
}

func (rt *Runtime) resourceFacts(cfg *config.Config, r inventory.Resource) ResourceFacts {
	if r.Type == platform.ResDNSRecord {
		var rec platform.Record
		if r.Decode(&rec) != nil {
			return ResourceFacts{}
		}
		return ResourceFacts{Detail: strings.TrimSpace(rec.Type + " " + platform.RecordAddValue(rec)), Account: rt.resourceAccount(cfg, r)}
	}
	// What the rows of every platform call the state and the last day.
	var d struct {
		State      string `json:"state"`
		Status     string `json:"status"`
		ExpiresAt  string `json:"expires_at"`
		NotAfter   string `json:"not_after"`
		ExpireTime string `json:"expire_time"`
		Zone       string `json:"zone"`
		Region     string `json:"region"`
	}
	_ = r.Decode(&d)
	parts := []string{strings.ToLower(cmp.Or(d.State, d.Status))}
	if day := DateOf(cmp.Or(d.ExpiresAt, d.NotAfter, d.ExpireTime)); day != "" {
		parts = append(parts, "expires "+day)
	}
	// The addresses are kept differently by each platform, whose find reads
	// them.
	m := platform.FindMatch{Platform: r.Platform, Profile: r.Profile, Type: r.Type, ID: r.ID, Name: r.Name, Data: r.Data, Parent: r.ParentID}
	rt.describeMatch(cfg, &m)
	parts = append(parts, m.ExternalIPs...)
	if len(m.ExternalIPs) == 0 {
		parts = append(parts, m.DNSNames...)
	}
	parts = append(parts, m.InternalIPs...)
	var said []string
	for _, p := range parts {
		if p != "" {
			said = append(said, p)
		}
	}
	facts := ResourceFacts{Detail: strings.Join(said, ", "), Account: cmp.Or(m.Account, m.Project), Where: cmp.Or(m.Zone, m.Region, d.Zone, d.Region)}
	if facts.Account == "" {
		facts.Account = rt.resourceAccount(cfg, r)
	}
	return facts
}

// resourceAccount is the account of the platform that holds a row, as its
// provider reads it (platform.OwnerAccounter).
func (rt *Runtime) resourceAccount(cfg *config.Config, r inventory.Resource) string {
	prov, err := platform.Get(r.Platform)
	if err != nil {
		return ""
	}
	namer, ok := prov.(platform.OwnerAccounter)
	if !ok {
		return ""
	}
	var meta map[string]string
	if a, err := cfg.Account(r.Profile, r.Platform); err == nil {
		meta = a.Metadata
	}
	return strings.TrimSpace(namer.OwnerAccount(meta, r.Type, r.ID, r.ParentID, r.Data).String())
}
