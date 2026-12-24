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

// ResourceDetails says, in one cell for each row of the inventory, what the
// name and the id do not: the type and value of a DNS record, the state and
// the addresses of an instance, the day a domain or a certificate expires.
// It reads the stored data alone; "" for a row that says none of it.
func (rt *Runtime) ResourceDetails(rows []inventory.Resource) []string {
	cfg, err := rt.Config()
	if err != nil {
		cfg = &config.Config{}
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = ansi.Truncate(rt.resourceDetail(cfg, r), resourceDetailWidth, "…")
	}
	return out
}

func (rt *Runtime) resourceDetail(cfg *config.Config, r inventory.Resource) string {
	if r.Type == platform.ResDNSRecord {
		var rec platform.Record
		if r.Decode(&rec) != nil {
			return ""
		}
		return strings.TrimSpace(rec.Type + " " + platform.RecordAddValue(rec))
	}
	// What the rows of every platform call the state and the last day.
	var d struct {
		State      string `json:"state"`
		Status     string `json:"status"`
		ExpiresAt  string `json:"expires_at"`
		NotAfter   string `json:"not_after"`
		ExpireTime string `json:"expire_time"`
	}
	_ = r.Decode(&d)
	parts := []string{strings.ToLower(cmp.Or(d.State, d.Status))}
	if day := dateOf(cmp.Or(d.ExpiresAt, d.NotAfter, d.ExpireTime)); day != "" {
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
	return strings.Join(said, ", ")
}
