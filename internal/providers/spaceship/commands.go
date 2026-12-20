package spaceship

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

// Command returns the `polyctl spaceship` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	return registrar.Command(rt, registrar.Platform{
		ID:   platform.Spaceship,
		Name: "Spaceship",
		Whoami: `Spaceship does not say whose key it is: the credentials are verified by
listing one domain, and the output shows the start of the key and how
many domains the account holds.`,
		Statuses:     "grace1,grace2",
		StatusesMean: "past their expiry date",
		StatusHelp: `The statuses are creating, registered, grace1 (expired, still fully
manageable), grace2 (expired and parked) and redemption (expired, and
perhaps not recoverable).`,
		NameserverHelp: `Spaceship takes 2 to 12. Its own are launch1.spaceship.net and
launch2.spaceship.net.`,
		Check: checkNames,
		CheckHelp: `For each name the table says whether it is available and, when it is,
what the registration and a renewal cost.`,
		Zone: zoneFromDomain,
		RecordIDHelp: `Spaceship gives records no id. polyctl makes one for each record, of the
form zone|TYPE|name|value: "dns list" shows it, and --id takes it.`,
		TTLHelp: fmt.Sprintf("TTL of the record, 60 to 3600; 0 means the default of %d", defaultTTL),
	})
}

// checkNames answers `domain check`.
func checkNames(ctx context.Context, rt *app.Runtime, c registrar.Client, names []string) (any, output.Grid, error) {
	g := output.Grid{Headers: []string{"DOMAIN", "AVAILABLE", "PREMIUM", "PRICE", "RENEWAL", "REASON"}, Optional: []string{"PREMIUM", "PRICE", "RENEWAL", "REASON"}}
	results, err := c.(*client).CheckAvailable(ctx, names, rt.Infof)
	if err != nil {
		return nil, g, err
	}
	for _, a := range results {
		premium := ""
		if a.Premium {
			premium = "yes"
		}
		g.Rows = append(g.Rows, []string{a.Domain, fmt.Sprint(a.Available), premium, a.Register.String(), a.Renew.String(), a.reason()})
	}
	return results, g, nil
}

// String is the price as a table shows it: "8.98 USD for 1 year", with the
// price without the promotion after it. It is "" for nil, no price.
func (p *Price) String() string {
	if p == nil {
		return ""
	}
	s := p.Price + " " + p.Currency
	if p.Period != "" {
		s += " for " + p.Period
	}
	if p.RegularPrice != "" {
		s += " (regular " + p.RegularPrice + ")"
	}
	return s
}

// reason says why a name cannot be registered, "" when it can.
func (a Availability) reason() string {
	switch a.Result {
	case resultAvailable:
		return ""
	case "taken":
		return "taken"
	case "invalidDomainName":
		return "not a valid domain name"
	case "tldNotSupported":
		return "Spaceship does not sell this TLD"
	case resultUnknown:
		return "Spaceship could not tell: try again"
	}
	return a.Result
}
