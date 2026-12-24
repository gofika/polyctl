package godaddy

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/registrar"
)

// Command returns the `polyctl godaddy` command tree.
func Command(rt *app.Runtime) *cobra.Command {
	return registrar.Command(rt, registrar.Platform{
		ID:   platform.GoDaddy,
		Name: "GoDaddy",
		Whoami: `GoDaddy does not say who a token belongs to: the credentials are
verified by listing one domain, and the output names the login method
and the environment (production or OTE).`,
		Statuses:       "ACTIVE,EXPIRED",
		StatusesMean:   "active or expired",
		NameserverHelp: "GoDaddy wants at least two.",
		Check:          checkNames,
		CheckHelp: `For each name the table says whether it is available, whether that
answer is definitive, and the price with the period it is for.`,
		Zone: zoneFromDomain,
		RecordIDHelp: `GoDaddy gives records no id. polyctl makes one for each record, of the
form zone|TYPE|name|value: "dns list" shows it, and --id takes it.`,
		TTLHelp:     "TTL of the record, at least 600; 0 means the default of GoDaddy",
		FormerFlags: true,
	})
}

// checkNames answers `domain check`.
func checkNames(ctx context.Context, _ *app.Runtime, c registrar.Client, names []string) (any, output.Grid, error) {
	var results []Availability
	g := output.Grid{Headers: []string{"DOMAIN", "AVAILABLE", "DEFINITIVE", "PRICE", "PERIOD"}, Optional: []string{"PRICE", "PERIOD"}}
	for _, n := range names {
		a, err := c.(*client).CheckAvailable(ctx, n)
		if err != nil {
			return nil, g, err
		}
		results = append(results, *a)
		price, period := "", ""
		if a.Price > 0 {
			price = fmt.Sprintf("%.2f %s", float64(a.Price)/1e6, a.Currency)
		}
		if a.Period > 0 {
			period = output.Count(a.Period, "year", "years")
		}
		g.Rows = append(g.Rows, []string{a.Domain, fmt.Sprint(a.Available), fmt.Sprint(a.Definitive), price, period})
	}
	return results, g, nil
}
