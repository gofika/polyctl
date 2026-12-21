// Package registrar holds the commands of a platform that registers domains
// and keeps one DNS zone for each of them, named like the domain: whoami,
// domain and dns, under the command of the platform. GoDaddy and Spaceship
// share them; what is particular to one of them is in its Platform.
package registrar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// Client is what the commands need of the client of a platform. A zone has
// the name of its domain as its id.
type Client interface {
	platform.Client
	platform.DNSService
	platform.RegistrarService
	platform.RecordIDMatcher
	// SetLocked switches the transfer lock of a domain.
	SetLocked(ctx context.Context, name string, locked bool) error
	// SetAutoRenew switches the automatic renewal of a domain.
	SetAutoRenew(ctx context.Context, name string, on bool) error
	// ReplaceRecords sets the records of one name and type to recs, at
	// least one, which all have that name and type. It returns the records
	// as they are then.
	ReplaceRecords(ctx context.Context, zoneID string, recs []platform.Record) ([]platform.Record, error)
}

// Platform is what the commands of one platform have of their own.
type Platform struct {
	ID platform.ID
	// Name is what the help calls the platform: "GoDaddy".
	Name string
	// Whoami is the sentence of `whoami --help` on what the platform says
	// about the credentials.
	Whoami string

	// Statuses are two statuses of a domain as --status of `domain list`
	// takes them ("ACTIVE,EXPIRED"), for its example and the flag, and
	// StatusesMean what domains with them are ("active or expired").
	Statuses, StatusesMean string
	// StatusHelp is the paragraph of `domain list --help` on the statuses
	// of the platform, "" for none.
	StatusHelp string
	// NameserverHelp is the sentence of `domain ns set --help` on the
	// nameservers the platform takes.
	NameserverHelp string

	// Check answers `domain check` with c: the value of json and yaml, and
	// the table of it. CheckHelp is the sentence of its help on that table.
	Check     func(ctx context.Context, rt *app.Runtime, c Client, names []string) (any, output.Grid, error)
	CheckHelp string

	// Zone is the zone of a domain, ZoneActive while the platform serves
	// the DNS of the domain.
	Zone func(platform.Domain) platform.Zone
	// RecordIDHelp is the paragraph of `dns --help` on the ids of records.
	RecordIDHelp string
	// TTLHelp is the text of --ttl.
	TTLHelp string
	// FormerFlags says that the record commands still take --name, --type
	// and --value, which they had before their arguments.
	FormerFlags bool
}

// Zone statuses. A domain is an "active" zone while its platform serves its
// DNS. The records the platform keeps for it otherwise are dormant, and the
// domain must not be routed there for DNS operations.
const (
	ZoneActive   = "active"
	ZoneInactive = "inactive"
)

// activeZones drops the zones their platform does not serve.
func activeZones(zones []platform.Zone) []platform.Zone {
	var out []platform.Zone
	for _, z := range zones {
		if z.Status == ZoneActive {
			out = append(out, z)
		}
	}
	return out
}

// Services are the services Sync reads a platform through.
type Services interface {
	platform.DNSService
	platform.RegistrarService
}

// Sync fetches the resources of a type (platform.Client). Only the zones the
// platform serves are indexed, with their records, so that neutral domain
// routing does not see a second owner for a domain whose DNS lives
// elsewhere, nor route to one that is gone. pace is the time between the
// requests for two zones, for a platform that limits them per minute.
func Sync(ctx context.Context, c Services, typ platform.ResourceType, pace time.Duration) ([]platform.Resource, error) {
	switch typ {
	case platform.ResDomain:
		domains, err := c.ListDomains(ctx)
		if err != nil {
			return nil, err
		}
		return app.DomainResources(domains), nil
	case platform.ResZone:
		zones, err := c.ListZones(ctx)
		if err != nil {
			return nil, err
		}
		return app.ZoneResources(activeZones(zones)), nil
	case platform.ResDNSRecord:
		zones, err := c.ListZones(ctx)
		if err != nil {
			return nil, err
		}
		var out []platform.Resource
		for i, z := range activeZones(zones) {
			if i > 0 {
				if err := wait(ctx, pace); err != nil {
					return nil, err
				}
			}
			recs, err := c.ListRecords(ctx, z.ID)
			if errors.Is(err, platform.ErrNotFound) {
				// A domain without a zone at the platform.
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, app.RecordResources(z.ID, z.Name, recs)...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s: %w", typ, platform.ErrNotSupported)
}

// wait waits for d, or until ctx ends.
func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// commands are the commands of one platform.
type commands struct {
	Platform
	rt *app.Runtime
}

// Command returns the command tree of the platform.
func Command(rt *app.Runtime, p Platform) *cobra.Command {
	c := &commands{Platform: p, rt: rt}
	cmd := &cobra.Command{
		Use:   string(p.ID),
		Short: c.text("Manage {name} domains and their DNS records"),
		Long: c.help("",
			c.para("Manage the domains registered at {name}, and the DNS records {name} hosts for them."),
			c.text(`Start here:
  polyctl {id} domain list        list your domains
  polyctl {id} dns list <domain>  list the DNS records of a domain
  polyctl {id} whoami             check the credentials`),
			app.PlatformAccountHelp(p.Name+" account")),
	}
	cmd.AddCommand(app.WhoamiCommand(rt, p.ID, app.HelpFill(p.Whoami)), c.domainCmd(), c.dnsCmd())
	return cmd
}

// text puts the platform into a text of this package: {name} stands for its
// name, {id} for its command, {statuses} and {meaning} for Statuses and
// StatusesMean.
func (c *commands) text(s string) string {
	return strings.NewReplacer("{name}", c.Name, "{id}", string(c.ID), "{statuses}", c.Statuses, "{meaning}", c.StatusesMean).Replace(s)
}

// para is text as a paragraph of help, wrapped after the name is in it.
func (c *commands) para(s string) string { return app.HelpFill(c.text(s)) }

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of the page of the platform with the details
// ("" for the page as a whole).
func (c *commands) help(section string, paragraphs ...string) string {
	ref := "docs/platforms/" + string(c.ID) + ".md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// open opens the client of the profile the command works with.
func (c *commands) open(ctx context.Context) (Client, platform.Profile, error) {
	pc, p, err := c.rt.OpenFor(ctx, c.ID)
	if err != nil {
		return nil, p, err
	}
	rc, ok := pc.(Client)
	if !ok {
		return nil, p, fmt.Errorf("profile %q did not open a %s client", p.Name, c.Name)
	}
	return rc, p, nil
}

// missing puts what the platform answers about a domain or a zone it does not
// have into words that name the account; any other error is returned as it
// is.
func (c *commands) missing(err error, what, domain string, place platform.Target) error {
	if !errors.Is(err, platform.ErrNotFound) {
		return err
	}
	c.rt.Verbosef("%v", err)
	return fmt.Errorf("%w: %s %s is not in %s", platform.ErrNotFound, what, domain, place)
}

// at is the place of domain, "" for the account as a whole: the login and
// its account.
func (c *commands) at(ctx context.Context, profile, domain string) platform.Target {
	return c.rt.Locate(ctx, platform.Target{Platform: c.ID, Profile: profile, Domain: domain})
}
