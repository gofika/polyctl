package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/platform"
)

// NameserverPlan is a replacement of the nameservers of a registered domain:
// what an `ns set` command is about to do, and what it says afterwards.
type NameserverPlan struct {
	Domain string
	// Old are the nameservers before, normalized; empty when they could not
	// be read. live is set when the registrar said them in this run: what
	// the local inventory holds is worth telling, but it may be out of date
	// and never a reason not to write.
	Old, New []string
	live     bool

	command string // "polyctl domain ns set"
	at      platform.Target
}

// PlanNameservers reads the nameservers domain has now, with get or, when
// that is not possible, from the local inventory: replacing them moves the
// whole domain to another DNS host, and the old ones are what leads back.
// With --dry-run the change is reported and done is true. command is the
// command as it is typed, without its arguments.
func (rt *Runtime) PlanNameservers(ctx context.Context, command string, at platform.Target, domain string, ns []string,
	get func(ctx context.Context, name string) (*platform.Domain, error)) (p *NameserverPlan, done bool, err error) {
	p = &NameserverPlan{Domain: platform.NormalizeDomain(domain), New: ns, command: command, at: at}
	var d *platform.Domain
	if !rt.Flags.Offline {
		if d, err = get(ctx, p.Domain); err != nil {
			d = nil
			if cerr := ctx.Err(); cerr != nil {
				return p, false, cerr
			}
			rt.Verbosef("could not read the nameservers of %s: %v", p.Domain, err)
		}
		p.live = d != nil
	}
	if d == nil {
		if db, err := rt.DB(); err == nil {
			set := inventory.Set{Platform: at.Platform, Profile: at.Profile, Type: platform.ResDomain}
			if r, err := db.Get(ctx, set, platform.ResDomain, p.Domain); err == nil {
				var row platform.Domain
				if r.Decode(&row) == nil {
					d = &row
				}
			}
		}
	}
	if d != nil {
		p.Old = platform.NormalizeNS(d.Nameservers)
	}
	if !p.live && p.sameNames() {
		p.Old = nil // nothing to tell, and nothing to go back to
	}
	done, err = rt.WouldWrite(at, p.Change())
	if err == nil && done && !p.Same() {
		p.wayBack(rt)
	}
	return p, done, err
}

// At corrects the place of the domain, when writing told which account
// holds it.
func (p *NameserverPlan) At(at platform.Target) { p.at = at }

// Same reports whether the registrar said that the domain has these
// nameservers already: there is nothing to write.
func (p *NameserverPlan) Same() bool { return p.live && p.sameNames() }

func (p *NameserverPlan) sameNames() bool {
	return len(p.Old) > 0 && platform.SameNS(p.Old, platform.NormalizeNS(p.New))
}

// Change is the change for a report: the nameservers before and after.
func (p *NameserverPlan) Change() platform.Change {
	c := platform.Change{Resource: "domain/" + p.Domain + "/nameservers", Action: platform.Updated, Detail: strings.Join(p.New, ",")}
	switch {
	case p.Same():
		c.Action = platform.Unchanged
	case len(p.Old) > 0:
		c.Detail = strings.Join(p.Old, ",") + " -> " + c.Detail
	}
	return c
}

// Said reports the change that was made: from what to what, and the command
// that leads back.
func (p *NameserverPlan) Said(rt *Runtime) {
	switch {
	case p.Same():
		rt.Infof("nameservers of %s are %s already%s; nothing changed", p.Domain, strings.Join(p.Old, ", "), rt.Via(p.at))
		return
	case len(p.Old) > 0:
		rt.Infof("nameservers of %s changed from %s to %s%s", p.Domain, strings.Join(p.Old, ", "), strings.Join(p.New, ", "), rt.Via(p.at))
	default:
		rt.Infof("nameservers of %s set to %s%s", p.Domain, strings.Join(p.New, ", "), rt.Via(p.at))
	}
	p.wayBack(rt)
}

// wayBack prints the command that sets the old nameservers again.
func (p *NameserverPlan) wayBack(rt *Runtime) {
	if len(p.Old) == 0 {
		return
	}
	profile := ""
	if p.at.Profile != "" && rt.Flags.Profile != "" {
		profile = " --profile " + rt.Flags.Profile
	}
	what := "to go back"
	if !p.live {
		what = "to go back to those read last"
	}
	rt.Infof("%s: %s", what, fmt.Sprintf("%s %s %s%s", p.command, p.Domain, strings.Join(p.Old, " "), profile))
}
