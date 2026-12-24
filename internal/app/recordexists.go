package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
)

// RecordExists answers a command that would add want to a zone that
// holds that record already (have, platform.SameRecord): nothing is written, and
// that is said. Some platforms take a second copy of a record, which their
// API then cannot tell from the first one to delete it. Asked for a TTL or a
// proxied setting the record does not have, it is an error that names the
// command that changes them.
func (rt *Runtime) RecordExists(ctx context.Context, at platform.Target, have, want platform.Record) error {
	at = rt.Locate(ctx, at)
	what := fmt.Sprintf("%s %s %s", platform.NormalizeDomain(have.Name), strings.ToUpper(have.Type), platform.RecordAddValue(have))
	d := platform.DesiredRecord{Type: strings.ToUpper(want.Type), Value: want.Value, Priority: want.Priority, Proxied: want.Proxied}
	if want.TTL > 0 {
		d.TTL = &want.TTL
	}
	if diff := platform.DiffRecord(at.Platform, have, d); len(diff) > 0 {
		var is []string
		for _, c := range diff {
			is = append(is, fmt.Sprintf("%s %s, not %s", c.Field, c.Old, c.New))
		}
		return fmt.Errorf("%s exists already with %s %s; change it with `polyctl dns ensure` (nothing was written)", what, strings.Join(is, " and "), at.Via())
	}
	if dry, err := rt.WouldWrite(at, platform.Change{Resource: RecordResource(have.Name, have.Type), Action: platform.Unchanged, ID: have.ID, Detail: platform.RecordAddValue(have)}); dry || err != nil {
		return err
	}
	rt.Infof("%s exists already %s; nothing was written", what, at.Via())
	return nil
}
