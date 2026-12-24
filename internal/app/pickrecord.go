package app

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// pickRecordType asks for the type of the record fqdn, one the target
// platform can write. def is the type preselected (the one the name already
// has); "" or a type the platform does not write preselects A. A type
// refused (refused(type) not nil: the name and type check of the command)
// is left out.
func (rt *Runtime) pickRecordType(id platform.ID, fqdn, def string, refused func(string) error) (string, error) {
	types := platform.WritableRecordTypes(id)
	if types == nil {
		types = platform.KnownRecordTypes
	}
	var opts []prompt.Option
	pre := "A"
	for _, t := range types {
		if refused != nil && refused(t) != nil {
			continue
		}
		opts = append(opts, prompt.Option{Label: t, Value: t})
		if def != "" && strings.EqualFold(t, def) {
			pre = t
		}
	}
	return rt.Choose(Choice{Title: "Record type of " + fqdn, Options: opts, Default: pre, Arg: "<type>", Required: true, What: "record type"})
}

// AskRecordValue asks for the value of the record fqdn, the one c describes
// (its Value aside); the question names it, so that a wrong choice in the
// lists before it is seen before the record is written. The value is
// checked as it is typed with the check the command runs before it writes
// (platform.CheckRecord: the platform, the priority given apart, whether
// the record is created), so a value the command would refuse is asked
// again; def is the current value of the record, if any. A type or a
// priority no value can make valid is the error at once.
func (rt *Runtime) AskRecordValue(fqdn string, c platform.RecordCheck, def string) (string, error) {
	if err := platform.CheckRecordType(c); err != nil {
		return "", err
	}
	return rt.AskInput("<value>", "Value of the "+strings.ToUpper(c.Type)+" record of "+fqdn, def, func(s string) error {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("a value is required")
		}
		return recordValueError(c, s)
	})
}

// recordValueError says what is wrong with s as the value of the record c;
// nil when it is one.
func recordValueError(c platform.RecordCheck, s string) error {
	c.Value = s
	if _, err := platform.CheckRecord(c); err != nil {
		return errors.New(strings.TrimPrefix(err.Error(), platform.ErrInvalidInput.Error()+": "))
	}
	return nil
}

// RecordLabel is the label of a record in a selection list: the cells
// "name  type  value  ttl 300  proxied  <more>...", "-" for a TTL the
// record does not carry or for a record that is not proxied when a later
// cell follows. more are the cells after them (a note, the record id).
func RecordLabel(r platform.Record, more ...string) string {
	ttl, proxied := "", ""
	switch {
	case r.TTL == 1 && r.Proxied != nil:
		// Only a record on Cloudflare has a proxied setting, and 1 is how
		// Cloudflare writes "automatic" (platform.TTLLabel).
		ttl = "ttl auto"
	case r.TTL > 0:
		ttl = fmt.Sprintf("ttl %d", r.TTL)
	}
	if r.Proxied != nil && *r.Proxied {
		proxied = "proxied"
	}
	return prompt.Cells(append([]string{r.Name, r.Type, r.Shown(), ttl, proxied}, more...)...)
}

// ParseOnOff reads the on|off argument of a switch: on, true, yes or
// enable switch it on; off, false, no or disable switch it off. Anything
// else is a usage error.
func ParseOnOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "true", "yes", "enable":
		return true, nil
	case "off", "false", "no", "disable":
		return false, nil
	}
	return false, UsageErrf("expected on or off, got %q", s)
}

// PickOnOff asks to switch something on or off, the opposite of the
// current state (nil: unknown) preselected; it returns "on" or "off".
func (rt *Runtime) PickOnOff(title string, current *bool) (string, error) {
	def, onLabel, offLabel := "on", "On", "Off"
	if current != nil {
		if *current {
			def, onLabel = "off", "On  (current)"
		} else {
			offLabel = "Off  (current)"
		}
	}
	return rt.Choose(Choice{Title: title, Arg: "on|off", Default: def,
		Options: []prompt.Option{{Label: onLabel, Value: "on"}, {Label: offLabel, Value: "off"}}})
}
