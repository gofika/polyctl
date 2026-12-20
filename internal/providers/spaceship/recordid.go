package spaceship

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/gofika/polyctl/internal/platform"
)

// Spaceship gives a record no id: it tells records apart by their type,
// their name and their values. polyctl makes an id of these, with the zone in
// front, as the inventory keys the records of a profile by id alone:
//
//	<zone>|<TYPE>|<name>|<field>...
//
// The name is the one Spaceship has, relative to the zone, and the fields
// are those of the type (typeFields), so that the id alone says what to
// delete. An HTTPS or SVCB record without a port and a scheme ends at its
// parameters. The id of a record the API does not change (apiRecord.managed)
// has its group at the end, group=product, which tells it from a record of
// yours with the same values.
//
// Each part is percent-encoded (url.PathEscape), so that "|" only separates
// them. Example: example.com|MX|@|mail.example.com|10

// groupPrefix starts the part of an id that holds the group of a record.
const groupPrefix = "group="

// errRecordID is the error of an id polyctl did not make.
var errRecordID = errors.New("invalid Spaceship record id (expected zone|TYPE|name|value, as dns list shows it)")

// recordID builds the id of a record of zone.
func recordID(zone string, r apiRecord) string {
	parts := []string{platform.NormalizeDomain(zone), r.Type, r.Name}
	keys, known := typeFields[r.Type]
	if !known {
		parts = append(parts, otherFields(r)...)
	}
	if optionalLabels(r.Type) && r.Fields["port"] == "" && r.Fields["scheme"] == "" {
		keys = keys[:len(keys)-len(nameLabels[r.Type])]
	}
	for _, k := range keys {
		parts = append(parts, r.Fields[k])
	}
	if r.managed() {
		parts = append(parts, groupPrefix+r.Group)
	}
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "|")
}

// parseRecordID reads an id recordID made. With zone set, an id of another
// zone is an input error.
func parseRecordID(id, zone string) (apiRecord, error) {
	bad := func(why string) (apiRecord, error) {
		return apiRecord{}, fmt.Errorf("%w: %w: %q%s", platform.ErrInvalidInput, errRecordID, id, why)
	}
	parts := strings.Split(id, "|")
	for i, p := range parts {
		v, err := url.PathUnescape(p)
		if err != nil {
			return bad(": " + err.Error())
		}
		parts[i] = v
	}
	if len(parts) < 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return bad("")
	}
	if z := platform.NormalizeDomain(zone); z != "" && platform.NormalizeDomain(parts[0]) != z {
		return apiRecord{}, fmt.Errorf("%w: record id %q belongs to zone %s, not %s", platform.ErrInvalidInput, id, parts[0], z)
	}
	r := apiRecord{Type: strings.ToUpper(parts[1]), Name: parts[2], Fields: map[string]string{}}
	values := parts[3:]
	keys, known := typeFields[r.Type]
	if !known {
		return apiRecord{}, fmt.Errorf("%w: polyctl does not change %s records of Spaceship", platform.ErrNotSupported, r.Type)
	}
	short := len(keys)
	if optionalLabels(r.Type) {
		short -= len(nameLabels[r.Type])
	}
	// The last part is a group only where the fields are complete without it.
	if g, ok := strings.CutPrefix(values[len(values)-1], groupPrefix); ok && (len(values) == len(keys)+1 || len(values) == short+1) {
		r.Group, values = g, values[:len(values)-1]
	}
	if len(values) != len(keys) && len(values) != short {
		return bad("")
	}
	for i, v := range values {
		if isNumber(r.Type, keys[i]) {
			if _, err := strconv.Atoi(v); err != nil {
				return bad(fmt.Sprintf(": the %s %q is not a number", keys[i], v))
			}
		}
		r.Fields[keys[i]] = v
	}
	return r, nil
}

// sameRecord reports whether id names the record r: an id whose values are
// written another way (the case of a host name, an address not in its
// canonical form) names it too.
func sameRecord(id string, r platform.Record) bool {
	if id == r.ID {
		return true
	}
	ar, err := parseRecordID(id, r.ZoneID)
	if err != nil {
		return false
	}
	given := recordFromAPI(r.ZoneID, ar)
	group, _ := r.Meta[metaGroup].(string)
	return given.Type == r.Type && given.Name == r.Name && ar.Group == group &&
		platform.RecordValueMatches(r, platform.RecordAddValue(given))
}
