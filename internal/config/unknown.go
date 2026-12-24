package config

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gofika/polyctl/internal/platform"
)

// DefaultKeys are the keys of defaults.<platform> that a command reads. A
// key that holds a mapping of the user's own (tags) is listed itself, one
// that groups others is not ("rds.default_class").
var DefaultKeys = map[platform.ID][]string{
	platform.AWS: {"region", "vpc_id", "subnet_id", "security_group_ids", "key_name", "instance_type", "access",
		"elb_security_group_ids", "tags",
		"rds.default_class", "rds.default_major", "rds.default_storage_type", "rds.subnet_group", "rds.security_group_ids",
		"rds.parameter_group", "rds.default_tags",
		"acm.default_key_algorithm", "acm.default_key_types", "acm.wildcard"},
	platform.GCP: {"network", "subnet", "zone", "machine_type", "tags", "lb_network_tag", "ssh_keys", "access"},
	platform.Aliyun: {"region", "resource_group", "eip.bandwidth", "eip.isp", "ecs_instance_type", "ecs_key_pair",
		"ecs_security_group_rules", "access", "cas_region", "cas_endpoint"},
	platform.Cloudflare: {"ssl"},
}

// formerKeys are top-level keys earlier versions wrote. They mean nothing
// any more, and are no typing mistake.
var formerKeys = []string{"current_profile"}

// UnknownKey is a key of the config file that nothing reads: mostly one
// that was mistyped.
type UnknownKey struct {
	// Key is the dotted path of the key, Line where it stands.
	Key  string
	Line int
	// Near is the key that was probably meant ("" for none), as it is
	// written in the same place.
	Near string
}

func (u UnknownKey) String() string {
	s := fmt.Sprintf("line %d: unknown key %s, which is ignored", u.Line, u.Key)
	if u.Near != "" {
		s += " (did you mean " + u.Near + "?)"
	}
	return s
}

// Unknown returns the keys of the file that nothing reads, in file order.
func (c *Config) Unknown() []UnknownKey { return c.unknown }

// unknownKeys returns the keys of a config document that nothing reads.
func unknownKeys(doc []byte) []UnknownKey {
	var n yaml.Node
	if err := yaml.Unmarshal(doc, &n); err != nil || len(n.Content) == 0 {
		return nil
	}
	var u unknownFinder
	u.value(n.Content[0], reflect.TypeFor[Config](), "", 0)
	slices.SortStableFunc(u.found, func(a, b UnknownKey) int { return a.Line - b.Line })
	return u.found
}

type unknownFinder struct{ found []UnknownKey }

// entries calls f for the entries of the mapping n, those a merge key
// ("<<") or an alias brings in included.
func entries(n *yaml.Node, depth int, f func(k, v *yaml.Node, depth int)) {
	const maxDepth = 32 // a self-referencing alias ends here
	if n == nil || depth > maxDepth {
		return
	}
	switch n.Kind {
	case yaml.AliasNode:
		entries(n.Alias, depth+1, f)
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			switch {
			case k.Kind != yaml.ScalarNode || k.ShortTag() != "!!merge":
				f(k, v, depth+1)
			case v.Kind == yaml.SequenceNode:
				for _, c := range v.Content {
					entries(c, depth+1, f)
				}
			default:
				entries(v, depth+1, f)
			}
		}
	}
}

func (u *unknownFinder) add(at string, k *yaml.Node, known []string) {
	u.found = append(u.found, UnknownKey{Key: at + k.Value, Line: k.Line, Near: platform.Nearest(k.Value, known)})
}

// value checks the keys below n, which is decoded into a t; at is its path
// with a trailing dot.
func (u *unknownFinder) value(n *yaml.Node, t reflect.Type, at string, depth int) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == reflect.TypeFor[Defaults]():
		entries(n, depth, func(k, v *yaml.Node, depth int) {
			// An unknown platform is an error of its own.
			if id := mustParse(k.Value); id != "" {
				u.defaults(v, DefaultKeys[id], at+k.Value+".", "", depth)
			}
		})
	case t.Kind() == reflect.Map:
		entries(n, depth, func(k, v *yaml.Node, depth int) { u.value(v, t.Elem(), at+k.Value+".", depth) })
	case t.Kind() == reflect.Struct:
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); name != "" {
				fields[name] = t.Field(i).Type
			}
		}
		var known []string
		if t == reflect.TypeFor[Profile]() {
			known = legacyKeys
		}
		if t == reflect.TypeFor[Config]() {
			known = formerKeys
		}
		entries(n, depth, func(k, v *yaml.Node, depth int) {
			ft, ok := fields[k.Value]
			switch {
			case ok && at == "" && k.Value == "ttl":
				entries(v, depth, func(k, _ *yaml.Node, _ int) {
					if _, ok := DefaultTTLs[k.Value]; !ok {
						u.add("ttl.", k, slices.Sorted(maps.Keys(DefaultTTLs)))
					}
				})
			case ok:
				u.value(v, ft, at+k.Value+".", depth)
			case !slices.Contains(known, k.Value):
				u.add(at, k, slices.Sorted(maps.Keys(fields)))
			}
		})
	}
}

// defaults checks the keys of defaults.<platform>, or of the group of keys
// below prefix.
func (u *unknownFinder) defaults(n *yaml.Node, known []string, at, prefix string, depth int) {
	entries(n, depth, func(k, v *yaml.Node, depth int) {
		key := prefix + k.Value
		if slices.Contains(known, key) {
			return
		}
		if slices.ContainsFunc(known, func(s string) bool { return strings.HasPrefix(s, key+".") }) {
			u.defaults(v, known, at+k.Value+".", key+".", depth)
			return
		}
		// The keys and groups that can stand here.
		var here []string
		for _, s := range known {
			if rest, ok := strings.CutPrefix(s, prefix); ok {
				first, _, _ := strings.Cut(rest, ".")
				here = append(here, first)
			}
		}
		u.add(at, k, here)
	})
}
