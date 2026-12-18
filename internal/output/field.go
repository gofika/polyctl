package output

import (
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// FieldValue returns the value of the field of the struct v whose JSON name is
// name, as `get --field` prints it: a string as it is, a bool as true or
// false, a number in decimal, a list of them comma-separated and a map of
// them as key=value pairs, by key, comma-separated. ok is false when v has
// no such field, or one that holds objects (FieldNames leaves it out).
func FieldValue(v any, name string) (value string, ok bool) {
	rv := reflect.Indirect(reflect.ValueOf(v))
	if rv.Kind() != reflect.Struct {
		return "", false
	}
	for i := 0; i < rv.NumField(); i++ {
		if n := jsonName(rv.Type().Field(i)); n != "" && n == name {
			return fieldText(rv.Field(i))
		}
	}
	return "", false
}

// FieldNames are the JSON names of the fields of the struct v that FieldValue
// prints, in the order of the struct.
func FieldNames(v any) []string {
	rt := reflect.Indirect(reflect.ValueOf(v)).Type()
	if rt.Kind() != reflect.Struct {
		return nil
	}
	var out []string
	for i := 0; i < rt.NumField(); i++ {
		if n := jsonName(rt.Field(i)); n != "" && fieldKind(rt.Field(i).Type) {
			out = append(out, n)
		}
	}
	return out
}

// jsonName is the JSON name of an exported field, "" for one JSON leaves
// out.
func jsonName(f reflect.StructField) string {
	if !f.IsExported() {
		return ""
	}
	tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	switch tag {
	case "-":
		return ""
	case "":
		return f.Name
	}
	return tag
}

// fieldKind reports a type FieldValue prints: a scalar, or a list or a map of
// scalars.
func fieldKind(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		return scalarKind(t.Elem())
	case reflect.Map:
		return t.Key().Kind() == reflect.String && scalarKind(t.Elem())
	}
	return scalarKind(t)
}

func scalarKind(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.String, reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return true
	}
	return false
}

func fieldText(v reflect.Value) (string, bool) {
	if !fieldKind(v.Type()) {
		return "", false
	}
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		parts := make([]string, 0, v.Len())
		for i := 0; i < v.Len(); i++ {
			parts = append(parts, scalarText(v.Index(i)))
		}
		return strings.Join(parts, ","), true
	case reflect.Map:
		keys := make([]string, 0, v.Len())
		for _, k := range v.MapKeys() {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+scalarText(v.MapIndex(reflect.ValueOf(k).Convert(v.Type().Key()))))
		}
		return strings.Join(parts, ","), true
	}
	return scalarText(v), true
}

func scalarText(v reflect.Value) string {
	switch v.Kind() {
	case reflect.String:
		return v.String()
	case reflect.Bool:
		return strconv.FormatBool(v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10)
	case reflect.Float32, reflect.Float64:
		return strconv.FormatFloat(v.Float(), 'f', -1, 64)
	}
	return ""
}
