package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A list that covers several sources (the profiles of a platform) prints
// one result of one shape however many sources answered: the rows of every
// source, in the order of the sources, each row carrying the fields that
// say where it comes from (its profile). See "Lists over several profiles"
// in docs/development.md.

// Listed is a list result that is an object around its rows, such as
// {"cached": true, "zones": [...]}. In a merged list (Rows) the rows are
// what ListRows returns, and the scalar fields of the object other than
// "profile" are copied onto each of its rows that does not have them: the
// object level is dropped.
type Listed interface {
	ListRows() any
}

// Field is a field that every row of a Part carries, first among its
// fields. A row that has the key already keeps its own value.
type Field struct {
	Key   string
	Value any
}

// Part is the result of one source of a merged list: a slice of rows, a
// Listed object, or a single row.
type Part struct {
	Fields []Field
	Value  any
}

// Rows is a list merged from parts: in json and yaml, one array of the
// rows of every part, in order, each row an object that starts with the
// fields of its part. A row that is not an object is printed as
// {<fields>, "value": <row>}.
type Rows []Part

// MarshalJSON prints the rows of every part as one json array.
func (r Rows) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('[')
	n := 0
	for _, p := range r {
		rows, fields, err := p.jsonRows()
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if n > 0 {
				b.WriteByte(',')
			}
			n++
			if err := writeJSONRow(&b, row, fields); err != nil {
				return nil, err
			}
		}
	}
	b.WriteByte(']')
	return b.Bytes(), nil
}

// jsonRows returns the rows of a part, encoded, and the fields each of
// them carries: the fields of the part, then the scalar fields of a Listed
// object.
func (p Part) jsonRows() ([]json.RawMessage, []jsonField, error) {
	var fields []jsonField
	for _, f := range p.Fields {
		raw, err := json.Marshal(f.Value)
		if err != nil {
			return nil, nil, err
		}
		fields = append(fields, jsonField{f.Key, raw})
	}
	value := p.Value
	if l, ok := value.(Listed); ok {
		whole, err := json.Marshal(nonNilSlice(value))
		if err != nil {
			return nil, nil, err
		}
		pairs, err := jsonObject(whole)
		if err != nil {
			return nil, nil, err
		}
		for _, kv := range pairs {
			if kv.key == "profile" || !jsonScalar(kv.raw) {
				continue
			}
			fields = append(fields, kv)
		}
		value = l.ListRows()
	}
	raw, err := json.Marshal(nonNilSlice(value))
	if err != nil {
		return nil, nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' {
		var rows []json.RawMessage
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, nil, err
		}
		return rows, fields, nil
	}
	return []json.RawMessage{raw}, fields, nil
}

type jsonField struct {
	key string
	raw json.RawMessage
}

// jsonScalar reports whether an encoded value is neither an object nor an
// array.
func jsonScalar(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] != '{' && raw[0] != '['
}

// jsonObject returns the fields of an encoded object in their order; nil
// for a value that is not an object.
func jsonObject(raw json.RawMessage) ([]jsonField, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	var out []jsonField
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("json object key %v", tok)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, jsonField{key, v})
	}
	return out, nil
}

// writeJSONRow writes row with the fields it does not have in front.
func writeJSONRow(b *bytes.Buffer, row json.RawMessage, fields []jsonField) error {
	row = bytes.TrimSpace(row)
	own, err := jsonObject(row)
	if err != nil {
		return err
	}
	isObject := len(row) > 0 && row[0] == '{'
	has := func(k string) bool {
		return slices.ContainsFunc(own, func(f jsonField) bool { return f.key == k })
	}
	b.WriteByte('{')
	n := 0
	for _, f := range fields {
		if isObject && has(f.key) {
			continue
		}
		if n > 0 {
			b.WriteByte(',')
		}
		n++
		key, _ := json.Marshal(f.key)
		b.Write(key)
		b.WriteByte(':')
		b.Write(f.raw)
	}
	if !isObject {
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"value":`)
		b.Write(row)
		b.WriteByte('}')
		return nil
	}
	rest := bytes.TrimSpace(row[1:])
	if n > 0 && len(rest) > 0 && rest[0] != '}' {
		b.WriteByte(',')
	}
	b.Write(rest)
	return nil
}

// MarshalYAML prints the rows of every part as one yaml sequence.
func (r Rows) MarshalYAML() (any, error) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, p := range r {
		rows, fields, err := p.yamlRows()
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			seq.Content = append(seq.Content, yamlRow(row, fields))
		}
	}
	return seq, nil
}

// yamlRows is jsonRows for yaml: rows and fields as nodes, the fields as
// key and value pairs.
func (p Part) yamlRows() ([]*yaml.Node, []*yaml.Node, error) {
	var fields []*yaml.Node
	for _, f := range p.Fields {
		var v yaml.Node
		if err := v.Encode(f.Value); err != nil {
			return nil, nil, err
		}
		fields = append(fields, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: f.Key}, &v)
	}
	value := p.Value
	if l, ok := value.(Listed); ok {
		var whole yaml.Node
		if err := whole.Encode(nonNilSlice(value)); err != nil {
			return nil, nil, err
		}
		if whole.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(whole.Content); i += 2 {
				k, v := whole.Content[i], whole.Content[i+1]
				if k.Value == "profile" || v.Kind != yaml.ScalarNode {
					continue
				}
				fields = append(fields, k, v)
			}
		}
		value = l.ListRows()
	}
	var n yaml.Node
	if err := n.Encode(nonNilSlice(value)); err != nil {
		return nil, nil, err
	}
	if n.Kind == yaml.SequenceNode {
		return n.Content, fields, nil
	}
	return []*yaml.Node{&n}, fields, nil
}

// yamlRow is row with the fields it does not have in front.
func yamlRow(row *yaml.Node, fields []*yaml.Node) *yaml.Node {
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	isObject := row.Kind == yaml.MappingNode
	has := func(k string) bool {
		for i := 0; isObject && i+1 < len(row.Content); i += 2 {
			if row.Content[i].Value == k {
				return true
			}
		}
		return false
	}
	for i := 0; i+1 < len(fields); i += 2 {
		if has(fields[i].Value) {
			continue
		}
		out.Content = append(out.Content, fields[i], fields[i+1])
	}
	if !isObject {
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "value"}, row)
		return out
	}
	out.Content = append(out.Content, row.Content...)
	return out
}

// GridPart is the table of one source of a merged list, and the value of
// the source column for its rows (the profile).
type GridPart struct {
	Value string
	Grid  Grid
}

// MergeGrids joins the tables of the parts of a merged list into one, in
// order. Its columns are those of the parts that have rows, each once.
// When the rows come from more than one source, the table starts with a
// context column, header, holding the value of the part of each row
// (PROFILE), and an ACCOUNT context column becomes a part of it
// (Grid.Under). When they come from one source the column is not added:
// the title of the list, or a list of one source, says it. A merged
// table without rows prints the Empty texts of the parts, each once.
func MergeGrids(header string, parts []GridPart) Grid {
	var withRows []GridPart
	var empties []string
	for _, p := range parts {
		if len(p.Grid.Rows) > 0 {
			withRows = append(withRows, p)
		}
		if e := p.Grid.Empty; e != "" && !slices.Contains(empties, e) {
			empties = append(empties, e)
		}
	}
	if len(withRows) == 0 {
		var g Grid
		if len(parts) > 0 {
			g = parts[0].Grid
		}
		g.Empty = strings.Join(empties, "; ")
		return g
	}
	var g Grid
	g.Empty = strings.Join(empties, "; ")
	add := func(list []string, items ...string) []string {
		for _, it := range items {
			if !slices.Contains(list, it) {
				list = append(list, it)
			}
		}
		return list
	}
	var sources []string
	for _, p := range withRows {
		g.Headers = add(g.Headers, p.Grid.Headers...)
		g.Context = add(g.Context, p.Grid.Context...)
		g.Optional = add(g.Optional, p.Grid.Optional...)
		g.Said = add(g.Said, p.Grid.Said...)
		for k, v := range p.Grid.Under {
			if g.Under == nil {
				g.Under = map[string]string{}
			}
			g.Under[k] = v
		}
		sources = add(sources, p.Value)
	}
	split := len(sources) > 1 && !slices.Contains(g.Headers, header)
	if split {
		g.Headers = append([]string{header}, g.Headers...)
		g.Context = add(g.Context, header)
		if slices.Contains(g.Context, "ACCOUNT") && g.Under["ACCOUNT"] == "" {
			if g.Under == nil {
				g.Under = map[string]string{}
			}
			g.Under["ACCOUNT"] = header
		}
	}
	for _, p := range withRows {
		at := make([]int, len(p.Grid.Headers))
		for i, h := range p.Grid.Headers {
			at[i] = slices.Index(g.Headers, h)
		}
		for _, r := range p.Grid.Rows {
			line := make([]string, len(g.Headers))
			for i, c := range r {
				if i < len(at) {
					line[at[i]] = c
				}
			}
			if split {
				line[0] = p.Value
			}
			g.Rows = append(g.Rows, line)
		}
	}
	return g
}
