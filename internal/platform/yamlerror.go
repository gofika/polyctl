package platform

import (
	"errors"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// goTypes are the names of polyctl's own types in the errors of the YAML
// decoder, which say nothing to who wrote the file.
var goTypes = regexp.MustCompile(` (?:not found in type|into) [\w\[\]*]*(?:platform|config)\.\w+`)

// YAMLProblem is an error of the YAML decoder in the words of the file:
// "line 3: unknown field typo".
func YAMLProblem(err error) string {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return strings.TrimPrefix(err.Error(), "yaml: ")
	}
	out := make([]string, 0, len(te.Errors))
	for _, e := range te.Errors {
		if strings.Contains(e, " not found in type ") {
			e = strings.Replace(e, ": field ", ": unknown field ", 1)
		}
		e = goTypes.ReplaceAllString(e, "")
		for _, w := range [][2]string{{"cannot unmarshal !!seq", "a list does not belong here"}, {"cannot unmarshal !!map", "a mapping does not belong here"}} {
			e = strings.Replace(e, w[0], w[1], 1)
		}
		e = strings.Replace(e, "cannot unmarshal !!", "cannot read this ", 1)
		out = append(out, e)
	}
	return strings.Join(out, "; ")
}
