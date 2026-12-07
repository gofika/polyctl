package cli

import (
	"sort"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/gofika/polyctl/internal/app"
)

// The --region of a lookup of an AWS or Alibaba Cloud instance, load
// balancer or ACM certificate says what is searched: every enabled
// account of every profile, as the lookup does, not the account of one
// profile.
func TestLookupRegionFlagsSayEveryProfile(t *testing.T) {
	rt := app.New(app.Flags{}, strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	cmds := visibleCommands(NewRoot(rt))
	paths := make([]string, 0, len(cmds))
	for p := range cmds {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	checked := 0
	for _, p := range paths {
		if !strings.HasPrefix(p, "polyctl aws ") && !strings.HasPrefix(p, "polyctl aliyun ") {
			continue
		}
		cmds[p].LocalFlags().VisitAll(func(f *pflag.Flag) {
			if f.Name != "region" {
				return
			}
			for _, lookup := range []string{"look for the instance ", "look for the load balancer ", "look the domain up "} {
				if !strings.HasPrefix(f.Usage, lookup) {
					continue
				}
				checked++
				if !strings.HasSuffix(f.Usage, "in every enabled account of every profile") {
					t.Errorf("%s --region: %q", p, f.Usage)
				}
			}
		})
	}
	if checked == 0 {
		t.Fatal("no lookup --region flag was checked")
	}
}
