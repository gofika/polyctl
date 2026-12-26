package gcp

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/config"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// A GCP command works on the enabled projects of its account, or on the
// one project --project pins. A scope is one account and one project of
// it; lookups that search several accounts search their scopes.

// projectFlag is the value of --project: a project id, checked as it is
// set.
type projectFlag struct{ v *string }

func (f projectFlag) String() string {
	if f.v == nil {
		return ""
	}
	return *f.v
}
func (f projectFlag) Type() string { return "string" }
func (f projectFlag) Set(s string) error {
	s = strings.TrimSpace(s)
	if err := checkProjectID(s); err != nil {
		return err
	}
	*f.v = s
	return nil
}

// projectFlagHelp is the usage text of --project.
const projectFlagHelp = "project of this call: the only one read, and where a create goes; may be a disabled one"

// addProjectFlag adds --project to a command and everything below it.
func addProjectFlag(rt *app.Runtime, cmd *cobra.Command) {
	rt.Flags.Project = ""
	cmd.PersistentFlags().Var(projectFlag{&rt.Flags.Project}, "project", projectFlagHelp)
}

// pinnedProject is the project of --project, "" when the flag was not
// given.
func pinnedProject(rt *app.Runtime) string { return strings.TrimSpace(rt.Flags.Project) }

// emptyProject ends the title of a list read from the inventory that has
// no rows: it names the project of --project, which the rows would say
// (listTitle does so for the lists read live).
func emptyProject(rt *app.Runtime, rows int) string {
	if pin := pinnedProject(rt); pin != "" && rows == 0 {
		return ", project " + pin
	}
	return ""
}

// accountMeta returns the home project and the disabled projects of a
// profile's gcp account, from the config.
func accountMeta(rt *app.Runtime, profile string) (home string, disabled []string, err error) {
	cfg, err := rt.Config()
	if err != nil {
		return "", nil, err
	}
	a, err := cfg.Account(profile, platform.GCP)
	if err != nil {
		return "", nil, platform.Unanswered(fmt.Errorf("%w: %v", platform.ErrNotFound, err))
	}
	return strings.TrimSpace(a.Metadata[metaProject]), disabledProjects(a.Metadata), nil
}

// homeProject is the home project of a profile's gcp account (see
// projects.go), "" when the account cannot be read: the project of a row
// stored before rows carried their project.
func homeProject(rt *app.Runtime, profile string) string {
	home, _, _ := accountMeta(rt, profile)
	return home
}

// pinDisabled reports whether --project names a disabled project of the
// profile: one the inventory does not hold, read live. It reads the
// config alone.
func pinDisabled(rt *app.Runtime, profile string) bool {
	pin := pinnedProject(rt)
	if pin == "" {
		return false
	}
	_, disabled, err := accountMeta(rt, profile)
	return err == nil && slices.Contains(disabled, pin)
}

// pinUnheld reports whether --project names a project that has to be
// read live because the inventory holds nothing of it. A command calls it
// only then. Such a project is one the syncs of the profile do not cover
// (the credentials reach it without listing it, or cannot list at all),
// one that is empty, or one in which the API is not enabled: a sync over
// the enabled projects skips that last one, while a command on the
// project named with --project keeps its answer (exit code 3). Reading
// it live tells them apart. With --offline nothing is asked.
func pinUnheld(rt *app.Runtime) bool {
	return pinnedProject(rt) != "" && !rt.Flags.Offline
}

// keepProject reports whether a cached row of project (empty: the home
// project of the account, for rows stored before they carried it) is in
// the scope of the call: the pinned project with --project, any project
// that is not disabled without it.
//
// A row of a disabled project is out of scope: the project may have been
// disabled (a new login, an edited config.yaml) while the set that holds
// the row is still fresh, and a command must not find, let alone change,
// a resource of a project the account was taken off. This reads the
// config alone, so it holds with --offline too.
func keepProject(rt *app.Runtime, profile, project string) bool {
	def, disabled, err := accountMeta(rt, profile)
	if project == "" {
		project = def
	}
	if pin := pinnedProject(rt); pin != "" {
		return project == pin
	}
	return err != nil || !slices.Contains(disabled, project)
}

// scope is one account and one of its projects. c, when set, is the
// opened client of the account: the scopes of one account share it, so
// that the account is opened, and its projects are asked, once.
type scope struct {
	profile string
	project string
	c       *client
	// err is why the account cannot be read (opening it or listing its
	// projects failed): openScope returns it, so a walk asks it like any
	// other scope (see misses).
	err error
}

func (s scope) String() string { return placeOf(s.profile, s.project, "").String() }

// placeOf is the place of something in a project: in a zone or a region of
// it, or in neither (location "" or "global").
func placeOf(profile, project, location string) platform.Target {
	t := platform.Target{Platform: platform.GCP, Profile: profile, Project: project}
	switch {
	case location == "" || location == "global":
	case zoneNameRE.MatchString(location):
		t.Zone = location
	default:
		t.Region = location
	}
	return t
}

// zoneNameRE matches a zone (us-central1-a, the AI zone us-central1-ai1a),
// not a region (us-central1): a zone ends in a letter, a region in a digit.
var zoneNameRE = regexp.MustCompile(`-[a-z0-9]*[a-z]$`)

// at is the place of something in the project of c, in a zone or a region
// of it ("" for neither), as messages and reports name it.
func (c *client) at(location string) platform.Target {
	profile := ""
	if c.cov != nil {
		profile = c.cov.profile
	}
	return placeOf(profile, c.project, location)
}

// warnUnread says what a list could not read at a place, when there is
// anything: its rows are not all there are.
func warnUnread(rt *app.Runtime, at fmt.Stringer, unread []string) {
	if len(unread) > 0 {
		rt.Infof("warning: %s: could not be read: %s", at, strings.Join(unread, ", "))
	}
}

// placed adds the project of c to an error that does not name it.
func (c *client) placed(err error) error {
	at := c.at("").String()
	if err == nil || strings.Contains(err.Error(), at) {
		return err
	}
	return fmt.Errorf("%w (%s)", err, at)
}

// gcpScopes returns the scopes of the call: every enabled project of
// every GCP account selected by --profile, or, with --project, that
// project in each of them.
func gcpScopes(ctx context.Context, rt *app.Runtime) ([]scope, error) {
	accounts, err := gcpAccounts(rt)
	if err != nil {
		return nil, err
	}
	return scopesOf(ctx, rt, accounts)
}

// scopesOf opens each account once and returns one scope for every
// project its lists read (sweep). With several accounts, one that cannot
// be opened or whose projects cannot be listed is a scope holding the
// error (scope.err).
func scopesOf(ctx context.Context, rt *app.Runtime, accounts []config.AccountRef) ([]scope, error) {
	var out []scope
	for _, a := range accounts {
		c, err := openProfile(ctx, rt, a.Profile)
		var projects []string
		if err == nil {
			projects, err = c.sweep(ctx)
		}
		if err != nil {
			if !app.GoesOnWithout(err, len(accounts)) {
				return nil, err
			}
			out = append(out, scope{profile: a.Profile, err: err})
			continue
		}
		for _, p := range projects {
			out = append(out, scope{profile: a.Profile, project: p, c: c})
		}
	}
	return out, nil
}

// misses collects the scopes a walk over several of them could not read:
// each one is a warning, and the first is why the walk cannot tell where
// something is when no other scope holds it (app.GoesOnWithout). With one
// scope, its failure ends the walk.
type misses struct {
	rt     *app.Runtime
	scopes int
	first  error
}

// add records err, the failure to read sc. It returns err when the walk
// ends with it, nil when the walk goes on.
func (m *misses) add(sc fmt.Stringer, err error) error {
	if !app.GoesOnWithout(err, m.scopes) {
		return err
	}
	m.rt.Infof("warning: %s: %v", sc, err)
	if m.first == nil {
		m.first = fmt.Errorf("%s: %w", sc, err)
	}
	return nil
}

// openScope returns the client of a scope: the client of its account
// moved to its project, opened here when the scope does not carry it. A
// scope of an account that could not be opened returns why.
func openScope(ctx context.Context, rt *app.Runtime, s scope) (*client, error) {
	if s.err != nil {
		return nil, s.err
	}
	c := s.c
	if c == nil {
		var err error
		if c, err = openProfile(ctx, rt, s.profile); err != nil {
			return nil, err
		}
	}
	return c.inProject(s.project), nil
}

// walkScopes reads every scope of the call (gcpScopes) with read, which
// returns what it found in the project of c. plural names the resource for
// the error of --offline ("disks are read live"). A project in which the
// API is not enabled is skipped with a note, unless --project named it;
// with several scopes, one that cannot be read is a warning, and missed is
// why: a lookup that then finds nothing cannot tell where the resource is.
// searched names the scopes read.
func walkScopes[T any](ctx context.Context, rt *app.Runtime, plural string, read func(ctx context.Context, c *client, sc scope) ([]T, error)) (hits []T, searched []string, missed error, err error) {
	if rt.Flags.Offline {
		return nil, nil, nil, fmt.Errorf("%w: %s are read live", app.ErrOffline, plural)
	}
	if rt.Flags.Profile != "" {
		if _, err := gcpProfile(rt); err != nil {
			return nil, nil, nil, err
		}
	}
	scopes, err := gcpScopes(ctx, rt)
	if err != nil {
		return nil, nil, nil, err
	}
	m := misses{rt: rt, scopes: len(scopes)}
	for _, sc := range scopes {
		searched = append(searched, sc.String())
		c, err := openScope(ctx, rt, sc)
		if err != nil {
			if err := m.add(sc, err); err != nil {
				return nil, nil, nil, err
			}
			continue
		}
		got, err := read(ctx, c, sc)
		if err != nil {
			if !c.pinned && isAPIDisabled(err) {
				c.noteOff(c.project, err)
				continue
			}
			if err := m.add(sc, err); err != nil {
				return nil, nil, nil, fmt.Errorf("%w (%s)", err, sc)
			}
			continue
		}
		hits = append(hits, got...)
	}
	flushScopes(scopes)
	return hits, searched, m.first, nil
}

// unreached collects the scopes (regions, zones) the aggregated lists of a
// walk over scopes could not reach, warning of each. A lookup that finds
// nothing cannot tell then whether what it looks for is in one of them.
type unreached []string

// add warns of the scopes of sc that unreachable names, and keeps them.
func (u *unreached) add(rt *app.Runtime, sc scope, unreachable []string) {
	if len(unreachable) == 0 {
		return
	}
	rt.Infof("warning: %s: unreachable scopes: %s", sc, strings.Join(unreachable, ", "))
	u.keep(sc, unreachable)
}

// keep keeps the scopes of sc that unread names, for a caller that warns
// of them itself.
func (u *unreached) keep(sc scope, unread []string) {
	if len(unread) > 0 {
		*u = append(*u, strings.Join(unread, ", ")+" of "+sc.String())
	}
}

// err is why a lookup that found nothing cannot tell where to look, nil
// when every scope was read.
func (u unreached) err() error {
	if len(u) == 0 {
		return nil
	}
	return fmt.Errorf("%s could not be reached", strings.Join(u, "; "))
}

// flushScopes tells, once per account, the projects a walk over scopes
// skipped because an API is not enabled in them (noteOff).
func flushScopes(scopes []scope) {
	for _, s := range scopes {
		flushOffNotes(string(platform.GCP) + "/" + s.profile)
	}
}

// scopeLabels names scopes for a message: "gcp/a, project p1; gcp/a,
// project p2".
func scopeLabels(scopes []scope) string {
	names := make([]string, 0, len(scopes))
	for _, s := range scopes {
		names = append(names, s.String())
	}
	return strings.Join(names, "; ")
}

// regionFlags are the flags that choose among the scopes of a regional or
// global resource.
const regionFlags = "--region <r> or --global"

// cand is one candidate of an ambiguous lookup: where it is and what tells
// it from the others.
type cand struct {
	profile string
	project string
	// where is the zone or region of the candidate, "global" for a global
	// one, "" when the kind has no location.
	where string
	// id and detail tell the candidates apart beyond their place: the
	// numeric id, the status, the DNS name.
	id, detail string
}

func (c cand) String() string {
	// "regional, us-central1" and "zone us-central1-a" are a region and a
	// zone of the place.
	where := strings.TrimPrefix(strings.TrimPrefix(c.where, "regional, "), "zone ")
	s := placeOf(c.profile, c.project, where).String()
	if where == "global" {
		s += ", global"
	}
	var extra []string
	for _, v := range []string{c.id, c.detail} {
		if v != "" {
			extra = append(extra, v)
		}
	}
	if len(extra) > 0 {
		s += " (" + strings.Join(extra, ", ") + ")"
	}
	return s
}

// ambiguous is the error of a lookup that found ref in several places:
// every candidate, and the flags that choose one. Only the flags whose
// value differs among the candidates are named: --profile, --project and
// locFlag (the flag of the location: "--zone <zone>", "--region <r> or
// --global"); alt is another way to name one ("the instance id").
//
// The interactive flow turns it into a pick (app.OneOf); the
// non-interactive flow returns it (exit code 5).
func ambiguous(what, ref string, cands []cand, locFlag, alt string) *app.AmbiguousError {
	distinct := func(get func(cand) string) bool {
		for _, c := range cands[1:] {
			if get(c) != get(cands[0]) {
				return true
			}
		}
		return false
	}
	var flags []string
	if distinct(func(c cand) string { return c.profile }) {
		flags = append(flags, "--profile <name>")
	}
	if distinct(func(c cand) string { return c.project }) {
		flags = append(flags, "--project <id>")
	}
	if locFlag != "" && distinct(func(c cand) string { return c.where }) {
		flags = append(flags, locFlag)
	}
	hint := "pass " + strings.Join(flags, " or ")
	switch {
	case len(flags) == 0 && alt != "":
		hint = "pass " + alt
	case len(flags) == 0:
		hint = "name it by what tells the candidates apart"
	case alt != "":
		hint += ", or " + alt + ","
	}
	names := make([]string, 0, len(cands))
	for _, c := range cands {
		names = append(names, c.String())
	}
	return &app.AmbiguousError{What: fmt.Sprintf("%s %q", what, ref), Candidates: names, Hint: hint + " to choose"}
}

// locateProject finds the project of a resource that a command names
// without its project (a firewall rule, a network, a certificate): c is
// the client of the account, exists tells whether a project holds it.
//
// With one project to look in (one enabled, or --project) nothing is
// asked of the API: the client of that project is returned and the command
// reports a missing resource as it always did. With several, every one is
// asked: one holder is used, several are ambiguous (a pick in the
// interactive flow, exit code 5 otherwise, naming --project), none is not
// found, naming the projects searched. exists runs for several projects at
// the same time.
func locateProject(ctx context.Context, rt *app.Runtime, c *client, profile, what, name string, exists func(ctx context.Context, pc *client) (bool, error)) (*client, error) {
	projects, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	if len(projects) == 1 {
		return c.inProject(projects[0]), nil
	}
	found, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]*client, error) {
		if ok, err := exists(ctx, pc); err != nil || !ok {
			return nil, err
		}
		return []*client{pc}, nil
	})
	if err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%w: %s %q in the enabled projects of gcp/%s (%s)", platform.ErrNotFound, what, name, profile, projectNames(projects))
	case 1:
		return found[0], nil
	}
	sort.Slice(found, func(i, j int) bool { return found[i].project < found[j].project })
	cands := make([]cand, 0, len(found))
	for _, f := range found {
		cands = append(cands, cand{profile: profile, project: f.project})
	}
	return app.OneOf(rt, ambiguous(what, name, cands, "", ""), found, func(f *client) string {
		return prompt.Cells(name, "project "+f.project, "gcp/"+profile)
	})
}

// heldInProfile is the live lookup of app.Runtime.ProfileFinding on GCP:
// whether an enabled project of the profile ProfileFor gives (or the one
// of --project) holds what exists tells.
func heldInProfile(rt *app.Runtime, exists func(ctx context.Context, pc *client) (bool, error)) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		c, _, err := openGCP(ctx, rt)
		if err != nil {
			return false, err
		}
		found, err := sweepProjects(ctx, c, func(ctx context.Context, pc *client) ([]bool, error) {
			if ok, err := exists(ctx, pc); err != nil || !ok {
				return nil, err
			}
			return []bool{true}, nil
		})
		return len(found) > 0, err
	}
}

// openHolder is openGCP for a command on what named name, which exists
// tells for one project (kinds: the inventory kinds that may hold it):
// the profile is the one that holds it (rt.ProfileFinding), so that with
// several profiles nothing asks for one. Without a name it is openGCP's.
func openHolder(ctx context.Context, rt *app.Runtime, what, name string, exists func(ctx context.Context, pc *client) (bool, error), kinds ...platform.ResourceType) (*client, string, error) {
	if rt.Flags.Offline {
		return nil, "", app.ErrOffline
	}
	if name != "" {
		if _, err := rt.ProfileFinding(ctx, platform.GCP, what, name, heldInProfile(rt, exists), kinds...); err != nil {
			return nil, "", err
		}
	}
	return openGCP(ctx, rt)
}

// openEnsuring is openHolder for an ensure: when no profile holds what
// named name, the profile is the one a create goes to
// (rt.ProfileEnsuring).
func openEnsuring(ctx context.Context, rt *app.Runtime, what, name string, exists func(ctx context.Context, pc *client) (bool, error), kinds ...platform.ResourceType) (*client, string, error) {
	if rt.Flags.Offline {
		return nil, "", app.ErrOffline
	}
	if name != "" {
		if _, err := rt.ProfileEnsuring(ctx, platform.GCP, what, name, heldInProfile(rt, exists), kinds...); err != nil {
			return nil, "", err
		}
	}
	return openGCP(ctx, rt)
}

// notFoundIs turns a "not found" of get into "does not exist" for
// locateProject: (false, nil).
func notFoundIs(err error) (bool, error) {
	switch {
	case err == nil:
		return true, nil
	case absent(err):
		return false, nil
	}
	return false, err
}

// chooseListProject asks, in the interactive flow, which project a pick
// without a name lists from, when several are enabled. With one project,
// with --project and in the non-interactive flow nothing is asked: the
// first enabled project is used.
func chooseListProject(ctx context.Context, rt *app.Runtime, c *client, profile string) (*client, error) {
	projects, err := c.sweep(ctx)
	if err != nil {
		return nil, err
	}
	if len(projects) < 2 || !rt.Interactive() {
		return c.inProject(projects[0]), nil
	}
	opts := make([]prompt.Option, 0, len(projects))
	for _, p := range projects {
		opts = append(opts, prompt.Option{Label: prompt.Cells(p), Value: p})
	}
	p, err := rt.Choose(app.Choice{Title: "Project", Options: opts, Arg: "--project", What: "enabled project of gcp/" + profile})
	if err != nil {
		return nil, err
	}
	return c.inProject(p), nil
}

// newProject moves c to the project something new is created in (what:
// "the new instance"), app.ChoosePlace: c as it is when --project pins it,
// else the only enabled project of the account, else the one chosen from
// a list on a terminal; several in scripts are exit code 5.
func newProject(ctx context.Context, rt *app.Runtime, c *client, what string) (*client, error) {
	if c.pinned {
		return c, nil
	}
	projects, err := c.enabledProjects(ctx)
	if err != nil {
		return nil, err
	}
	visible, _, _ := c.visibleProjects(ctx)
	places := make([]app.Place, 0, len(projects))
	for _, id := range projects {
		name := ""
		for _, v := range visible {
			if v.ProjectId == id && v.Name != id {
				name = v.Name
			}
		}
		places = append(places, app.Place{ID: id, Name: name})
	}
	p, err := rt.ChoosePlace(app.PlaceChoice{Noun: "project", Login: c.accountLabel(), Flag: "--project <id>", For: what, Places: places})
	if err != nil {
		return nil, err
	}
	return c.inProject(p.ID), nil
}

// ensureProject moves c to the project of an ensure: the enabled project
// that holds name (exists tells, locateProject), else, for something that
// does not exist yet, the project a create goes to (newProject). With
// --project it is that project.
func ensureProject(ctx context.Context, rt *app.Runtime, c *client, profile, what, name string, exists func(ctx context.Context, pc *client) (bool, error)) (*client, error) {
	if c.pinned {
		return c, nil
	}
	pc, err := locateProject(ctx, rt, c, profile, what, name, exists)
	if absent(err) {
		return newProject(ctx, rt, c, "the new "+what)
	}
	return pc, err
}
