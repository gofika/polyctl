package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
	"github.com/gofika/polyctl/internal/secrets"
)

// Secrets returns (once) the store of instance login credentials: sealed
// rows in the inventory database, with the data key in the credential
// store.
func (rt *Runtime) Secrets() (*secrets.Store, error) {
	if rt.secrets != nil {
		return rt.secrets, nil
	}
	db, err := rt.DB()
	if err != nil {
		return nil, err
	}
	st, err := rt.Creds()
	if err != nil {
		return nil, err
	}
	rt.secrets = secrets.New(db, st)
	return rt.secrets, nil
}

// PrepareSecrets makes sure credentials can be stored before an instance
// is created: the database opens and the data key exists (it is created
// on first use). A create that generates a password calls it before its
// first write, so that the password is never lost to a store that turns
// out to be unusable once the instance exists. It writes the data key, so
// a dry run must not call it.
func (rt *Runtime) PrepareSecrets() error {
	if rt.DryRun() {
		return nil
	}
	st, err := rt.Secrets()
	if err != nil {
		return err
	}
	return st.Ready()
}

// PasswordCommandLine is the command that shows the stored password of an
// instance, for notes: tree is the instance group ("aliyun ecs instance").
func PasswordCommandLine(tree, instance string) string {
	return "polyctl " + tree + " password " + instance
}

// SaveCredentials stores the login credentials of an instance a create
// made and shows them as ShowCredentials does. A dry run stores and shows
// nothing. When they cannot be stored, the interactive flow still shows
// them (with a warning, as they are shown only this once) and the command
// succeeds; the non-interactive flow, which never prints a password, fails
// with an error that says so (without the password) and what to do: hint,
// the PasswordCommand.Hint of the platform, given the instance id (nil:
// reset the password in the platform's console).
func (rt *Runtime) SaveCredentials(ctx context.Context, c secrets.Credentials, tree string, hint func(ref string) string) error {
	if rt.DryRun() {
		return nil
	}
	st, err := rt.Secrets()
	if err == nil {
		err = st.Put(ctx, c)
	}
	if err != nil {
		if rt.Interactive() && c.Password != "" {
			rt.Infof("warning: the credentials of instance %s could not be stored (%v): note them now, polyctl cannot show them again", label(c), err)
			rt.showCredentials(c, tree, false)
			return nil
		}
		advice := "reset the password in the platform's console"
		if hint != nil {
			advice = hint(instanceArg(c))
		}
		return fmt.Errorf("instance %s was created, but its login credentials could not be stored: %w; %s", label(c), err, advice)
	}
	rt.ShowCredentials(c, tree)
	return nil
}

// ShowCredentials tells the user the login of an instance after a create.
// In the interactive flow the user name and the password are printed,
// clearly labelled: on stdout when the output is a table, on stderr (the
// terminal) with -o json or -o yaml, so that stdout stays one document. In
// the non-interactive flow the password is never printed: a note on stderr
// names the user and the command that shows the password.
func (rt *Runtime) ShowCredentials(c secrets.Credentials, tree string) {
	if rt.DryRun() {
		return
	}
	rt.showCredentials(c, tree, true)
}

func (rt *Runtime) showCredentials(c secrets.Credentials, tree string, stored bool) {
	cmd := PasswordCommandLine(tree, instanceArg(c))
	if !rt.Interactive() {
		if c.Password == "" {
			rt.Infof("note: the Windows password of instance %s is not available yet; `%s` shows it once the instance has generated it (user %s)", label(c), cmd, c.User)
			return
		}
		rt.Infof("note: the Windows login of instance %s is stored encrypted in polyctl's database: user %s; `%s` shows the password", label(c), c.User, cmd)
		return
	}
	var w io.Writer = rt.Stdout
	if rt.format != output.Table && rt.format != "" {
		w = rt.Stderr
	}
	fmt.Fprintf(w, "\nWindows login of instance %s:\n", output.Clean(label(c)))
	fmt.Fprintf(w, "  user:     %s\n", c.User)
	if c.Password == "" {
		fmt.Fprintf(w, "  password: not available yet; `%s` shows it once the instance has generated it\n", cmd)
		return
	}
	fmt.Fprintf(w, "  password: %s\n", c.Password)
	if stored {
		fmt.Fprintf(w, "Stored encrypted in polyctl's database; `%s` shows it again.\n", cmd)
	}
}

// label names an instance in messages: "name (id)".
func label(c secrets.Credentials) string {
	if c.Name == "" || c.Name == c.InstanceID {
		return c.InstanceID
	}
	return c.Name + " (" + c.InstanceID + ")"
}

// instanceArg is how the password command is told the instance: its id,
// which is unique (names need not be).
func instanceArg(c secrets.Credentials) string { return c.InstanceID }

// ForgetCredentials removes the stored credentials of an instance after it
// was deleted, also those detached from the profile by a logout. It is best
// effort: a failure is a warning, the delete stands. A dry run removes
// nothing.
func (rt *Runtime) ForgetCredentials(ctx context.Context, ref secrets.Ref) {
	if rt.DryRun() {
		return
	}
	st, err := rt.Secrets()
	if err == nil {
		err = st.Forget(ctx, ref)
	}
	if err != nil {
		rt.Infof("warning: the stored credentials of deleted instance %s could not be removed: %v", ref.InstanceID, err)
	}
}

// InstanceLogin is the result of an `instance password` command.
type InstanceLogin struct {
	Instance  string      `json:"instance" yaml:"instance"`
	ID        string      `json:"id" yaml:"id"`
	User      string      `json:"user" yaml:"user"`
	Password  string      `json:"password" yaml:"password"`
	Platform  platform.ID `json:"platform" yaml:"platform"`
	Profile   string      `json:"profile" yaml:"profile"`
	Location  string      `json:"location" yaml:"location"`
	UpdatedAt time.Time   `json:"updated_at" yaml:"updated_at"`
}

// RenderLogin prints the login of an instance as the password command
// does: a table INSTANCE, USER, PASSWORD, or an InstanceLogin in json and
// yaml. Only the password command calls it: it prints the password in
// both flows.
func (rt *Runtime) RenderLogin(c secrets.Credentials) error {
	v := InstanceLogin{Instance: c.Name, ID: c.InstanceID, User: c.User, Password: c.Password,
		Platform: c.Platform, Profile: c.Profile, Location: c.Location, UpdatedAt: c.UpdatedAt}
	if v.Instance == "" {
		v.Instance = v.ID
	}
	return rt.Render(v, func() output.Grid {
		return output.Grid{Headers: []string{"INSTANCE", "USER", "PASSWORD"}, Rows: [][]string{{label(c), v.User, v.Password}}}
	})
}

// PasswordCommand describes the `instance password` command of a platform.
type PasswordCommand struct {
	Platform platform.ID
	// Tree is the instance group ("aliyun ecs instance").
	Tree string
	// LocationFlag is the flag that narrows the lookup to one location
	// ("region" or "zone"); "" registers none.
	LocationFlag string
	// Detail is the platform's paragraph of the help.
	Detail string
	// Retrieve, when set, fetches credentials the store cannot answer
	// with: no row for the instance (stored is nil), or a row whose
	// password is not known yet (an AWS password still being generated).
	// It returns an error wrapping platform.ErrNotFound when there is
	// nothing to fetch; its message, unless it is the bare sentinel, is
	// then the command's error (exit code 4). It is never called with
	// --offline. A password it returns is stored before it is shown.
	Retrieve func(ctx context.Context, profile, location, instance string, stored *secrets.Credentials) (*secrets.Credentials, error)
	// Hint, when set, replaces the advice of the "nothing stored" error
	// (reset the password in the platform's console) for instance ref.
	Hint func(ref string) string
	// Reset says the platform adds a --reset flag that sets a new password
	// through the platform (the help then says so).
	Reset bool
	// Project, when set, tells the project of a stored instance ("" when
	// it is not known) and Pinned the project the call names ("" for
	// none): a platform whose account spans several projects (Google
	// Cloud) stores credentials by location and id, so two projects may
	// hold an instance of one name in one location. A pinned project
	// leaves out the instances known to be of another one, and the
	// candidates of an ambiguous name show their project.
	Project func(ctx context.Context, profile, instanceID string) string
	Pinned  func() string
}

// pickStoredInstance asks, in the interactive flow, which instance with
// stored credentials of platform p (in location, "" for any) a command
// works on, among those of every profile (ListProfiles): its profile and
// its id. None is nothing to do.
func (rt *Runtime) pickStoredInstance(ctx context.Context, p platform.ID, location string) (profile, id string, err error) {
	profiles, err := rt.ListProfiles(p)
	if err != nil {
		return "", "", err
	}
	db, err := rt.DB()
	if err != nil {
		return "", "", err
	}
	var opts []prompt.Option
	for _, prof := range profiles {
		rows, err := db.ListSecrets(ctx, p, prof, location)
		if err != nil {
			return "", "", err
		}
		for _, r := range rows {
			// With several profiles an option names its profile.
			o := prompt.Option{Label: storedLabel(r.Name, r.InstanceID, r.Location, r.User), Value: r.InstanceID}
			if len(profiles) > 1 {
				o = prompt.Option{Label: storedLabel(r.Name, r.InstanceID, r.Location, r.User, string(p)+"/"+prof), Value: prof + "\x00" + r.InstanceID}
			}
			opts = append(opts, o)
		}
	}
	c := Choice{Title: "Instance", Options: opts, Arg: "<name|id>", What: "instance with stored credentials"}
	if len(opts) == 0 {
		c.Empty = NothingToDof("no stored credentials of %s instances in profile %s", p, strings.Join(profiles, ", "))
	}
	v, err := rt.Choose(c)
	if err != nil {
		return "", "", err
	}
	if profile, id, ok := strings.Cut(v, "\x00"); ok {
		return profile, id, nil
	}
	return profiles[0], v, nil
}

// storedProfile is the profile of a command on the stored credentials of
// the instance ref of platform p (in location, "" for any): with
// --profile, or one profile, that one; else the profile whose stored
// credentials hold ref (several: a pick on a terminal, exit code 5
// otherwise), else the profile whose inventory holds the instance
// (ProfileHolding).
func (rt *Runtime) storedProfile(ctx context.Context, st *secrets.Store, p platform.ID, location, ref string) (string, error) {
	profile, names, ok, err := rt.fixedProfile(p)
	if ok || err != nil {
		return profile, err
	}
	var hits []string
	for _, prof := range names {
		found, err := st.Find(ctx, p, prof, location, ref)
		if err != nil {
			return "", err
		}
		if len(found) > 0 {
			hits = append(hits, prof)
		}
	}
	if len(hits) > 0 {
		return rt.chooseHolder(p, ref, hits)
	}
	return rt.ProfileHolding(ctx, p, ref, platform.ResInstance)
}

// storedLabel shows an instance with stored credentials as the cells
// "win-1  i-1  cn-shanghai  user Administrator  <more>...", "-" for what is
// not known (the name of an instance that has none but its id).
func storedLabel(name, id, location, user string, more ...string) string {
	if name == id {
		name = ""
	}
	if user != "" {
		user = "user " + user
	}
	return prompt.Cells(append([]string{name, id, location, user}, more...)...)
}

// InstancePasswordCommand builds `<tree> password <name|id>`: it shows the
// Windows user name and password polyctl stored when it created the
// instance (table: INSTANCE, USER, PASSWORD; -o json / -o yaml: an object
// with instance, id, user, password, platform, profile, location and
// updated_at).
func InstancePasswordCommand(rt *Runtime, pc PasswordCommand) *cobra.Command {
	var location string
	paragraphs := []string{
		"Show the user name and the password of a Windows instance that polyctl\n" +
			"created. polyctl keeps the login encrypted on this machine; this command\n" +
			"decrypts and prints it.",
		"<name|id> is the name or the id of the instance. On a terminal, leave it\n" +
			"out to choose from the instances with a stored login.",
	}
	if pc.Detail != "" {
		paragraphs = append(paragraphs, pc.Detail)
	}
	// What tells instances of one name apart: the id, the location and,
	// where the platform has projects, the project.
	narrow := "pass the id"
	switch {
	case pc.LocationFlag != "" && pc.Project != nil:
		narrow += ", --" + pc.LocationFlag + " or --project <id>"
	case pc.LocationFlag != "":
		narrow += " or --" + pc.LocationFlag
	}
	paragraphs = append(paragraphs, "In scripts:\n"+
		"  - exit code 4: no login is stored for the instance\n"+
		"  - exit code 5: several instances with a stored login have that name;\n"+
		"    "+narrow)
	cmd := &cobra.Command{
		Use:   "password <name|id>",
		Short: "Show the stored login of a Windows instance",
		Long:  HelpText("docs/instances.md#windows-passwords", paragraphs...),
		Example: "  polyctl " + pc.Tree + " password win-1\n\n" +
			"  # as JSON, for a script\n" +
			"  polyctl " + pc.Tree + " password win-1 -o json",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 && rt.Interactive() {
				return nil
			}
			if len(args) != 1 || args[0] == "" {
				return UsageErrf("the instance name or id is required: %s", cmd.UseLine())
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			st, err := rt.Secrets()
			if err != nil {
				return err
			}
			ref := Arg(args, 0)
			var profile string
			if ref == "" {
				// The interactive flow offers the instances whose
				// credentials are stored, of every profile.
				if profile, ref, err = rt.pickStoredInstance(ctx, pc.Platform, location); err != nil {
					return err
				}
			} else if profile, err = rt.storedProfile(ctx, st, pc.Platform, location, ref); err != nil {
				return err
			}
			found, err := st.Find(ctx, pc.Platform, profile, location, ref)
			if err != nil {
				return err
			}
			// The project of each match, where the platform has projects.
			projects := map[string]string{}
			if pc.Project != nil {
				pin := ""
				if pc.Pinned != nil {
					pin = pc.Pinned()
				}
				kept := found[:0:0]
				for _, c := range found {
					p := pc.Project(ctx, profile, c.InstanceID)
					if pin != "" && p != "" && p != pin {
						continue
					}
					projects[c.InstanceID] = p
					kept = append(kept, c)
				}
				if len(found) > 0 && len(kept) == 0 {
					return fmt.Errorf("%w: no Windows credentials stored for instance %q in project %s of profile %s (they are stored for an instance of that name in another project)",
						platform.ErrNotFound, ref, pin, profile)
				}
				found = kept
			}
			if len(found) > 1 {
				cands := make([]string, 0, len(found))
				differ := false
				for _, c := range found {
					where := c.Location
					if p := projects[c.InstanceID]; p != "" {
						where = "project " + p + " " + where
					}
					cands = append(cands, c.InstanceID+" ("+where+")")
					if projects[c.InstanceID] != projects[found[0].InstanceID] {
						differ = true
					}
				}
				hint := "pass the instance id"
				if differ && pc.Pinned != nil {
					hint += ", --project"
				}
				if pc.LocationFlag != "" {
					hint += " or --" + pc.LocationFlag
				}
				amb := &AmbiguousError{What: "instance " + ref, Candidates: cands, Hint: hint}
				one, err := OneOfBy(rt, amb, found, func(c secrets.Credentials) string { return c.InstanceID }, func(c secrets.Credentials) string {
					project := ""
					if p := projects[c.InstanceID]; p != "" {
						project = "project " + p
					}
					return storedLabel(c.Name, c.InstanceID, c.Location, c.User, project)
				})
				if err != nil {
					return err
				}
				found = []secrets.Credentials{one}
			}
			var cur *secrets.Credentials
			if len(found) == 1 {
				cur = &found[0]
			}
			// notFound is the explanation Retrieve gave for having nothing
			// to fetch (a password not generated yet, no key to decrypt
			// it): it says more than the generic message.
			var notFound error
			if (cur == nil || cur.Password == "") && pc.Retrieve != nil && !rt.Flags.Offline {
				got, err := pc.Retrieve(ctx, profile, location, ref, cur)
				switch {
				case err == nil && got != nil:
					if got.Password != "" && (cur == nil || cur.Password != got.Password) {
						if err := st.Put(ctx, *got); err != nil {
							rt.Infof("warning: the retrieved credentials could not be stored: %v", err)
						}
					}
					cur = got
				case err != nil && !errors.Is(err, platform.ErrNotFound):
					return err
				case err != nil && err != platform.ErrNotFound: //nolint:errorlint // the bare sentinel carries no explanation
					notFound = err
				}
			}
			if notFound != nil && (cur == nil || cur.Password == "") {
				return notFound
			}
			if cur == nil {
				hint := "for another instance reset the password in the platform's console"
				if pc.Hint != nil {
					hint = pc.Hint(ref)
				}
				return fmt.Errorf("%w: no Windows credentials stored for instance %q in profile %s: polyctl stores them when it creates an instance with --os windows; %s",
					platform.ErrNotFound, ref, profile, hint)
			}
			if cur.Detached {
				rt.Infof("warning: these credentials of instance %s were stored for the %s account that was logged out of profile %s; the account now logged in there may be another one", cur.InstanceID, pc.Platform, profile)
			}
			if cur.Password == "" {
				return fmt.Errorf("%w: the Windows password of instance %s is not available yet (the instance generates it a few minutes after launch); run the command again later",
					platform.ErrNotFound, label(*cur))
			}
			return rt.RenderLogin(*cur)
		},
	}
	if pc.LocationFlag != "" {
		cmd.Flags().StringVar(&location, pc.LocationFlag, "", "look only at the instances of this "+pc.LocationFlag)
	}
	return cmd
}
