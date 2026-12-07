package aws

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
	"github.com/gofika/polyctl/internal/prompt"
)

// keyPairCmd is `aws ec2 key-pair`: list, import and ensure. There is no
// delete on purpose: a key pair may still be bound to running instances.
func keyPairCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key-pair",
		Short: "List and import the SSH key pairs of EC2",
		Long: help(docKeyPairs,
			`Manage EC2 key pairs: the SSH public keys AWS puts on a new instance.`,
			`Start here:
  polyctl aws ec2 key-pair list             list the key pairs
  polyctl aws ec2 key-pair ensure [<name>]  import a key that is missing`,
			`A key pair belongs to one region: your default region, or --region. AWS
takes RSA and ED25519 public keys. polyctl never replaces or deletes a
key pair.`),
	}
	cmd.AddCommand(keyPairListCmd(rt), keyPairImportCmd(rt), keyPairEnsureCmd(rt))
	return cmd
}

func keyPairGrid(kps []keyPairInfo) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "TYPE", "FINGERPRINT", "CREATED"}, Empty: "no key pairs", Optional: []string{"TYPE", "FINGERPRINT", "CREATED"}}
	for _, k := range kps {
		g.Rows = append(g.Rows, []string{k.Name, k.Type, k.displayFingerprint(), k.Created})
	}
	return g
}

func keyPairListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the key pairs of a region",
		Long: help(docKeyPairs,
			`List the EC2 key pairs of your default region, with the type, the
fingerprint and the creation time of each.`,
			regionListHelp("key pairs", "--region always asks")),
		Example: `  polyctl aws ec2 key-pair list

  # another region, as JSON
  polyctl aws ec2 key-pair list --region eu-west-1 -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.AWS, func(cmd *cobra.Command, args []string) error {
			profName, err := rt.ProfileFor(platform.AWS)
			if err != nil {
				return err
			}
			kps := []keyPairInfo{}
			var view accountView
			fromInventory := false
			where := region
			if region != "" {
				if rt.Flags.Offline {
					return app.ErrOffline
				}
				c, _, err := openClient(cmd.Context(), rt)
				if err != nil {
					return err
				}
				// Every enabled account of the login, in that region.
				if kps, err = sweepAccounts(cmd.Context(), c, func(ctx context.Context, ac *client) ([]keyPairInfo, error) {
					got, err := ac.listKeyPairs(ctx, region)
					for i := range got {
						if got[i].Account == "" {
							got[i].Account = ac.ownerAccount(ctx)
						}
					}
					return got, err
				}); err != nil {
					return err
				}
				if kps == nil {
					kps = []keyPairInfo{}
				}
				view = viewOf(cmd.Context(), rt, profName, "")
				sortKeyPairs(kps)
			} else {
				set := inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResKeyPair}
				rows, cached, err := rt.EnsureSet(cmd.Context(), set, func(ctx context.Context) ([]platform.Resource, error) {
					c, err := openLogin(ctx, rt)
					if err != nil {
						return nil, err
					}
					where = c.region
					return c.Sync(ctx, platform.ResKeyPair)
				})
				if err != nil {
					return err
				}
				view = viewOf(cmd.Context(), rt, profName, "")
				for _, r := range rows {
					var k keyPairInfo
					if err := r.Decode(&k); err != nil {
						return fmt.Errorf("decode cached key pair %s: %w", r.ID, err)
					}
					if k.Account == "" {
						k.Account = rowAccount(r)
					}
					if !view.keep(k.Account) {
						continue
					}
					if where == "" {
						where = k.Region
					}
					kps = append(kps, k)
				}
				sortKeyPairs(kps)
				fromInventory = cached
			}
			title := ""
			switch {
			case len(kps) == 0 && where != "":
				rt.Infof("no key pairs in %s via aws/%s", where, profName)
			case len(kps) == 0:
				rt.Infof("no key pairs via aws/%s", profName)
			case region != "":
				title = listTitle(len(kps), "key pair", "key pairs", regionWhere(profName, region), false)
			default:
				title = listTitle(len(kps), "key pair", "key pairs", "aws/"+profName, fromInventory)
			}
			return rt.RenderTitled(title, kps, func() output.Grid {
				accounts := make([]string, len(kps))
				for i, k := range kps {
					accounts[i] = k.Account
				}
				return view.withAccounts(keyPairGrid(kps), accounts)
			})
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", listRegionFlag)
	return cmd
}

func sortKeyPairs(kps []keyPairInfo) {
	sort.Slice(kps, func(i, j int) bool { return kps[i].Name < kps[j].Name })
}

// storeKeyPair records a new key pair in the inventory, when it belongs to
// the region the inventory holds (the profile's region).
func storeKeyPair(ctx context.Context, rt *app.Runtime, c *client, profName string, k keyPairInfo) {
	if k.Region != c.region || k.KeyPairID == "" || !c.cacheable(ctx) {
		return
	}
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.AWS, Profile: profName, Type: platform.ResKeyPair}, c.stamp(ctx, []platform.Resource{k.resource()})[0], cfg.TTLFor(platform.ResKeyPair))
}

// keyPairTags are the tags of a new key pair: defaults.aws.tags.
func keyPairTags(rt *app.Runtime, profName string) (map[string]string, error) {
	cfg, err := rt.Config()
	if err != nil {
		return nil, err
	}
	tags, err := cfg.DefaultMap(profName, platform.AWS, "tags")
	if err != nil {
		return nil, app.UsageErrf("config.yaml: %v", err)
	}
	return tags, nil
}

// checkKeyPairName refuses a name AWS would refuse: empty, longer than 255
// characters, or not ASCII.
func checkKeyPairName(name string) error {
	if strings.TrimSpace(name) == "" {
		return app.UsageErrf("the key pair name is empty")
	}
	if len(name) > 255 {
		return app.UsageErrf("key pair name %q is longer than 255 characters", name)
	}
	for _, r := range name {
		if r < 0x20 || r > 0x7e {
			return app.UsageErrf("key pair name %q holds a character AWS does not accept (printable ASCII only)", name)
		}
	}
	return nil
}

func keyPairImportCmd(rt *app.Runtime) *cobra.Command {
	var keys app.KeyFlags
	var region string
	cmd := &cobra.Command{
		Use:   "import <name>",
		Short: "Import an SSH public key as a new key pair",
		Long: help(docKeyPairs,
			`Import an SSH public key as the new key pair <name>.`,
			`The key is --ssh-key-file <path>, or --ssh-key with the key itself. A
name that a key pair already has is refused: nothing is ever replaced.
To reuse the key pair that already holds a key, use "key-pair ensure".`,
			`On a terminal:
  A missing name is asked for. A missing key is chosen from
  ~/.ssh/*.pub, given as a path, or typed. When a key pair already
  holds the key, you choose between using it and importing again.`,
			`In scripts:
  The name and a key flag are required (exit code 2 without them).`),
		Example: `  polyctl aws ec2 key-pair import ops --ssh-key-file ~/.ssh/id_ed25519.pub

  # the key itself, in another region
  polyctl aws ec2 key-pair import ops --region eu-west-1 \
    --ssh-key "ssh-ed25519 AAAA... alice@laptop"`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := app.Arg(args, 0)
			if name != "" {
				if err := checkKeyPairName(name); err != nil {
					return err
				}
			}
			key, err := keys.PublicKey()
			if err != nil {
				return err
			}
			if key == nil && !rt.Interactive() {
				return app.UsageErrf("a public key is required: pass --ssh-key-file <path> or --ssh-key <public key>")
			}
			if key != nil {
				if err := key.CheckType(platform.AWSKeyTypes); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			if c, err = newAccount(cmd.Context(), rt, c, "the new key pair"); err != nil {
				return err
			}
			if region == "" {
				region = c.region
			}
			if key == nil || name == "" {
				var reuse *platform.KeyPair
				if key, name, reuse, err = askImport(cmd.Context(), rt, c, region, &keys, key, name); err != nil {
					return err
				}
				if reuse != nil {
					// The key is registered already and the user chose that
					// key pair: nothing is imported.
					rt.Infof("key pair %s already holds the key in %s via aws/%s; nothing imported", reuse.Name, region, prof.Name)
					return rt.RenderReport(platform.Report{Target: platform.Target{Platform: platform.AWS, Profile: prof.Name, Region: region},
						Changes: []platform.Change{{Resource: "key-pair/" + reuse.Name, Action: platform.Unchanged, ID: reuse.ID, Detail: "existing key pair holding the key"}}})
				}
			}
			target := platform.Target{Platform: platform.AWS, Profile: prof.Name, Region: region}
			change := platform.Change{Resource: "key-pair/" + name, Action: platform.Created, Detail: "import from " + key.Source + " (" + key.Summary() + ")"}
			// The dry run sends no request: the key was checked locally.
			if done, err := rt.WouldWrite(target, change); done || err != nil {
				return err
			}
			tags, err := keyPairTags(rt, prof.Name)
			if err != nil {
				return err
			}
			info, err := c.importKeyPair(cmd.Context(), region, name, key, tags)
			if err != nil {
				return err
			}
			storeKeyPair(cmd.Context(), rt, c, prof.Name, info)
			change.ID = info.KeyPairID
			rt.Infof("imported key pair %s (%s) in %s via aws/%s", name, info.KeyPairID, region, prof.Name)
			return rt.RenderReport(platform.Report{Target: target, Changes: []platform.Change{change}})
		},
	}
	app.AddPublicKeyFlags(cmd, &keys)
	cmd.Flags().StringVar(&region, "region", "", "region of the key pair, instead of your default region")
	return cmd
}

func keyPairEnsureCmd(rt *app.Runtime) *cobra.Command {
	var keys app.KeyFlags
	var region string
	cmd := &cobra.Command{
		Use:   "ensure [<name>]",
		Short: "Import an SSH public key unless a key pair already holds it",
		Long: help(docKeyPairs,
			`Make sure a key pair holds your SSH public key, without importing the
key twice. Running the command again changes nothing.`,
			`With a key (--ssh-key-file <path>, or --ssh-key with the key itself):
  - A key pair that already holds the key is used, under its own name,
    in the enabled account that has it.
  - Otherwise the key is imported as the key pair <name>.`,
			`With <name> alone, the key pair of that name is used if it exists.`,
			`On a terminal:
  You are asked for a missing name, for a missing key, and which key
  pair to use when several hold the key.`,
			`In scripts:
  - A key that no key pair holds needs <name>, and a key pair <name>
    that does not exist needs a key (exit code 2 without it).
  - A key that several key pairs hold needs <name> to choose one of
    them (exit code 5 without it).`,
			`A key pair <name> that holds another key is never replaced: the command
fails.`),
		Example: `  # use the key pair that holds this key, or import the key as ops
  polyctl aws ec2 key-pair ensure ops --ssh-key-file ~/.ssh/id_ed25519.pub

  # show what would happen, and import nothing
  polyctl aws ec2 key-pair ensure ops --ssh-key-file ~/.ssh/id_ed25519.pub \
    --dry-run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				keys.KeyPair = args[0]
				if err := checkKeyPairName(keys.KeyPair); err != nil {
					return err
				}
			}
			base := keyInputBase()
			base.NameFlag = "<name>"
			in, err := rt.KeyInput(&keys, base)
			if err != nil {
				return err
			}
			if in.Key != nil {
				if err := in.Key.CheckType(platform.AWSKeyTypes); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			// The profile that holds the key pair, else the one a new key
			// pair goes to.
			switch {
			case in.Name != "":
				_, err = rt.ProfileEnsuring(cmd.Context(), platform.AWS, "key pair", in.Name, heldInProfile(rt, keyPairNamed(in.Name, region)), platform.ResKeyPair)
			case in.Key != nil:
				_, err = rt.ProfileEnsuring(cmd.Context(), platform.AWS, "key pair holding the key", "key "+in.Key.FingerprintSHA256(), heldInProfile(rt, keyPairHolding(in, region)))
			}
			if err != nil {
				return err
			}
			c, prof, err := openClient(cmd.Context(), rt)
			if err != nil {
				return err
			}
			switch {
			case in.Name != "":
				c, err = ensureAccount(cmd.Context(), rt, c, "key pair", in.Name, keyPairNamed(in.Name, region))
			case in.Key != nil:
				c, err = keyHolderAccount(cmd.Context(), rt, c, in, region)
			default:
				c, err = newAccount(cmd.Context(), rt, c, "the key pair")
			}
			if err != nil {
				return err
			}
			if region == "" {
				region = c.region
			}
			target := platform.Target{Platform: platform.AWS, Profile: prof.Name, Region: region}
			lister := &keyPairLister{c: c, region: region}
			if in.Key != nil && in.Name != "" {
				// The key pair named on the command line must hold the key
				// when it exists: ensure never settles for another name
				// while the one asked for holds a different key.
				pairs, err := lister.ListKeyPairs(cmd.Context())
				if err != nil {
					return err
				}
				for _, kp := range pairs {
					if kp.Name != in.Name || in.Match.Match(in.Key, kp) {
						continue
					}
					if kp.PublicKey == nil {
						// Listed without its public key and with a fingerprint
						// that cannot be computed from the key (a key pair AWS
						// generated): whether it holds the key is unknown.
						return fmt.Errorf("%w: key pair %q exists in %s but AWS listed it without its public key, so it cannot be compared with the given key; to use it as it is, run ensure with <name> alone, otherwise choose another name (an existing key pair is never replaced)", platform.ErrInvalidInput, in.Name, region)
					}
					return fmt.Errorf("%w: key pair %q already exists in %s with a different public key; choose another name (an existing key pair is never replaced)", platform.ErrInvalidInput, in.Name, region)
				}
			}
			kp, err := platform.ResolveKeyPair(cmd.Context(), lister, in)
			if err != nil {
				return err
			}
			if kp.Create {
				if err := checkKeyPairName(kp.Name); err != nil {
					return err
				}
			}
			for _, n := range kp.Notes {
				rt.Infof("%s", n)
			}
			var tags map[string]string
			if kp.Create && !rt.DryRun() {
				if tags, err = keyPairTags(rt, prof.Name); err != nil {
					return err
				}
			}
			var plan platform.Plan
			plan.Add(kp.Step(func(ctx context.Context, name string, key *platform.PublicKey) (string, error) {
				info, err := c.importKeyPair(ctx, region, name, key, tags)
				if err != nil {
					return "", err
				}
				storeKeyPair(ctx, rt, c, prof.Name, info)
				return info.KeyPairID, nil
			}))
			return rt.Ensure(cmd.Context(), "aws.ec2.key-pair.ensure", target, &plan)
		},
	}
	app.AddPublicKeyFlags(cmd, &keys)
	cmd.Flags().StringVar(&region, "region", "", "region of the key pair, instead of your default region")
	return cmd
}

// askImport asks for what key-pair import misses in the interactive flow:
// the public key (key nil), from the usable ~/.ssh/*.pub files (those
// already registered marked), a path or the key typed, and the name (name
// ""), checked as it is typed against the key pairs of the region; no name
// is ever chosen for you. A key that a key pair of the region already
// holds is pointed out; choosing to use that key pair returns it as reuse,
// and nothing is to be imported.
func askImport(ctx context.Context, rt *app.Runtime, c *client, region string, keys *app.KeyFlags, key *platform.PublicKey, name string) (_ *platform.PublicKey, _ string, reuse *platform.KeyPair, err error) {
	base := keyInputBase()
	base.NameFlag = "<name>"
	in, err := rt.KeyInput(keys, base)
	if err != nil {
		return nil, "", nil, err
	}
	pairs, err := (&keyPairLister{c: c, region: region}).ListKeyPairs(ctx)
	if err != nil {
		return nil, "", nil, err
	}
	if key == nil {
		// A key already registered is pointed out, with the choice of
		// using that key pair instead of importing the key again.
		var reuse string
		if key, reuse, err = platform.AskNewKey(in, pairs, platform.KeyFromFile, name); err != nil {
			return nil, "", nil, err
		}
		if reuse != "" {
			for _, kp := range pairs {
				if kp.Name == reuse {
					return key, reuse, &kp, nil
				}
			}
		}
	}
	if name == "" {
		taken := map[string]bool{}
		for _, kp := range pairs {
			taken[kp.Name] = true
		}
		if name, err = rt.AskInput("<name>", "Name of the new key pair", "", func(v string) error {
			v = strings.TrimSpace(v)
			if err := checkKeyPairName(v); err != nil {
				return inline(err)
			}
			if taken[v] {
				return fmt.Errorf("key pair %q already exists in %s", v, region)
			}
			return nil
		}); err != nil {
			return nil, "", nil, err
		}
	}
	return key, name, nil, nil
}

// keyHolderAccount moves c to the account of an ensure given a key but no
// name: the enabled account whose key pairs (in region, else the region of
// the account) hold the key; several are a pick on a terminal and exit
// code 5 in scripts, naming --account; none is the account a new key pair
// goes to (newAccount).
func keyHolderAccount(ctx context.Context, rt *app.Runtime, c *client, in platform.KeyInput, region string) (*client, error) {
	if !c.multi() {
		return c, nil
	}
	holds := keyPairHolding(in, region)
	found, err := sweepAccounts(ctx, c, func(ctx context.Context, ac *client) ([]*client, error) {
		if ok, err := holds(ctx, ac); err != nil || !ok {
			return nil, err
		}
		return []*client{ac}, nil
	})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return newAccount(ctx, rt, c, "the key pair")
	}
	cands := make([]string, 0, len(found))
	for _, f := range found {
		cands = append(cands, c.label()+" account "+f.awsProfile+" ("+f.ownerAccount(ctx)+")")
	}
	amb := &app.AmbiguousError{What: "the key pair holding the key", Candidates: cands, Hint: "pass --account <aws-profile|account-id> to choose"}
	return app.OneOf(rt, amb, found, func(f *client) string {
		return prompt.Cells("account "+f.awsProfile, f.ownerAccount(ctx), c.label())
	})
}

// keyPairHolding tells whether the account of a client has a key pair
// holding the key of in, in region (else the region of the account).
func keyPairHolding(in platform.KeyInput, region string) func(ctx context.Context, ac *client) (bool, error) {
	return func(ctx context.Context, ac *client) (bool, error) {
		pairs, err := (&keyPairLister{c: ac, region: ac.regionOr(region)}).ListKeyPairs(ctx)
		if err != nil {
			return false, err
		}
		return slices.ContainsFunc(pairs, func(kp platform.KeyPair) bool { return in.Match.Match(in.Key, kp) }), nil
	}
}

// keyPairNamed tells whether the account of a client has a key pair named
// name in region (else the region of the account).
func keyPairNamed(name, region string) func(ctx context.Context, ac *client) (bool, error) {
	return func(ctx context.Context, ac *client) (bool, error) {
		kps, err := ac.listKeyPairs(ctx, ac.regionOr(region))
		return slices.ContainsFunc(kps, func(k keyPairInfo) bool { return k.Name == name }), err
	}
}
