package aliyun

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/inventory"
	"github.com/gofika/polyctl/internal/output"
	"github.com/gofika/polyctl/internal/platform"
)

// keyPairNameMax is the longest key pair name ECS accepts; the shortest is
// 2 characters (InvalidKeyPairName.Malformed below that).
const (
	keyPairNameMin = 2
	keyPairNameMax = 128
)

// newKeyPairCmd is `aliyun ecs key-pair`: list, import and ensure. There is
// no delete on purpose: a key pair may still be bound to instances.
func newKeyPairCmd(rt *app.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "key-pair",
		Short: "List and import the SSH key pairs of ECS",
		Long: help(docKeyPairs,
			`Manage the SSH key pairs of ECS: the public keys that new Linux
instances are created with.`,
			`Start here:
  polyctl aliyun ecs key-pair list           list the key pairs
  polyctl aliyun ecs key-pair ensure <name>  use or import your key`,
			`A key pair belongs to one region: import a key in every region you
use it in. polyctl never replaces or deletes a key pair.`),
	}
	cmd.AddCommand(keyPairListCmd(rt), keyPairImportCmd(rt), keyPairEnsureCmd(rt))
	return cmd
}

// checkKeyPairName refuses a name ECS would refuse or read as a pattern.
func checkKeyPairName(name string) error {
	switch n := len([]rune(name)); {
	case strings.TrimSpace(name) == "":
		return app.UsageErrf("the key pair name is empty")
	case strings.Contains(name, "*"):
		return app.UsageErrf("key pair name %q holds *, which Alibaba Cloud reads as a wildcard", name)
	case n < keyPairNameMin:
		return app.UsageErrf("key pair name %q is too short (at least %d characters)", name, keyPairNameMin)
	case n > keyPairNameMax:
		return app.UsageErrf("key pair name %q is longer than %d characters", name, keyPairNameMax)
	}
	return nil
}

// keyPairImportErr maps the errors of ImportKeyPair: a taken name and a
// malformed name are invalid input (exit code 2), as on AWS; ensure
// resolves a taken name.
func keyPairImportErr(name, region string, err error) error {
	switch {
	case platform.HasErrorCode(err, errKeyPairExists):
		return fmt.Errorf("%w: key pair %q already exists in %s (it is never replaced): use `polyctl aliyun ecs key-pair ensure` to reuse the key pair that holds the key: %v", platform.ErrInvalidInput, name, region, err)
	case platform.HasErrorCode(err, errKeyPairMalformed):
		return fmt.Errorf("%w: key pair name %q is not accepted by Alibaba Cloud: %v", platform.ErrInvalidInput, name, err)
	}
	return err
}

func keyPairGrid(kps []keyPairInfo) output.Grid {
	g := output.Grid{Headers: []string{"NAME", "FINGERPRINT", "CREATED"}, Empty: "no key pairs", Optional: []string{"FINGERPRINT", "CREATED"}}
	for _, k := range kps {
		g.Rows = append(g.Rows, []string{k.Name, k.Fingerprint, k.Created})
	}
	return g
}

// storeKeyPair records a key pair in the inventory.
func storeKeyPair(ctx context.Context, rt *app.Runtime, profile string, k keyPairInfo) {
	account, ok := storeAccount(ctx, rt, profile)
	if !ok {
		return
	}
	k.Account = account
	db, err := rt.DB()
	if err != nil {
		return
	}
	cfg, _ := rt.Config()
	_ = db.Upsert(ctx, inventory.Set{Platform: platform.Aliyun, Profile: profile, Type: platform.ResKeyPair}, k.resource(), cfg.TTLFor(platform.ResKeyPair))
}

func keyPairListCmd(rt *app.Runtime) *cobra.Command {
	var region string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the key pairs of a region",
		Long: help(docKeyPairs,
			`List the key pairs of the region of your login, or of --region, with
their fingerprint and creation time.`,
			inventoryHelp("key pairs")),
		Example: `  polyctl aliyun ecs key-pair list

  # another region, as JSON
  polyctl aliyun ecs key-pair list --region cn-hongkong -o json`,
		Args: cobra.NoArgs,
		RunE: app.ListRunE(rt, platform.Aliyun, func(cmd *cobra.Command, args []string) error {
			prof, err := rt.ProfileFor(platform.Aliyun)
			if err != nil {
				return err
			}
			rows, cached, regions, err := regionalRows(cmd.Context(), rt, prof, region, platform.ResKeyPair, func(ctx context.Context, c *client, region string) ([]platform.Resource, error) {
				return c.keyPairResources(ctx, region)
			})
			if err != nil {
				return err
			}
			kps := []keyPairInfo{}
			for _, r := range rows {
				var k keyPairInfo
				if err := r.Decode(&k); err != nil {
					return fmt.Errorf("decode cached key pair %s: %w", r.ID, err)
				}
				kps = append(kps, k)
			}
			where := regionsLabel(regions)
			if len(kps) == 0 {
				rt.Infof("no key pairs in %s via aliyun/%s%s", where, prof, output.CacheNote(cached))
			} else {
				rt.Infof("%s in %s via aliyun/%s%s", output.Count(len(kps), "key pair", "key pairs"), where, prof, output.CacheNote(cached))
			}
			view := viewOf(cmd.Context(), rt, prof)
			return rt.Render(kps, func() output.Grid {
				accounts := make([]string, len(kps))
				for i, k := range kps {
					accounts[i] = k.Account
				}
				return view.withAccounts(keyPairGrid(kps), accounts)
			})
		}),
	}
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

func keyPairImportCmd(rt *app.Runtime) *cobra.Command {
	var keys app.KeyFlags
	var region string
	cmd := &cobra.Command{
		Use:   "import <name>",
		Short: "Import an SSH public key as a new key pair",
		Long: help(docKeyPairs,
			`Import an SSH public key as the key pair <name>. The key is
--ssh-key-file <path>, or --ssh-key with the key itself.`,
			`A name that is taken is refused, whatever key it holds: a key pair is
never replaced. "key-pair ensure" uses the key pair that already holds
the key instead of importing it twice.`,
			`On a terminal:
  A missing key is chosen from ~/.ssh/*.pub, named as a file or typed
  in, and a missing name is asked for. A key that a key pair already
  holds is pointed out: you use that key pair or import the key again.`,
			`In scripts:
  <name> and a key flag are required (exit code 2 without them).`),
		Example: `  polyctl aliyun ecs key-pair import ops --ssh-key-file ~/.ssh/id_ed25519.pub

  # the key itself, in another region
  polyctl aliyun ecs key-pair import alice --region cn-hongkong \
    --ssh-key "ssh-ed25519 AAAA... alice@laptop"`,
		Args: app.ArgsOrInteractive(rt, 1, nil),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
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
				if err := key.CheckType(platform.AliyunKeyTypes); err != nil {
					return err
				}
			}
			s, err := openECSScope(ctx, rt, region)
			if err != nil {
				return err
			}
			if key == nil || name == "" {
				// The interactive flow: the public key from ~/.ssh/*.pub
				// (those already registered marked), a path or typed in,
				// then the name, checked as it is typed against the key
				// pairs of the region; no name is ever chosen for you.
				var reuse *platform.KeyPair
				if key, name, reuse, err = askImport(ctx, rt, s, &keys, key, name); err != nil {
					return err
				}
				if reuse != nil {
					// The key is registered already and the user chose that
					// key pair: nothing is imported.
					rt.Infof("key pair %s already holds the key in %s; nothing imported", reuse.Name, s.where())
					return rt.RenderReport(platform.Report{Target: s.target(), Changes: []platform.Change{{Resource: "key-pair/" + reuse.Name,
						Action: platform.Unchanged, ID: reuse.Name, Detail: "existing key pair holding the key"}}})
				}
			}
			existing, err := s.c.listKeyPairs(ctx, s.region, name, "")
			if err != nil {
				return err
			}
			if len(existing) > 0 {
				return fmt.Errorf("%w: key pair %q already exists in %s (fingerprint %s; it is never replaced): use `polyctl aliyun ecs key-pair ensure` to reuse the key pair that holds the key", platform.ErrInvalidInput, name, s.where(), existing[0].Fingerprint)
			}
			change := platform.Change{Resource: "key-pair/" + name, Action: platform.Created, Detail: "import from " + key.Source + " (" + key.Summary() + ")"}
			if done, err := rt.WouldWrite(s.target(), change); done || err != nil {
				return err
			}
			info, err := s.c.importKeyPair(ctx, s.region, name, key)
			if err != nil {
				return keyPairImportErr(name, s.region, err)
			}
			storeKeyPair(ctx, rt, s.profile, info)
			change.ID = info.Name
			change.Attrs = map[string]string{"fingerprint": info.Fingerprint}
			rt.Infof("imported key pair %s (fingerprint %s) in %s", info.Name, info.Fingerprint, s.where())
			return rt.RenderReport(platform.Report{Target: s.target(), Changes: []platform.Change{change}})
		},
	}
	app.AddPublicKeyFlags(cmd, &keys)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

func keyPairEnsureCmd(rt *app.Runtime) *cobra.Command {
	var keys app.KeyFlags
	var region string
	cmd := &cobra.Command{
		Use:   "ensure [<name>]",
		Short: "Make sure a key pair holds your SSH public key",
		Long: help(docKeyPairs,
			`Make sure a key pair holds your SSH public key, without importing the
key twice. Running the command again changes nothing.`,
			`With a key (--ssh-key-file <path>, or --ssh-key with the key itself):
  - A key pair that already holds the key is used, under its own name.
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
			`The key pair is looked for in every enabled account: the account
that holds <name>, else the key, is used. A new key pair goes to the
account of --account; with several accounts it is chosen on a
terminal, and is exit code 5 in scripts.`,
			`A key pair <name> that holds another key is never replaced: the command
fails (exit code 2).`),
		Example: `  # use the key pair that holds this key, or import the key as ops
  polyctl aliyun ecs key-pair ensure ops \
    --ssh-key-file ~/.ssh/id_ed25519.pub

  # show what would happen, and import nothing
  polyctl aliyun ecs key-pair ensure ops \
    --ssh-key-file ~/.ssh/id_ed25519.pub --dry-run`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if len(args) == 1 {
				keys.KeyPair = args[0]
				if err := checkKeyPairName(keys.KeyPair); err != nil {
					return err
				}
			}
			in, err := rt.KeyInput(&keys, platform.KeyInput{NameFlag: "<name>", Match: platform.MatchByFingerprintMD5,
				AllowedTypes: platform.AliyunKeyTypes, MinNameLength: keyPairNameMin, CheckName: checkKeyPairName})
			if err != nil {
				return err
			}
			if in.Key != nil {
				if err := in.Key.CheckType(platform.AliyunKeyTypes); err != nil {
					return err
				}
			}
			if rt.Flags.Offline {
				return app.ErrOffline
			}
			s, err := openKeyPairEnsuring(ctx, rt, region, in)
			if err != nil {
				return err
			}
			_, step, err := resolveKeyPairStep(ctx, rt, s, in)
			if err != nil {
				return err
			}
			var plan platform.Plan
			plan.Add(step)
			return rt.Ensure(ctx, "aliyun.ecs.key-pair.ensure", s.target(), &plan)
		},
	}
	app.AddPublicKeyFlags(cmd, &keys)
	cmd.Flags().StringVar(&region, "region", "", regionFlag)
	return cmd
}

// openKeyPairEnsuring opens the scope of key-pair ensure: the profile and
// the account that hold the key pair in.Name names, else, without a name,
// a key pair holding in.Key (openEnsuring); for a key pair no account
// holds, those a new one goes to. Without either, the scope of a create
// (openECSScope).
func openKeyPairEnsuring(ctx context.Context, rt *app.Runtime, region string, in platform.KeyInput) (*ecsScope, error) {
	missing := func(kps []keyPairInfo, err error, what string, s *ecsScope) error {
		if err == nil && len(kps) == 0 {
			err = fmt.Errorf("%w: %s in %s", platform.ErrNotFound, what, s.where())
		}
		return err
	}
	switch {
	case in.Name != "":
		return openEnsuring(ctx, rt, region, "key pair", in.Name, func(ctx context.Context, s *ecsScope) error {
			kps, err := s.c.listKeyPairs(ctx, s.region, in.Name, "")
			return missing(kps, err, fmt.Sprintf("key pair %q", in.Name), s)
		}, platform.ResKeyPair)
	case in.Key != nil:
		fp := in.Key.FingerprintMD5Hex()
		return openEnsuring(ctx, rt, region, "key pair holding the key", "key "+fp, func(ctx context.Context, s *ecsScope) error {
			kps, err := s.c.listKeyPairs(ctx, s.region, "", fp)
			return missing(kps, err, "a key pair holding key "+fp, s)
		})
	}
	return openECSScope(ctx, rt, region)
}

// resolveKeyPairStep decides which key pair of the scope's region a
// command binds, existing first (platform.ResolveKeyPair), and returns the
// plan step that reports it or imports the key. A key pair named on the
// command line that holds another key is a usage error: it is never
// replaced, and the command never settles for another name meanwhile.
func resolveKeyPairStep(ctx context.Context, rt *app.Runtime, s *ecsScope, in platform.KeyInput) (platform.KeyPairPlan, platform.Step, error) {
	if in.Key != nil {
		if err := in.Key.CheckType(platform.AliyunKeyTypes); err != nil {
			return platform.KeyPairPlan{}, platform.Step{}, err
		}
	}
	if in.Key != nil && in.Name != "" {
		named, err := s.c.listKeyPairs(ctx, s.region, in.Name, "")
		if err != nil {
			return platform.KeyPairPlan{}, platform.Step{}, err
		}
		for _, kp := range named {
			if !in.Match.Match(in.Key, platform.KeyPair{Name: kp.Name, Fingerprint: kp.Fingerprint}) {
				return platform.KeyPairPlan{}, platform.Step{}, fmt.Errorf("%w: key pair %q already exists in %s with a different public key (fingerprint %s, the key's is %s); choose another name (an existing key pair is never replaced)",
					platform.ErrInvalidInput, in.Name, s.where(), kp.Fingerprint, in.Key.FingerprintMD5Hex())
			}
		}
	}
	lister := &keyPairLister{c: s.c, region: s.region, key: in.Key, name: in.Name}
	if in.Key == nil && in.Interactive {
		// A key may be asked for: it is compared with every key pair of
		// the region, which the whole listing holds (the named one too).
		lister.name = ""
	}
	kp, err := platform.ResolveKeyPair(ctx, lister, in)
	if err != nil {
		return platform.KeyPairPlan{}, platform.Step{}, err
	}
	if kp.Create {
		if err := checkKeyPairName(kp.Name); err != nil {
			return platform.KeyPairPlan{}, platform.Step{}, err
		}
	}
	for _, n := range kp.Notes {
		rt.Infof("%s", n)
	}
	step := kp.Step(func(ctx context.Context, name string, key *platform.PublicKey) (string, error) {
		info, err := s.c.importKeyPair(ctx, s.region, name, key)
		if platform.HasErrorCode(err, errKeyPairExists) {
			// Imported meanwhile by someone else: fine when it holds the key.
			named, lerr := s.c.listKeyPairs(ctx, s.region, name, "")
			if lerr == nil && len(named) == 1 && named[0].Fingerprint == key.FingerprintMD5Hex() {
				storeKeyPair(ctx, rt, s.profile, named[0])
				return name, nil
			}
			return "", fmt.Errorf("%w: key pair %q was created meanwhile with a different public key: %v", platform.ErrInvalidInput, name, err)
		}
		if err != nil {
			return "", keyPairImportErr(name, s.region, err)
		}
		storeKeyPair(ctx, rt, s.profile, info)
		return info.Name, nil
	})
	return kp, step, nil
}

// askImport asks for what key-pair import misses in the interactive flow:
// the public key (key nil: a ~/.ssh/*.pub file, another file or the key
// typed) and the name (name ""). A key that a key pair of the region
// already holds is pointed out; choosing to use that key pair returns it
// as reuse, and nothing is to be imported.
func askImport(ctx context.Context, rt *app.Runtime, s *ecsScope, keys *app.KeyFlags, key *platform.PublicKey, name string) (_ *platform.PublicKey, _ string, reuse *platform.KeyPair, err error) {
	in, err := rt.KeyInput(keys, platform.KeyInput{NameFlag: "<name>", Match: platform.MatchByFingerprintMD5,
		AllowedTypes: platform.AliyunKeyTypes, MinNameLength: keyPairNameMin, CheckName: checkKeyPairName})
	if err != nil {
		return nil, "", nil, err
	}
	pairs, err := (&keyPairLister{c: s.c, region: s.region}).ListKeyPairs(ctx)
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
				return fmt.Errorf("key pair %q already exists in %s", v, s.region)
			}
			return nil
		}); err != nil {
			return nil, "", nil, err
		}
	}
	return key, name, nil, nil
}
