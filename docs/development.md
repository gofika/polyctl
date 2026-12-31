# Development

How the code is organised, what the local inventory stores, and how to check and release changes.

- [Project layout](#project-layout)
- [Adding a platform](#adding-a-platform)
- [`inventory.db` schema](#inventorydb-schema)
- [Writing help](#writing-help)
- [Writing tables](#writing-tables)
- [Names polyctl chooses](#names-polyctl-chooses)
- [Local CI](#local-ci)
- [Releasing](#releasing)
- [Roadmap](#roadmap)

## Project layout

```text
cmd/polyctl/            main(): calls internal/cli.Main and exits with its code
internal/cli/           Cobra command tree (root, auth, dns, domain, cert, find, sync/inventory, platform mounts),
                        exit-code mapping
internal/app/           Runtime shared by all commands: config, credential store, inventory, profile selection,
                        domain and resource routing, cache policy, sync, --dry-run and change reports, --wait flags,
                        defaults and naming, hooks.on_failure, domain ns check, find
internal/platform/      Provider-neutral contracts (Provider, Client, DNSService, RegistrarService,
                        LoadBalancerService, certificate deployers), resource types, sentinel errors, registry,
                        DNS helpers, the change plan of ensure commands, waits and retries, shared parsers
internal/providers/
  cf/ namecom/ godaddy/ spaceship/ aws/ gcp/ aliyun/
                        One package per platform: provider.go (login, client, sync), commands.go (command tree),
                        a client file and a command file per service, certdeploy.go and find.go where present
internal/registrar/     The whoami, domain and dns commands, and the sync, of a registrar that keeps one DNS zone per
                        domain (GoDaddy, Spaceship); a provider package fills in what is its own
internal/cert/          Certificate store, ACME account and issuance (lego), DNS-01 records, propagation check,
                        cert ensure and cert deploy flows
internal/config/        config.yaml loading/saving, TTL defaults, defaults / naming / hooks / cert / dns settings
internal/creds/         Keyring store, 0600 file store, Multi (read from any, write to primary)
internal/secrets/       Instance logins sealed with AES-256-GCM in inventory.db, Windows password generator
internal/inventory/     SQLite schema, Replace/Upsert/Delete, Purge/RenameProfile, domain lookup, IP index, stats
internal/output/        table / json / yaml rendering
internal/sshremote/     SSH login to instances and the authorized_keys edit script; sshtest/ is a test server
internal/dnstest/       Fake DNS resolvers on 127.0.0.1 for tests
internal/httpx/         JSON REST client with retries (Cloudflare, name.com, GoDaddy, Spaceship)
internal/fsutil/        Rename that retries while another process holds the file open on Windows (config.yaml,
                        credentials.json, certificate store)
internal/prompt/        Line / secret / confirm prompts and the arrow-key Picker, drawn on stderr
internal/browser/       Open a URL in the default browser
internal/loopback/      127.0.0.1 listener for the redirect of a browser login (GCP, Cloudflare)
```

## Adding a platform

1. Implement `platform.Provider` (and `DNSService` / `RegistrarService` as applicable) in a new `internal/providers/<name>` package. Write its `LoginSummary`, `LoginHelp` and `LoginExample` to [Writing help](#writing-help), check them with `helptest.CheckLogin` in a test of the package, describe the login in `docs/accounts.md` and name that section in `loginDocs` (`internal/cli/auth.go`). Ask for every part of a credential, the id of a key pair included, with `prompt.IO.RequiredSecret`, which hides it; a test of `internal/cli` checks the labels.
2. Register it in `init()`.
3. Mount its Cobra subtree in `internal/cli/platforms.go`. A registrar that keeps one DNS zone per domain takes it from `internal/registrar`.

Neutral commands, routing, caching and output need no changes.

## `inventory.db` schema

A WAL-mode SQLite database. `polyctl inventory path` prints the file in use (`POLYCTL_INVENTORY_DB`, otherwise `<config dir>/inventory.db`).

```sql
CREATE TABLE resources (
  platform      TEXT    NOT NULL,     -- cf, aws, ...
  profile       TEXT    NOT NULL,
  resource_type TEXT    NOT NULL,     -- see the resource types in docs/configuration.md
  resource_id   TEXT    NOT NULL,     -- platform-native id (domain name for type domain)
  name          TEXT    NOT NULL,
  parent_id     TEXT    NOT NULL DEFAULT '',   -- zone id for dns_record
  domain        TEXT    NOT NULL DEFAULT '',   -- apex / zone name used for routing
  data          TEXT    NOT NULL,     -- JSON, the platform-native object
  updated_at    INTEGER NOT NULL,     -- unix seconds
  expires_at    INTEGER NOT NULL,
  PRIMARY KEY (platform, profile, resource_type, resource_id)
);

CREATE TABLE domain_index (            -- domain -> owning zone / registered domain
  domain        TEXT NOT NULL,
  platform      TEXT NOT NULL,
  profile       TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id   TEXT NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (domain, platform, profile, resource_type, resource_id)
);

CREATE TABLE ip_index (                -- address / prefix / DNS name -> resource (polyctl find)
  platform      TEXT    NOT NULL,
  profile       TEXT    NOT NULL,
  resource_type TEXT    NOT NULL,     -- instance, load_balancer, eip, db_instance
  resource_id   TEXT    NOT NULL,
  ip            TEXT    NOT NULL,     -- canonical address, masked prefix ("10.1.2.0/24") or DNS name
  kind          TEXT    NOT NULL,     -- internal, external, dns, reserved
  prefix_bits   INTEGER NOT NULL DEFAULT 0,   -- prefix length of a prefix, 0 otherwise
  PRIMARY KEY (platform, profile, resource_type, resource_id, ip, kind)
);

CREATE TABLE instance_secrets (        -- Windows logins of created instances, sealed
  platform      TEXT    NOT NULL,
  profile       TEXT    NOT NULL,
  location      TEXT    NOT NULL,     -- region, or zone where instances live in one
  instance_id   TEXT    NOT NULL,
  name          TEXT    NOT NULL,     -- instance name when stored
  user          TEXT    NOT NULL,     -- login user name (not secret)
  nonce         BLOB    NOT NULL,     -- AES-GCM nonce, fresh for every write
  secret        BLOB    NOT NULL,     -- AES-256-GCM ciphertext of the password (and an AWS private key)
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  PRIMARY KEY (platform, profile, location, instance_id)
);

CREATE TABLE sync_state (              -- freshness of each synced set
  platform      TEXT    NOT NULL,
  profile       TEXT    NOT NULL,
  resource_type TEXT    NOT NULL,
  scope         TEXT    NOT NULL DEFAULT '',   -- '' = whole type, or a zone id for per-zone record sets
  synced_at     INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  PRIMARY KEY (platform, profile, resource_type, scope)
);

CREATE TABLE profile_renames (         -- auth rename under way (moved, config not saved yet)
  platform      TEXT    NOT NULL,
  old           TEXT    NOT NULL,
  new           TEXT    NOT NULL,
  PRIMARY KEY (platform, old, new)
);
```

- `resources.data` keeps the platform-native object, so `-o json` on a cached read shows the same fields as a live read. The JSON version is SQLite's `user_version`; DNS records written by 0.1.x have their `content` field renamed to `value` when the database is opened. Versions 4 and 5 change no row: opening an older database marks the cached sets of GCP (4) and of Cloudflare (5) as due once, because an account now covers every project or account its credentials see and a set that is still fresh would hide the new ones. Rows stored under `cloudflare`, the id of Cloudflare up to 0.11, move to `cf` whenever a database that has them is opened, whatever its version: an older polyctl that shares the config directory writes them again.
- `domain_index` is rebuilt from `zone` and `domain` resources on every sync. DNS records are not indexed; they are looked up through their zone.
- `ip_index` is written with every resource that carries addresses (all interface, secondary and alias addresses of an instance, load balancer addresses and DNS names, elastic / static addresses, database endpoints). A prefix matches every address it contains. Older databases get the table on first use and fill it on the next sync.
- Everything except `instance_secrets` is a cache: deleting the file is safe, polyctl re-fetches on demand.
- `instance_secrets` is not a cache. Sync and `--refresh` leave it alone, `auth rename` moves its rows (recording the rename in `profile_renames` until the config is saved, so that the same rename run again after an interruption keeps the rows it moved instead of detaching them as a logged-out account's), `auth logout` detaches them (profile column set to `<profile>/detached`, readable by instance id only), and deleting the file loses stored Windows passwords, which no platform can show again.

## Writing help

The rules for the `Short`, `Long`, `Example` and flag descriptions of every command.

1. **Reader.** An operator who wants to run the command now. Help answers, in this order: what does it do, what do I type, what will it change or ask, where is the detail. It is not the reference: rules for rare cases, exit code tables, JSON field lists, upgrade notes and the reasons behind a design live in `docs/`. The help ends with one line pointing there: `Details: docs/<page>.md#<anchor>`.
2. **Short.** One line that starts with a verb, at most 70 characters, no final period, no parentheses full of exceptions.
3. **Long.** The first sentence says what the command does, in plain words. Then short paragraphs or bullet lists; a paragraph has at most 4 lines. Typical length is 5 to 20 lines. More than 30 lines only for a command that needs it, with headed sections, and listed in `helpLongAllowed` with the reason. No line over 80 columns, table and example lines included. No sentence longer than about 30 words.
4. **Structure.** Anything longer than a few lines gets headed sections with a blank line between: `Arguments:`, `What it changes:`, `On a terminal:`, `In scripts:`. Bullets start with `  - ` and wrapped lines align under the text. Tables are aligned with spaces and fit 80 columns.
5. **Examples** go in Cobra's `Example` field, not in `Long`: 2 to 5 real command lines (one is enough for a command with a single form), each with a short `# comment` above or beside it, the most common use first, indented two spaces.
6. **Words.** Say "on a terminal" and "in scripts"; the root help defines them once (scripts: no terminal, `--non-interactive` or `POLYCTL_NON_INTERACTIVE=1`). Do not write "the interactive flow" or "the non-interactive flow". No version history ("of 0.4.0", "former", "no longer", "still works"): hidden compatibility forms are not mentioned in help at all, `docs/` keeps them. No internal names. One term per thing: a part of a name is written as an argument is, `<region>-vpc`, and braces (`{region}-vpc`) are left to the naming templates of `config.yaml` in `docs/`. Second person or imperative, present tense.
7. **Flags.** The description starts in lower case (an acronym or a proper noun may start it), is one line of at most 90 characters, says what the flag does and its value form (a name or an id is `<name|id>`, a choice is `a|b|c`), and does not repeat the default Cobra prints. A default that comes from elsewhere is written `(default: defaults.aws.subnet_id)` with the whole config key, or `(default 30)` as Cobra writes it when the flag itself has none; `app.FlagUsages` then prints no second one. Say that a flag is required only where that is conditional, and briefly. The list of flags names the value of a flag in the words of an operator, never by a Go type: `app.FlagValue(cmd.Flags(), "tag", "key=value")` gives the word, and a flag without it shows `value` (given several times), `list` (comma-separated), `int`, `string` or `duration`. A command that waits by default shows `--no-wait` only, one that does not shows `--wait` only (`app.AddWaitFlags`); both are accepted everywhere.
8. **Nothing true and useful is lost.** What leaves the help is already in `docs/`, or moves there (the right page and section) in the same commit. Help stays accurate: check each statement you keep against the code.
9. **Groups** (commands that only hold subcommands): one or two sentences on what the group manages and, when it helps, a three-line `Start here:` with the commands used most.
10. **Exit codes.** Only a code a script must handle for this command in normal use (the exit code 5 of `dns ensure` on a name with several records), one line each.

`polyctl auth login <platform> --help` shows the login options of one platform; its text is the provider's `LoginHelp`, written to the same rules with the sections `Methods:`, `Options (--set key=value):`, `In scripts:` and `Environment:`, and its examples are the provider's `LoginExample`, the login on a terminal first.

The record commands, neutral and of every platform, share their sections, which are in `internal/app`: `RecordArgsHelp` and `RecordTargetForm.Help` (`Arguments:`), `RecordAskHelp` and `RecordSetAskHelp` (`On a terminal:`, `In scripts:`), `RecordUpdateHelp`, `RecordDeleteHelp` and `RecordSetDeleteHelp` (`What it deletes:`), and `PlatformRecordTypesHelp`. A command joins them with a blank line between and adds only what is its own. `app.HelpWrap` wraps a generated list (record types, resource types) at 80 columns. The platform commands share more: `app.HelpText` joins the paragraphs of a help text and adds its `Details:` line, `app.InventoryHelp` is the paragraph of a command that shows what the local inventory holds, `app.PlatformAccountHelp` the paragraph of a platform group about the account its commands use, and `app.WhoamiCommand`, `app.NameserverSetHelp`, `app.DomainArgHelp`, `app.DomainLockHelp` and `app.DomainAutorenewHelp` the help of the commands every registrar has. A sentence several commands of one platform need is a constant of its package (`zoneArgHelp` in `internal/providers/cf/help.go`; `instanceArgHelp`, `volumeArgHelp`, `sgArgHelp`, `sgRuleHelp`, `zoneArgHelp`, `setIdentifierHelp`, `readLiveHelp`, `lbArgHelp`, `tgArgHelp`, `listenerArgHelp`, `certRegionHelp`, `dbArgHelp`, `dbRestartHelp`, `confirmHelp`, `changeFlagHelp` and the `--region` descriptions in `internal/providers/aws/help.go`; `instanceArgHelp`, `machineSizeHelp`, `diskArgHelp`, `ruleArgHelp`, `ruleHelp`, `certArgHelp`, `lbNameHelp`, `lbArgHelp`, `zonePickHelp`, `readLiveHelp`, `confirmHelp` and the flag descriptions several commands share in `internal/providers/gcp/help.go`; `instanceArgHelp`, `instanceSizeHelp`, `sgArgHelp`, `sgRuleHelp`, `newEIPHelp`, `eipCostHelp`, `lbArgHelp`, `listenerArgHelp`, `certIDHelp`, `serverGroupArgHelp`, `aclArgHelp`, `aclEntryArgsHelp`, `sameNameHelp`, `confirmHelp`, `changeFlagHelp` and the flag descriptions several commands share in `internal/providers/aliyun/help.go`). The commands of `polyctl gcp dns` and `polyctl gcp compute` that find a resource by its name get the paragraph about a name held more than once from `noteSameName`, which puts `sameZoneHelp` or `sameNameHelp` before the `Details:` line; a hidden former name (`gcp project add` / `remove`) keeps its `Short` and nothing else. The `ssh-key` and `password` commands of the instance trees are built in `internal/app` (`SSHKeyCommands`, `InstancePasswordCommand`): their help is written there once, and a platform adds its own paragraph as `Detail`. The help of `polyctl completion` is in `internal/cli/completion.go`; the scripts are Cobra's.

`TestHelpStyle` in `internal/cli/help_style_test.go` walks the visible command tree and checks what a test can: the length and form of `Short`, the 80 columns of `Long`, `Example` and the usage line, the 4 lines of a paragraph and the 30 lines of `Long`, command lines outside `Example`, a missing `Example` on a command with arguments, the length and first letter of flag descriptions, the words of version history and "interactive flow". Sentence length, word choice and accuracy are for the author and the reviewer. `TestHelpDetailsExist` checks that every `Details:` line names a page and a section that exist, and that every platform-neutral command has one.

Commands that do not comply yet are listed in `helpStyleTodo` in that file, grouped by top-level command; the test skips them and fails for an entry that complies. To bring an area under the guide:

```sh
# what is wrong with every command of an area, listed ones included ("all": every command)
POLYCTL_HELP_LINT="polyctl dns" go test ./internal/cli -run 'TestHelpStyle$' -v
# rewrite the help, delete the area's entries from helpStyleTodo, then
go test ./internal/cli -run 'TestHelpStyle$'
```

## Writing tables

The rules for every table a command prints with `-o table`. A table shows what differs between its rows; what they share is said once.

1. **Constant columns.** A column that has the same value on every row whatever the command is given (the platform in a `polyctl aws` list, the zone in the records of one zone) is not a column. Say it in the title.
2. **Context columns.** A column that says where a row comes from and not what it is (kind or type, platform, profile, account, project, region, zone) is declared in `Grid.Context`. When every row of the output has the same value, the column leaves the table and the value goes into the heading line. When the rows differ, it is shown.
3. **Blank columns.** A column that can be blank (`""` or `-`) on every row is declared in `Grid.Optional`, and leaves the table when it is.
4. **Repeats.** A column that only repeats another column or the heading is removed.

Columns that describe the object (name, id, status, value, size, dates) are declared in neither list: "all 11 are active" is information. A column the user must type into a later command (a name, an id) is never declared, and neither is a context column that names the row itself (`PROFILE` and `PLATFORM` in `auth list`) or that is the answer of the command (`KIND`, `PLATFORM`, `PROFILE` and `ACCOUNT` in `domain which`, `PROFILE`, `PLATFORM` and `ACCOUNT` in `domain list`, every column of `find`): the answer stays in the table, on stdout. A cell holds one thing: a state of the object (`in use`, `read-only`) is a column of its own and is not appended to a context column, or it would fold with it.

The mechanism is `Grid.Fold` in `internal/output`. No command removes a column by hand or compares rows itself:

```go
title := output.Count(len(reports), "resource set", "resource sets") + " synced"
return rt.RenderTitled(title, reports, func() output.Grid {
	g := output.Grid{Headers: []string{"PLATFORM", "PROFILE", "TYPE", "COUNT", "STATUS", "NOTE"},
		Context: []string{output.HeaderPlatform, output.HeaderProfile}, Optional: []string{"NOTE"}}
	for _, r := range reports {
		g.Rows = append(g.Rows, []string{string(r.Platform), r.Profile, string(r.Type), fmt.Sprint(r.Count), status(r), ""})
	}
	return g
})
```

- **A context column under another.** `Grid.Under` says that one context column is a part of another (`{"ACCOUNT": "PROFILE"}`: the account of a profile). When each value of the outer column has one value of the inner one, the inner column only repeats it (rule 4) and leaves the table.
- **Heading line.** `<title>, <header> <value>, ..., via <platform>/<profile>`, on stderr: `2 resource sets synced, via cf/default`, `3 zones via cf/acme, account Acme`. A folded column is named by its header in lower case and plain words (`region cn-hangzhou`, `resource group rg-1` for `RESOURCE_GROUP`). `PLATFORM` and `PROFILE` read `via <platform>/<profile>`, or `via <platform>` / `profile <profile>` when only one of them folds. A title that already says "via ..." or "in <region>" must not also declare those columns: that is rule 1. A title that says the value on some runs only (`3 networks via gcp/lab, project p1`, but `in projects p1, p2` when several are listed) declares the column and names it in `Grid.Said` on the runs that say it: the column folds without a second word in the heading.
- **A column that only tells rows apart.** A context column whose shared value answers nothing the reader asks is named in `Grid.Said` on every run: it is a column when its rows differ and leaves without a word when they agree. `KIND` in `domain list` is one: `zone` on every row says nothing, but a registered domain and the DNS zone of the same name in one account are two rows that only the kind tells apart.
- **Title.** What the rows are and how many, then the place they were read from: `rt.ListTitle(output.Count(n, "zone", "zones"), target, cached)`, never `%d zone(s)`; `output.CountOrNo` says `no VPC networks` for an empty list. The title names the account of a login that has one only (see "Naming the account"); the `ACCOUNT` column names those of a login that has several, and folds into the heading when all rows are of one. A list has the same title whether the platform or the local inventory answered; the inventory adds ` (local inventory, synced 4m ago)` (`rt.CacheNote`; `rt.CacheNoteOf` for rows read without `NeedsRefresh` or `EnsureSet`). The title is printed in every format; pass `""` for a result without rows when the `Empty` text of the grid says it.
- **No title, nothing folded into words.** Folded values alone (`az us-east-1a`) do not say what they are about. `rt.Render` is `rt.RenderTitled` without a title: the context columns of such a table stay in it (blank ones still leave), and no heading line is printed. A table that declares `Context` is rendered with `rt.RenderTitled`.
- **Width.** On a terminal a table is fitted to its columns (`Grid.fit`): the widest column gives way, so that a long value wraps its own row and not every row. The last cell of a row that does not fit is broken between its words (`layout.broken`): a column with long lists of words goes last. With less than 20 columns of room beside the other cells, it goes under its row, indented by four, and is broken there; a row that is wider than the terminal without its last cell is left to the terminal. `Grid.Wide` names the columns that leave when rows still wrap, the first one first: ids and times that the other columns of the row stand for, never one the text around the table tells the user to type (set it to nil there, as the record deletion does). A note under the table names what was left out. A file or a pipe always gets every column.
- **No rows.** Nothing folds: the `Empty` text, or the full header line. A list says in its title that there is none and where it looked (`output.CountOrNo`: `no instances via aws/acme, account 123456789012, region us-east-1`); the table part prints nothing then. There is no `ACCOUNT` column to name the account, so the title names it when the list is of one only: the account of `--account`, or the single enabled one (`LoginAccounts.OnlyID`; `listPlace` of AWS, `listAt` of Alibaba Cloud). It names the region when every account was read in the same one, with or without rows, and never the region of one account for rows of another.
- **One row.** Its context folds like any other.
- **Tables beside a question** (a list shown on stderr before a confirmation or a menu) go through `output.RenderGrid(w, title, grid)`, which prints the title and the folded values as a line above the table on the same writer (`2 records, line default`) when something folds, and no line otherwise: the text around the table says the rest.
- **json and yaml are untouched.** Every field stays on every row, and the grid function is not called. Single-object views (`output.KV`) have no headers and are never folded.
- **Help and docs** do not repeat the rule: `docs/configuration.md#output-formats` says once that a shared column moves to the heading. A text that lists the columns of a table lists all of them.
- **Tests** that pin a table pin the folded output and the heading on stderr; `internal/output/fold_test.go` covers the mechanism.

To find every table of an area: `rg -n 'output\.Grid\{|Headers' internal/providers/<platform> -g '!*_test.go'`.

## Naming the account

One login can cover several accounts: every Cloudflare account its credentials see, the projects of a Google Cloud login, the accounts behind the profiles of the AWS files or of the aliyun CLI. `cf/default` therefore does not say where a change was made. Every message about a thing in an account names the account too, in the words of a heading line:

```text
deleted www.example.com CNAME d29.cloudfront.net via cf/default, account Acme
dry run: would create 1 via gcp/lab, project acme-lab
created 1, unchanged 2 via aws/ops, account prod (123456789012), region ap-east-1
```

- **One formatter.** `platform.Target` is the place: login, account (id and name) or project, region, zone. `String()` is `cf/default, account Acme`, `Via()` puts "via " before it, `AccountLabel()` is the account alone. Do not write `%s/%s` of a platform and a profile into a message about a thing in an account, and do not add a formatter to a provider.
- **The account that holds the thing**, not the one the login was made with. Take it from the open client, the API answer or the inventory row, set `Account` (or `Project`) in the target, and complete it with `rt.Locate(ctx, target)`: it adds the name (`app.AccountNamer`), and the account itself only for a login that reaches exactly one (`platform.OwnerAccounter`). `rt.LocateAccount` starts from an account id, `rt.LocateResource` from an inventory row, `rt.LocateEntry` from an entry of the domain index, and a routed `app.Target` has the account already (`Where()`, `Via()`, `ReportTarget()`). None of them makes a request: never ask the platform for the sake of a message. The clients of AWS, Alibaba Cloud and Google Cloud have `at(...)`, the target of the account or project they are bound to. The one exception is the target of a change of an AWS resource (`client.reportAt`): a login with keys entered by hand does not record its account, so the client asks sts for it once, and the report has `target.account` with every login method. A provider whose names come with a listing keeps them in the memo of the login (`platform.Memo`; `account_names` of Cloudflare). `AccountNames` of a provider reads all names of a login at once; the runtime keeps them until the inventory or the login changes, so locating each row of a list costs nothing.
- **Always, also when the login covers one account only.** By its name where the platform has one, else by its id. The id is added (`Acme (acc1)`, `ShowID`) when another account of the login has the same name, when the name is that of a local profile (AWS, aliyun CLI), and in the candidates of an ambiguity, where the account is what chooses. An account that is not known is left out: no empty "account", no guess.
- **Where.** Success messages of writes, dry-run lines, the text before a confirmation, the "zone X via ..." line of a read, warnings and errors about one account, candidates. A message about the login as a whole (a sync, `auth`, `account list`) keeps `<platform>/<profile>` (`Target.Login()`), and so do flags, config keys and the fields of json that identify a login (`cert.dns_accounts`, `target.dns` of a certificate).
- **Once per command.** `rt.Via(target)` is the end of a status line, `" via ..."`, and "" once a status line of the run has named that login and account. Use it for the messages of a write, so that the second record, or the result after the heading, does not repeat it.
- **Change reports.** `rt.RenderReport`, `rt.Ensure` and `rt.WouldWrite` fill in the account of the target by themselves (`target.account`, `target.account_name`, `target.project` in json and yaml). A report has the heading `created 1, unchanged 2 via <place>` on stderr unless a status line said the place (`rt.RenderReportAs` prints a report of its own json shape with the same heading and table, `rt.EnsureFailed` ends a failed one with the hook). Give the target the account whenever the login may cover several.
- **The result in json and yaml.** A command that reads or changes something in an account and prints a shape of its own embeds `platform.Held` (`target.Held()`): `profile` with `account` and `account_name`, or `project`. `platform.HeldZone` and `platform.HeldDomain` are a zone and a domain with it. A list gives it to each row (`platform.HeldZones` for zones). Every attrs of a cert deployer starts from `platform.DeployAttrs`.
- **What was done.** A message names the object so that it can be found again: the name with the id where the name is not unique, and the old and the new value of an update (`min_tls_version of zone example.com set: 1.0 -> 1.2`; `platform.RecordUpdateNote` writes it for a DNS record).

## Queries that find nothing

A query that finds nothing has an answer, so it exits 0 with a note and an empty result ([Nothing found](configuration.md#nothing-found)). `NewRoot` does this for every command whose verb is in `queryVerbs` and that names something by position (`Runtime.AnswerNone`): the command returns its `platform.ErrNotFound` as always. Three things are up to the command:

- A "not found" that is no answer is wrapped in `platform.Unanswered`: a flag names an account or a project that is not there, or an account could not be looked into. The message and the exit code stay.
- A list that prints an object with its rows in it sets the empty object with `rt.EmptyAnswer`; the others print `[]` or `null`.
- A command that prints a bare value for another program is no query: `password` and `latest` are no such verbs, any other goes into `rawQueries`.

## Names polyctl chooses

Anything polyctl creates by itself, without the user naming it (a security group, a firewall rule, and whatever comes next), is named `polyctl-{scope}-{role}` (`platform.ManagedName`): `{scope}` says what it serves, `{role}` what it does. `polyctl-bastion-ssh` (TCP 22, Linux) and `polyctl-bastion-rdp` (TCP 3389, Windows) are the login ports of instances (`platform.BastionRole`); `polyctl-<bucket>-oac` is the CloudFront origin access control of an S3 bucket. A new kind of resource polyctl creates on its own gets a name of this form, not a name of its own design. The name is fixed, so a later run finds the one it made by name, together with the managed tag where the platform has tags (`polyctl:managed=true` on AWS and Alibaba Cloud; on GCP the description written by `platform.FormatAccessMap`, checked with `platform.IsAccessMap`), adds to it, and never creates a second one. A group of that name without the tag is someone else's: polyctl refuses to change it. Names the user can set go through `naming` in `config.yaml` instead.

The bastion groups hold one entry per machine, named `<user>@<hostname>` (`platform.SourceIdentity`) in the rule description; on GCP, whose firewall rule keeps its sources as one list, the description maps each source to its machine (`platform.FormatAccessMap`). The flow is `app.AccessSteps`; a platform implements `app.AccessBackend` for its groups and mounts `app.AccessCommand` in its instance tree.

## Lists over several profiles

A platform list command (`zone list`, `instance list`, `account list`, ...) covers every profile with an account on the platform, and prints one result of one shape however many it covers. Its `RunE` is `app.ListRunE` (or `app.ListRunEUnless` for a filter that names one resource), and the code written for one profile reads its profile from `rt.ProfileFor` and renders its rows with `rt.RenderTitled` as always. The runtime collects what each profile renders and prints it once (`EachProfileList`):

- **json and yaml** are one array of rows (`output.Rows`), by profile, each row an object starting with `"profile"`. A row type that has a `profile` field keeps its own. A result that is an object around its rows implements `output.Listed` (`ListRows() any`): its rows are printed, each with the scalar fields of the object (`cached`, `region`) unless the row has them; the object level is not printed. Do not render a new wrapper object around rows: return the rows, or a `Listed` result.
- **Tables** are one table (`output.MergeGrids`): a `PROFILE` context column first when the rows are of several profiles (an `ACCOUNT` context column is then a part of it, `Grid.Under`), none when they are of one. The heading line is the titles of the profiles joined by `; `.
- The shape is the same with one profile, with `--profile`, and on the routed path of `ListRunEUnless`, so a script written for one profile keeps working when a second one is added.
- On the routed path, the resource finds its profile itself (inventory, live lookup), not through `rt.ProfileFor`: the run calls `rt.SettleProfile(id, profile)` with that profile before it renders, or the rows have no profile and, with several profiles and no `--profile`, the list fails as ambiguous (exit code 5) or asks on a terminal.

## Local CI

Run before every push:

```sh
scripts/ci-local.sh
```

It runs locally, in parallel, what `.github/workflows/ci.yml` runs on GitHub, and the `site` check, and exits non-zero when any check fails:

| Check | What it does |
| --- | --- |
| `host` | `gofmt -l`, `go vet ./...`, `go test ./...` on this machine |
| `linux`, `darwin`, `windows` | `go vet` and compiled (not run) tests for each OS; on windows also fails a test that sets `HOME` without `USERPROFILE` |
| `crlf` | `go test ./...` in a temporary worktree checked out with CRLF line endings, as on `windows-latest` (tests `HEAD`, not uncommitted changes) |
| `paths` | `go test ./...` with `TMPDIR` at a path holding `\U`, a space and `é`: a test that writes a `t.TempDir()` path unescaped into JSON, YAML, a shell command or a glob pattern fails here as it does with the `C:\Users\...` paths of `windows-latest` |
| `testmain` | Fails a package whose tests reach the inventory database but have no `TestMain` calling `inventorytest.Main` |
| `release` | Builds the binary for every `.goreleaser.yaml` target with `CGO_ENABLED=0` |
| `scripts` | `shellcheck` of `install.sh` and `scripts/*.sh`; parses `install.ps1` when `pwsh` is installed |
| `site` | Builds the pages of [polyctl.top](#website); a link of `README.md` or `docs/` that leads nowhere fails it (skipped when `node` is not installed) |

Windows cannot remove an open file, so a test that leaves its inventory database open fails there when `t.TempDir()` is removed, while macOS and Linux remove it silently. `internal/inventory/inventorytest` makes that fail everywhere: `inventorytest.Main` (the `TestMain` of each package whose tests reach the inventory) fails the run when a database is still open after the tests, and the test harnesses take their config directory from `inventorytest.TempDir(t)`, which fails the test that left a database under it open. A harness that replaces its `Runtime` closes each one it made (capture it in the cleanup, not `h.rt`). Write a path into a JSON text with `json.Marshal` and into a hook command with `app.HookArg`.

Other `make` targets: `build` (writes `bin/polyctl`), `install`, `test`, `vet`, `fmt`, `lint`, `clean`.

## Website

[polyctl.top](https://polyctl.top) is built from `site/` ([site/README.md](../site/README.md)). Its documentation pages are `README.md` and the files of `docs/`, so a change there is on the site after its next deploy. The site also has them in 14 other languages; a changed paragraph is shown in English there until it is [translated again](../site/README.md#translations-of-the-documentation). A new file under `docs/` is a page once it is in `PAGES` of `site/src/manual.mjs`; until then links to it go to GitHub. A platform polyctl learns is added to the board and to the list of work of the home page (`site/src/demos.mjs`, `site/src/home.mjs`), and to [the table of the resources](commands.md#what-each-platform-has).

## Releasing

See [RELEASING.md](../RELEASING.md).

## Roadmap

Current coverage is the common operations, not each cloud's whole surface:

- **Alibaba Cloud**: ECS instance lifecycle, security groups, key pairs and latest system image (`aliyun ecs`), VPCs and vSwitches (`aliyun vpc`), elastic IPs (`aliyun eip`), ALB load balancers, listeners, server groups and ACLs (`aliyun alb`), Certificate Management Service (`aliyun cas`).
- **AWS**: EC2 instance lifecycle, key pairs, security groups, EBS volumes and snapshots, ELBv2 load balancers, target groups and listeners, ACM certificates (list, get, request, import, delete), RDS instances (MySQL create, start, stop, resize, delete, ensure), CloudFront distributions (list, get, create, update, enable, disable, delete) and invalidations, policies (read-only).
- **GCP**: Compute Engine instance lifecycle and metadata, persistent disks, snapshots and snapshot schedules, VPC firewall rules (allow and deny, and a check whether one connection is allowed), read-only VPC networks and subnetworks, SSL certificates, regional external load balancers and their components, Cloud SQL instances: creation, stop and start, deletion, their backups, backup settings and deletion protection, a restore into a new instance, databases, users with their passwords, the size of the disk and how far it grows; a check of the backups of every disk and database; Redis instances and clusters of Memorystore (read-only).
- **`cert deploy`**: ALB listeners, GCP HTTPS proxies and ACM imported certificates; no deployer for Tencent Cloud or other CDN platforms yet.
- **Cloudflare**: zones, DNS, cache purge, cache rules, redirect rules, development mode, SSL mode and R2 bucket custom domains. Workers, Pages, Access and R2 contents are not exposed.
- **Registrars** (GoDaddy, name.com, Spaceship): nameservers, lock, auto-renew and availability. Transfers, contacts and purchases are not planned for the first releases.
- **Out of scope for now**: object storage, IAM, Alibaba Cloud CDN / ESA.

Planned: record import/export (zone file and bulk JSON), `polyctl domain expiring` across registrars, an encrypted file fallback for the credential store, and `--watch` for `inventory stats`.
