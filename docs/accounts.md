# Accounts and profiles

How to log in to each platform and organise accounts into profiles.

- [Profiles](#profiles)
- [Enabled and disabled](#enabled-and-disabled)
- [Commands](#commands)
- [Interactive management](#interactive-management)
- [Login flows per platform](#login-flows-per-platform)
  - [Cloudflare](#cloudflare)
  - [name.com](#namecom)
  - [GoDaddy](#godaddy)
  - [Spaceship](#spaceship)
  - [AWS](#aws)
  - [GCP](#gcp)
  - [Alibaba Cloud](#alibaba-cloud)
- [Upgrading from 0.1.x](#upgrading-from-01x)

## Profiles

A **profile** is a named set of accounts, at most one per platform. It usually stands for one project or customer: the profile `acme` holds acme's Cloudflare, name.com and AWS accounts, so `--profile acme` selects all of them. Two accounts on the same platform (production and test, two AWS organisations) go into two profiles.

```sh
polyctl auth login cf --profile acme             # creates acme
polyctl auth login namecom --profile acme        # adds a second platform
polyctl auth login aws                           # added to acme while it is the only profile
polyctl auth rename acme acme-prod               # same accounts, secrets and cache
polyctl auth logout namecom --profile acme-prod  # drop one account
polyctl auth logout --profile acme-prod          # drop the whole profile
```

No profile is the current one. A platform command finds its profile this way:

- `--profile <name>` always names it.
- With one profile that has an account on the platform, that one, without a question.
- With several, by kind of command:
  - A list (`polyctl cf zone list`, `polyctl aws ec2 key-pair list`, ...) covers each of them and prints one result: the rows of every profile, by profile, each row carrying its profile. In JSON and YAML it is one array of rows, each with a `"profile"` field, whatever the number of profiles covered (one with `--profile`), so a script written for one profile keeps working when a second one is added. A table is one table, with a `PROFILE` column when the rows are of several profiles; the heading on stderr joins what each profile says with `; ` (`2 zones via cf/acme, account Acme; 1 zone via cf/beta, account Beta`). A profile that fails is a warning while another one answers; leaving a question or Ctrl-C ends the list and prints nothing. With `--account`, a Cloudflare, AWS or Alibaba Cloud list covers the profiles that know that account (every profile when none does).
  - A command on something that exists goes to the profile that holds it: the one whose local inventory holds it (a domain, a zone and its records, an instance, a security group, a load balancer, ...). A GCP firewall rule, network or SSL certificate, an AWS or Alibaba Cloud security group, an AWS target group, an Alibaba Cloud VPC, vSwitch, ALB server group, ACL or listener, an AWS or Alibaba Cloud instance or load balancer named with `--region`, an AWS volume id with `--region`, the key pair of an AWS `key-pair ensure`, the certificate of an AWS `acm certificate request` or `import`, and the stored login of a Windows instance that no inventory holds are looked up in every profile (found nowhere: exit code 4, or 0 for a query, see [Nothing found](configuration.md#nothing-found)). Several holders are a list on a terminal and exit code 5 in scripts. A login, account or project that cannot be read (its credentials are gone, a permission is missing) is a warning while another one holds the thing; when none does, the command cannot tell where it is and ends with the error of that login (its exit code, not 4). A pick on a terminal offers what the other logins hold in the same way. With one login, its error is the answer. Anything else no inventory holds is treated as below. An `ensure` of something one profile holds works there; of something no profile holds, it is a create.
  - A command whose answer belongs to no account (`godaddy domain check`, `namecom domain check`, `spaceship domain check`, `aliyun ecs image latest`) uses any profile: the first, else the next when its credentials are refused.
  - A command that shows the settings of the logins without changing them (`cf account current`, `aws account current`, `gcp project current`) covers every profile, as a list does: one row per profile.
  - Anything else (a create, an import, a change to the settings of one login) asks on a terminal, from a list of the profiles. A script gets exit code 5 with the candidates: pass `--profile`.

`config.yaml` files written by earlier versions may hold `current_profile`: it is ignored, and left out the next time the file is saved.

Secrets go to the system keyring, or a 0600 file when no keyring is available; see [Configuration](configuration.md) for credential storage and exit codes.

## Enabled and disabled

One GCP account reaches several Google Cloud projects, one Cloudflare login several Cloudflare accounts, one AWS login made with an AWS profile every AWS account the profiles of the shared AWS files reach, and one Alibaba Cloud login made with the aliyun CLI every account its profiles reach. polyctl treats them in the same way:

- **Enabled.** Every project (account) the credentials see is enabled, the ones created or shared later included. Nothing has to be added. A sync, the inventory, the lists, the name lookups and the platform-neutral commands that route by domain or address (`dns`, `domain`, `find`, `cert deploy`, ...) cover every enabled one.
- **Disabled.** A disabled project (account) is kept out of every sync, list, lookup and routing, and what the inventory cached of it is dropped: disable the ones that are certainly not used. `polyctl gcp project enable`, `polyctl cf account enable`, `polyctl aws account enable` and `polyctl aliyun account enable` manage which ones are enabled: on a terminal, without arguments, they open one list of everything visible with the enabled ones ticked, and what is ticked at the end is enabled and the rest disabled. `enable <id>...` and `disable <id>...` change the ones named, for scripts; `disable` always needs them (exit code 2 without). Only the disabled ones are stored (`disabled_projects`, `disabled_accounts` in `config.yaml`).
- **No default.** None of them is a default, and a login asks nothing about them. A command that creates something (an instance, a firewall rule, a certificate, a zone, a bucket) puts it in the project (account) `--project` / `--account` names, else in the only enabled one. With several enabled, a terminal lists them to choose from, with a note naming the flag that skips the question; the non-interactive flow exits with code 5, naming the candidates and the flag. `--dry-run` follows the same rule. A lookup by name looks in every enabled one; a name several of them hold is asked about on a terminal and exit code 5 in scripts.

`--project <id>` on the `gcp` commands, `--account <id or name>` on the `cf` commands, `--account <aws-profile|account-id>` on the `aws` resource commands and `--account <cli-profile|account-id>` on the `aliyun` resource commands name one for a single call. A disabled one can be named too: it is read live and nothing of it is cached.

```sh
polyctl gcp project list                 # every visible project, ENABLED yes or no
polyctl gcp project enable               # on a terminal: tick the projects that stay enabled
polyctl gcp project disable acme-lab     # the shortcut: never synced or searched again, until enabled
polyctl cf account enable                # the same list for the Cloudflare accounts
polyctl cf account disable "Acme Lab"
polyctl sync                             # every enabled project and account of every profile
```

Because everything visible is enabled, a sync touches every project and account the credentials reach: disable what is not used to keep it short. Details, exit codes and what credentials that cannot list their projects or accounts cover are in [GCP: Projects](platforms/gcp.md#projects), [Cloudflare: Accounts](platforms/cf.md#accounts), [AWS: Accounts](platforms/aws.md#accounts) and [Alibaba Cloud: Accounts](platforms/aliyun.md#accounts).

## Commands

```text
polyctl auth login <platform> [--profile <name>] [--set key=value ...] [--no-browser]
polyctl auth login aws --create-key [--profile <name>] [--no-browser]
polyctl auth list
polyctl auth status [--profile <name>]
polyctl auth rename <old> <new>
polyctl auth logout [platform] [--profile <name>] [--keep-inventory]
polyctl auth manage [--no-browser]
```

### auth login

Runs the platform's login flow, verifies the credentials, stores the secret and writes the account's metadata to `config.yaml`.

`polyctl auth login --help` lists the platforms with their ways to log in. `polyctl auth login <platform> --help` (or `polyctl help auth login <platform>`) shows the login of one platform: its methods, its `--set` options, what a script has to pass and the environment variables it reads. The full rules are in [Login flows per platform](#login-flows-per-platform).

- **Target profile:** `--profile`, else the only profile, else `default` when there is none. With several profiles and no `--profile`, a terminal lists them, with "New profile..." to name a new one; a script gets exit code 5 with the profiles as candidates. A missing profile is created. A new name that differs from an existing profile's only in letter case (`Prod` next to `prod`) is a usage error (exit code 2): Windows Credential Manager matches entry names regardless of case, so the two profiles would share one secret. Profiles that already differ only in case keep working where the keyring is case-sensitive; rename one of them before using them on Windows.
- Logging in to a platform the profile already has re-authenticates that account; its other accounts are untouched.
- **Another account than the one stored:** when the new login turns out to be of another account or user than the one the profile holds on the platform, a terminal asks whether it goes to a new profile, so that polyctl manages both, or takes the place of the stored one. A script goes on with the profile it was given, and a note names the account that was replaced. The same question and note come when a Cloudflare or Google Cloud login does not see an account or a project the stored one covered, as with an API token limited to one account. What the inventory holds of an account that is no longer covered is dropped. GoDaddy and Spaceship keys do not say whose they are, so a new one replaces the stored one without a question.
- Without a platform a terminal lists the platforms, unless a flag of one platform's login names it: `polyctl auth login --create-key` logs in to AWS without the list.
- `--set key=value` (repeatable) passes platform options; `--set key=-` reads that value from stdin, one line per key in the order given. Use it for secrets, so they stay out of shell history and the process list. An unknown key is a usage error listing the valid ones.
- In the interactive flow anything missing is asked. In the non-interactive flow nothing is asked, no browser opens, and a missing value is a usage error (exit code 2) naming the `--set` key. See [Interactive use](interactive.md).
- **How to log in:** on a terminal, a platform with several ways to log in (AWS, Cloudflare, GCP, GoDaddy, Alibaba Cloud) asks `How do you want to log in?` and lists every way it supports, whatever this machine holds, each with what one login of it covers (one account, or every account or project the credentials see). A way that cannot work here is refused once chosen, with the reason and what to do: an AWS profile login without a profile in `~/.aws`, Application Default Credentials that gcloud has not created, the aliyun CLI method without an aliyun CLI config. Credentials in the environment (below) add an option and hide none. name.com and Spaceship have one way to log in and ask nothing about it.
- **Credentials in the environment** (`CLOUDFLARE_API_TOKEN`, `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`, `ALIBABA_CLOUD_ACCESS_KEY_ID` + `ALIBABA_CLOUD_ACCESS_KEY_SECRET`): scripts use them, with a note on stderr naming the variables. On a terminal they are never used without asking, because they may belong to another account than the one you mean. The login verifies them once and asks one question:

  ```text
  AWS_ACCESS_KEY_ID is set (AKIA..., account 123456789012). How do you want to log in?
  > Enter another access key
    Use the access key from AWS_ACCESS_KEY_ID
  ```

  The question says what the credentials belong to, and never shows a secret. When the platform refused them it says `..., but the access key is not valid: <reason>`; when the platform could not be asked (no network, an error on its side) it says `..., but the access key could not be verified: <reason>`. The option that uses them is never preselected, so Enter does not log in with them. Choosing them after a failed verification ends the login with that failure (they are not verified twice); a verification interrupted with Ctrl-C ends the login without a question.
- `--no-browser` prints the URL of a browser-based flow instead of opening it (useful over SSH).
- `--offline` makes `auth login` fail with exit code 6 before anything is asked.
- After the login, `next: polyctl sync` is a reminder: `find`, `domain list` and the routing of a domain to its account read what the last sync stored.
- Platform aliases are accepted: `cloudflare`, `name.com`, `gd`, `google`, `alibaba`, ...
- Ctrl-C, or Ctrl-D on an empty line, at a login question ends with `cancelled`, exit code 0, nothing stored.
- A re-login of an AWS account made with `--create-key` with another method no longer holds the access key polyctl created: once the new login is stored, a terminal asks `Also delete the access key AKIA... polyctl created for IAM user <name>, which the earlier login created?`, a script deletes it with `--yes` and otherwise keeps it with a note. A failure is a warning.

### auth list

One row per account: profile, platform, credential backend (`STORE`), metadata summary. An AWS login with an access key or the console shows its account (`account_id=111122223333`; an access key stored by an earlier release shows it after the next login). A login whose platform names no account shows the start of its key (`key=3f2a9c`: Spaceship, GoDaddy). A GCP account shows its home project (the one its login checked the credentials against) and a Cloudflare login its stored account when it has one, each with the number of disabled ones when there are any (`project=acme-prod (2 disabled)`, `account_id=0123456789abcdef0123456789abcdef (1 disabled)`). A Cloudflare login without a stored account shows `2 disabled accounts` when it holds disabled accounts. The enabled ones are not counted: that needs the platform, and `auth list` reads the local configuration only. A profile without accounts shows as `(no accounts)` (in JSON/YAML: `name` only).

### auth status

Verifies the stored credentials of every account (or of `--profile`) against the platform and prints the resolved identity (account, user, email, ARN, project...; for GCP the home project and for Cloudflare the stored account). A login that works on several accounts or projects says how many, and how many are disabled: `acme-prod (3 projects enabled, 1 disabled)`; a Cloudflare login without a stored account says `2 accounts enabled`. Exits with code 3 when every failing account failed for its credentials or permissions, and with code 1 when one failed for another reason (network, timeout, platform outage); each row keeps its own error, and the last line names the command that logs in again to each account whose credentials the platform refused. Ctrl-C stops it before the accounts left. With `--offline` it only checks that credentials are present.

### auth rename

Renames a profile with its accounts, secrets and cached resources. Unknown `<old>`: exit code 4. A `<new>` that exists, differs from another profile's name only in letter case, is empty or contains spaces or slashes: exit code 2. A rename that changes only the letter case (`prod` to `Prod`) is allowed and keeps the secrets, also in a keyring that matches entry names regardless of case. If it fails part way, the profile keeps its old name.

It is refused, with nothing changed, when an account's secret cannot be moved: its `credential_backend` is not available in this run (e.g. `keyring` while only the file store is in use), or it is still marked `legacy_secret` from 0.1.x and the old backend is unreachable. The message says which backend is needed, or to log in again.

### auth logout

- `auth logout --profile <name>` removes the whole profile: all accounts, their secrets from every backend, and their cached resources (keep those with `--keep-inventory`; kept rows no longer take part in domain routing, the domain pickers, `domain which`, `domain list` or completion; `inventory list` still shows them). On a terminal a profile with several accounts is removed after a confirmation that lists them (`--yes` skips it); in a script, naming the profile is the confirmation.
- `auth logout <platform> --profile <name>` removes one account; the profile goes with its last account. A platform the profile has no account on: exit code 4. In a script `--profile` may be left out when the platform has one login only; with several the message names them (exit code 2).
- Stored Windows instance passwords are kept but detached from the profile, so a different account logged in later under the same name does not inherit them; see [Instances](instances.md).
- Interactively, without `--profile`, it opens a list of accounts to tick, then confirms; `--yes` skips the confirmations (inventory removed unless `--keep-inventory`). Nothing to offer: `nothing to do`, exit 0.
- A Cloudflare browser login is revoked at Cloudflare first; if that is not possible (offline, unreachable), a note says so and the account is removed anyway.
- The access key of an AWS login made with `--create-key` is deleted with the account when you agree: a terminal asks `Also delete the access key AKIA... polyctl created for IAM user <name>?`, a script deletes it with `--yes` and otherwise keeps it with a note. The key deletes itself (`iam:DeleteAccessKey`); a failure is a warning and the account is removed anyway. The IAM user is never deleted.
- If the account's backend is not available in this run, the account is removed from `config.yaml` with a warning that its secret was left in that backend.

## Interactive management

`polyctl auth manage` opens a menu, drawn on stderr (interactive flow only; otherwise it is a usage error, exit code 2, naming the commands to use). It shows the `auth list` table and offers:

| Menu entry | What it does |
| --- | --- |
| View account details | Profile, platform, credential store, whether credentials are present, created/updated times, all metadata, cached resource counts. Nothing is fetched. |
| Add an account (log in) | Pick a platform, then a profile or "New profile...", then the `auth login` flow. The menu takes no `--set`; the login asks what it needs, for Cloudflare, GoDaddy, AWS, GCP and Alibaba Cloud the method first, as `auth login <platform>` does. |
| Verify credentials | Tick accounts (Ctrl-A ticks all), get the `auth status` table. |
| Rename a profile | `auth rename` from a list. |
| Remove accounts or profiles | Tick accounts across profiles, review, confirm (default No), choose whether to keep the cached inventory (default No). With `auth manage --yes` both questions are skipped and the inventory is removed. |
| Quit | Leave the menu (`q` too). |

Keys: arrows move, space ticks, typing filters the list, enter confirms. In yes/no questions `y`/`n` select and enter confirms. Esc or Ctrl-C returns to the menu; at the top level Esc, Ctrl-C or `q` exits with code 0. The menu re-reads `config.yaml` before every action, so changes made by other polyctl commands meanwhile are kept.

`auth rename`, `auth login` and `auth logout [platform]` without their argument ask for it the same way on a terminal. Leaving such a prompt prints `cancelled` and exits 0.

## Login flows per platform

Each platform lists its `--set` keys. Required values for the non-interactive flow are under "Non-interactive".

### Cloudflare

Keys: `method`, `token`, `account_id`, `disabled_accounts`.

| `method` | Flow |
| --- | --- |
| `oauth` (preselected on a terminal) | Approve polyctl in the browser (OAuth with PKCE): choose the account and approve; polyctl waits up to 5 minutes on a `127.0.0.1` listener. Interactive only. With `--no-browser`, open the URL in a browser on the same machine (or forward the port). What it covers is a matter of the scopes you approve (below). |
| `token` (default non-interactively) | API token. On a terminal polyctl opens <https://dash.cloudflare.com/profile/api-tokens> and asks for the token. |

**API token permissions:** required `Zone:Read` and `DNS:Edit` (the "Edit zone DNS" template is a good start; `DNS:Edit` also covers the advanced nameservers of `--foundation-dns` and `zone setting foundation_dns`). Optional: `Account:Read` (list accounts), `Zone:Edit` (cache purge, development mode, SSL mode, `cf zone` create/delete/configure), R2 read and write (`cf r2`), Cache Rules and Single Redirects (`cf cache rule` / `redirect rule`), `User:Read` (show your email).

**Token or browser:**

- Browser: one approval, covers a whole account (cannot be limited to zones). It asks for the scopes of the table below; a command that needs a scope the login does not hold says which (exit code 3): log in again and approve it. polyctl refreshes the access token itself and revokes it on `auth logout`. If the refresh token is refused, the command exits with code 3: log in again. `--offline` never refreshes. Accounts whose admin disabled third-party OAuth apps are not offered: use a token.
- Token: for scripts, CI and least privilege (can be limited to zones and exact permissions). You create and delete it in the dashboard; `auth logout` only forgets it.

**Scopes of the browser login.** The first four are required; the others can be declined on the approval page.

| Scope | Used for |
| --- | --- |
| `zone.read` | listing and finding zones (every command) |
| `dns.read`, `dns.write` | DNS records; the advanced nameservers of a zone (`--foundation-dns`, `zone setting foundation_dns`) |
| `offline_access` | the refresh token |
| `cache.purge` | `cf cache purge` |
| `zone-settings.read`, `zone-settings.write` | `cf dev-mode`, `ssl-mode`, `zone setting`, and the settings `zone ensure` applies |
| `account-settings.read` | `cf account list`, the account choice at the login, account names |
| `user-details.read` | your e-mail in `whoami` and `auth list` |
| `zone.write` | `cf zone create` / `delete`, and `zone ensure` when it creates the zone |
| `cache-settings.read`, `cache-settings.write` | `cf cache rule list` / `set` |
| `dynamic-redirect.read`, `dynamic-redirect.write` | `cf redirect rule list` / `set` |
| `workers-r2.read`, `workers-r2.write` | `cf r2`: listing buckets and domains / binding and removing a domain |

- A login made with a polyctl that asked for fewer scopes holds only those: log in again to approve the others. `cf whoami` shows the scopes a login holds.
- Cloudflare does not document which requests a scope covers. A request it refuses although the login holds the scope is reported as such, with the API token permission that covers it.
- Cloudflare offers no scope for the plan of a zone (`zone delete --downgrade-enterprise`) or Argo Smart Routing (`zone setting argo_smart_routing`): when Cloudflare refuses one of them to a browser login, use an API token.

Which method a login takes without `--set method`:

- A token given with `--set token` selects `token`.
- Else, with `CLOUDFLARE_API_TOKEN` set: that token non-interactively, a question on a terminal (below).
- Else, on a terminal, polyctl asks `How do you want to log in?` with `Approve polyctl in the browser` (every account you approve) and `Enter an API token` (every account the token sees; an account-owned token sees its own account only). The browser is preselected at a first login, the stored method at a re-login, so Enter keeps the method of an account.
- Else, non-interactively, a login without a token is a usage error (exit code 2).

An account authorized in the browser is logged in again on a terminal only: non-interactively it is a usage error, unless a token is given, which changes the account to that token. `method=oauth` with `--set token` is a usage error; `CLOUDFLARE_API_TOKEN` is ignored (with a note) for `method=oauth`.

**Token from the environment:** the non-interactive flow uses `CLOUDFLARE_API_TOKEN` when `--set token` is not given (a note on stderr names the variable). On a terminal the variable is never used without asking, at a first login and a re-login alike: unless `--set token` or `--set method=oauth` decides, polyctl verifies the token and asks with one list:

- `Use the API token from CLOUDFLARE_API_TOKEN`. The question above the list says what the token belongs to, `CLOUDFLARE_API_TOKEN is set (accounts Acme, Beta)`: the accounts the token sees (up to three names), else the email of its user, else its id. A token Cloudflare refuses reads `..., but the API token is not valid: <Cloudflare's message>`, and one that could not be checked `..., but the API token could not be verified: <reason>` (see [auth login](#auth-login)).
- `Log in with the browser` (not with `--set method=token`).
- `Enter another API token`.

Each option says what it covers, as in the question above: every account the token sees, or every account you approve in the browser.

The way the login takes without the variable is preselected, so Enter never logs in to the token's account: the browser at a first login and for an account authorized in the browser, entering a token for an account that logged in with one or with `--set method=token`. Choosing the variable's token reuses its verification.

A login works on every account its credentials see ([Enabled and disabled](#enabled-and-disabled)) and asks nothing about them: none is a default.

- `account_id=<id>` names an account the credentials reach; it must be one they see, when they can list their accounts. It is stored only where one account is all the login knows: credentials that see one account (stored without the option too), a token that cannot list its accounts, and an account-owned token (its own account). Credentials that list several accounts store none, and a note says the option was not stored: a create there asks for its account (`--account` names it).
- A later login of a token that cannot list its accounts keeps the account stored before.
- `disabled_accounts=<id>,<id>,...` sets the disabled accounts; given empty, none is disabled. Without it a later login keeps the stored list. The ids are not checked against what the credentials see (an account may become visible later). Disabling every account the credentials list is a usage error.
- `accounts=...` is not an option (it existed only in unreleased builds): it is answered by the usage error for an unknown login option.
- A token that cannot list accounts (no `Account:Read`) takes `account_id` as given; without it the login works on every zone it sees, and a new zone or R2 needs `--account`. An account-owned token sees its own account only.
- Stored as the metadata `account_id`, `account_name` (the stored account, when there is one) and `disabled_accounts` (absent when none is disabled). A `config.yaml` written by an earlier release, whose `account_id` named the default account, keeps loading; that account is no longer a default.
- A login that disables more accounts drops their cached zones, records and R2 buckets at once; one that enables accounts again makes the cached sets of the login due: the next online command that reads a set syncs it, and the commands that route by domain sync the zone set before their lookup ([routing rule 5](commands.md#routing-rules)).
- When several accounts are enabled the login says so and names `polyctl cf account disable`, which leaves some out. `polyctl cf account enable` and `disable` change the disabled accounts without a new login; `account current` shows them. See [Cloudflare: Accounts](platforms/cf.md#accounts).

**Non-interactive:** export `CLOUDFLARE_API_TOKEN`, or `--set token=-` with the token on stdin (`--set token` wins). A token piped without `--set token=-` is ignored.

```sh
polyctl auth login cf                       # on a terminal: browser login
polyctl auth login cf --set method=token    # on a terminal: asks for an API token
CLOUDFLARE_API_TOKEN=... polyctl auth login cf --profile acme --set account_id=<id>                # the account of a token that cannot list its accounts
CLOUDFLARE_API_TOKEN=... polyctl auth login cf --profile acme --set disabled_accounts=<id>,<id>    # accounts kept out of every sync
echo "$TOKEN" | polyctl auth login cf --profile acme --set token=-
```

### name.com

Keys: `username`, `token`, `env`.

Username plus API token from <https://www.name.com/account/settings/api>. API access must be enabled there, and name.com may require your IP to be whitelisted.

`env` is `production` (default) or `test` (`api.dev.name.com`). The test environment needs a token created for it and your username with `-test` appended (added automatically).

**Non-interactive:** `--set username=<user> --set token=-`.

```sh
polyctl auth login namecom --profile acme
printf '%s\n' "$NAMECOM_TOKEN" | polyctl auth login namecom --profile acme --set username=acme --set token=-
polyctl auth login namecom --profile acme-test --set username=acme --set token=- --set env=test
```

### GoDaddy

Keys: `method`, `token`, `api_key`, `api_secret`, `env`, `base_url`.

Personal Access Token from <https://developer.godaddy.com/personal-access-token> (`method=pat`, default). The legacy API key + secret (`method=api_key`, selected automatically by `--set api_key` / `api_secret`) still works but is deprecated by GoDaddy for the Domains API. A method that contradicts the credential, or a token together with the key pair, is a usage error.

Which method a login takes without `--set method`:

- A token given with `--set token` selects `pat`; `--set api_key` or `--set api_secret` selects `api_key`.
- Else, on a terminal, polyctl asks `How do you want to log in?` with `Enter a Personal Access Token` and `Enter an API key and its secret`, each covering the one GoDaddy account the credential belongs to. The token is preselected at a first login, the stored method at a re-login, so Enter keeps the method of an account.
- Else, non-interactively, a re-login of an `api_key` account keeps that method and any other login takes `pat`; the credential must be given (below).

`env` is `production` (default) or `ote` (`api.ote-godaddy.com`). `base_url` overrides the API endpoint.

Production API access requires the account to hold at least one domain or be on a plan with API access; paid operations need a billing method. Otherwise requests fail with `403 ACCESS_DENIED` (exit code 3); use an OTE credential for development.

**Non-interactive:** `--set token=-`, or `--set api_key=<key> --set api_secret=-`.

```sh
polyctl auth login godaddy --profile acme
printf '%s\n' "$GODADDY_TOKEN" | polyctl auth login godaddy --profile acme --set token=-
polyctl auth login godaddy --profile acme-ote --set token=- --set env=ote
polyctl auth login godaddy --profile legacy --set api_key=... --set api_secret=-
```

### Spaceship

Keys: `api_key`, `api_secret`, `base_url`.

An API key and its secret from <https://www.spaceship.com/application/api-manager/>. The key does what its scopes allow: give it `domains:read`, which the login needs, `domains:write`, `domains:transfer`, `dnsrecords:read` and `dnsrecords:write`. What each is for: [Spaceship: Login and permissions](platforms/spaceship.md#login-and-permissions).

`base_url` overrides the API endpoint.

**Non-interactive:** `--set api_key=<key> --set api_secret=-`.

```sh
polyctl auth login spaceship --profile acme
printf '%s\n' "$SPACESHIP_API_SECRET" | polyctl auth login spaceship --profile acme --set api_key="$SPACESHIP_API_KEY" --set api_secret=-
```

### AWS

Keys: `method`, `region`, `aws_profile`, `disabled_accounts`, `access_key_id`, `secret_access_key`, `session_token`.

**Recommended: `--create-key`.** The console login lasts as long as the AWS sign-in session; `--create-key` uses one console sign-in to create an access key that does not expire, and logs in with that key from then on.

| | `console` | `--create-key` (recommended) |
| --- | --- | --- |
| Browser sign-in | at every login, and again when the sign-in session ends | once, at the login |
| How long it lasts | the sign-in session: 12 hours by default (the AWS sign-in duration setting) | until the key is deleted |
| Scripts and cron | until the session ends | yes |
| What it creates in the account | nothing | an IAM access key; an IAM user only when the console identity is not an IAM user |
| Logout | removes the login | removes the login, and deletes the key after a confirmation (`--yes` in scripts) |

| `method` | Flow |
| --- | --- |
| `console` with `--create-key` (default on a terminal) | The console sign-in below, then polyctl calls `sts GetCallerIdentity` and creates an IAM access key with the temporary credentials. **An IAM user** gets a key of its own, with the rights the console login has. **A role** (IAM Identity Center, federation) **or the root user** gets the IAM user `polyctl-login-<user>@<hostname>` (the name of this machine's bastion entries, see [Names polyctl chooses](development.md#names-polyctl-chooses); characters IAM does not take become `-`, at most 64 characters), tagged `polyctl:managed=true`, created or reused: for a role it gets the role's managed policies, inline policies and permissions boundary (a new user has the boundary from the `iam:CreateUser` call on), for the root user it gets `AdministratorAccess`; the login prints what was attached. A reused user gets exactly the rights of the new sign-in: what an earlier sign-in gave it beyond them is removed and reported. When it has access keys of other logins (another profile on this machine), whose rights change with it, a terminal asks first and a script needs `--yes`. A user of that name without the tag is refused (exit code 1) before anything is written. So is a role whose inline policies have more than the 2,048 characters IAM allows a user in all (white space not counted); a quota IAM answers with while the rights are given (at most 10 managed policies per user by default) is named in the error. IAM keeps two keys per user: when the user has two and one of them is the key polyctl created at the stored login, that key is deleted first, without asking (a script too; a failure after that says the stored login needs a new login); otherwise a terminal lists them (id, created, last used) to pick one to delete, with a confirmation; a script stops with exit code 1 naming them. polyctl waits until the new key works (new IAM keys take a few seconds to spread), then stores the login as `method=keys` with the metadata `access_key_id`, `iam_user` and `key_created_by=console` (shown by `aws account current`), and drops the console credentials. A later login with `--create-key` deletes the key polyctl created before, once the new one works and the login is stored; a login that fails to be stored deletes nothing. IAM refusing a call is exit code 3 naming the IAM actions the console identity needs: `iam:GetUser`, `iam:CreateUser`, `iam:TagUser`, `iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`, `iam:AttachUserPolicy`, `iam:PutUserPolicy`, `iam:PutUserPermissionsBoundary`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:DetachUserPolicy`, `iam:DeleteUserPolicy`, `iam:DeleteUserPermissionsBoundary`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `iam:CreateAccessKey` and `iam:DeleteAccessKey`, as far as the identity's case needs them. `--create-key` is the same as `--set method=console-key`. |
| `console` | The flow of `aws login`: sign in to the AWS Management Console in the browser, as the root user, an IAM user or a role. polyctl opens the browser and takes the sign-in back on `127.0.0.1`; with `--no-browser` on a terminal it prints the URL to open on any device (over SSH) and asks for the authorization code the browser shows. AWS Sign-In hands out credentials of 15 minutes and a refresh token bound to a key of this machine; polyctl renews the credentials before they expire, also during a long wait in one command, until the sign-in session ends (12 hours by default, see the [FAQ](faq.md#aws-why-does-the-console-login-expire-and-how-long-does-it-last)), then log in again. Nothing is written to `~/.aws`. Without `--set region` the account's home region is taken when AWS names one, else `us-east-1`. The identity needs the `signin:AuthorizeOAuth2Access` and `signin:CreateOAuth2Token` permissions (managed policy `SignInLocalDevelopmentAccess`; the root user has them). |
| `keys` | Static access key id, secret access key and optional session token: asked, passed with `--set`, or taken from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` when neither key is given with `--set` (on a terminal only when chosen, see below). |
| `profile` | Uses the profiles in `~/.aws/config` / `~/.aws/credentials`, or the files `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` name. Nothing is copied; the AWS SDK resolves them. Nothing is asked: the login works on every AWS account the profiles of those files reach, and none is a default ([AWS: Accounts](platforms/aws.md#accounts)). It checks the credentials with one profile, its home profile: `aws_profile=<name>` when given, else the previous login's, else `default`, else the others by name, the first that works. Files without a profile are exit code 4 naming them. `disabled_accounts=<id>,<id>` keeps accounts out (a re-login keeps the ones it had), the home profile's account included. |

`region` is the default region for EC2 and other regional services; Route 53 and Route 53 Domains are global.

Which method a login takes without `--set method`:

- An option only one method takes, given a value, selects that method: `access_key_id`, `secret_access_key` or `session_token` selects `keys`; `aws_profile` or `disabled_accounts` selects `profile`. It wins over the stored method. Options of two methods select none.
- `--create-key` selects the console sign-in that creates a key; with another `--set method` it is a usage error. It is a flag of the AWS login only: another platform refuses it (exit code 2).
- Else, on a terminal, polyctl asks `How do you want to log in?` with `Sign in to the AWS console, then create an access key` (one account, no expiry), `Sign in to the AWS console in the browser` (one account, ends with the sign-in session), `Enter an access key` (one account) and `Use a profile of ~/.aws/config` (every account the ~/.aws profiles reach). The profile method is listed also when the shared files hold no profile: choosing it then is exit code 4 naming the files, with `aws login`, `aws configure` and `aws configure sso` to create one. The first option is preselected at a first login, the stored way at a re-login (a key polyctl created preselects the first option), so Enter keeps the way of an account.

**Keys from the environment:** on a terminal `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` are never used without asking, at a first login and a re-login alike. Once `method=keys` is chosen (how the method is chosen does not change) and neither key is given with `--set`, polyctl verifies the key and asks `AWS_ACCESS_KEY_ID is set (AKIA..., account 123456789012). How do you want to log in?` (the access key id is not a secret; a key AWS refuses reads `..., but the access key is not valid: <error code>`, see [auth login](#auth-login)), with the options `Use the access key from AWS_ACCESS_KEY_ID` and `Enter another access key`, which is preselected. `AWS_SESSION_TOKEN` goes with the key of the environment only; another key is asked for with its own optional session token. `--set session_token` alone does not decide which key is used.

**IAM Identity Center:** the `sso` method of earlier releases is gone. An account logged in with it is exit code 3 asking to log in again; `--set method=sso` is exit code 2. An Identity Center profile of `~/.aws/config` (`aws configure sso`) still works with `method=profile`.

**Non-interactive:** a first login needs `--set method=`, `--create-key` or an option that selects the method; a re-login without one keeps its way (a key polyctl created signs in again with `--create-key`).

- `console` and `--create-key`: the URL is printed and polyctl waits up to 10 minutes for the sign-in in a browser on this machine.
- `keys`: `--set` keys or the environment variables; the session token is never asked.
- `profile`: nothing more; the home profile is chosen as above.

```sh
polyctl auth login aws --profile acme --create-key
polyctl auth login aws --profile acme --create-key --no-browser   # over SSH: paste the code
polyctl auth login aws --profile acme --set method=console --set region=eu-west-1
polyctl auth login aws --profile acme --set method=console --no-browser   # over SSH: paste the code
polyctl auth login aws --profile lab --set method=keys
printf '%s\n' "$SECRET" | polyctl auth login aws --profile ci --set method=keys --set access_key_id=AKIA... --set secret_access_key=-
polyctl auth login aws --profile legacy --set method=profile
```

### GCP

Keys: `method`, `project`, `disabled_projects`, `key_file`, `client_id`, `client_secret`, and `projects` (deprecated, no longer used).

`polyctl auth login gcp` on a terminal asks how to log in, the browser preselected, then signs in with your Google account. gcloud is not needed.

| `method` | Flow |
| --- | --- |
| `oauth` (default on a terminal) | Browser login. Opens Google's consent screen, receives the code on a loopback listener on `127.0.0.1` (authorization code with PKCE; waits up to 5 minutes without a terminal) and stores the refresh token. Uses the OAuth client built into polyctl, or your own Desktop-app client with `client_id` and `client_secret`. |
| `service_account` | `key_file=<path>`: the JSON key's contents are stored. A leading `~`, `~/` or `~\` is the home directory, also in the interactive prompt. `project` defaults to the key's `project_id`. |
| `adc` (default without a terminal) | Application Default Credentials, as written by `gcloud auth application-default login`. Nothing is stored. If none exist, polyctl prints that command (and says so when gcloud is not installed), names the other methods and exits with code 3. |

Which method a login uses:

- `--set method=` when given.
- An option only one method takes, given a value, selects that method, over the stored one: `key_file` selects `service_account`, `client_id` or `client_secret` selects `oauth`. Options of two methods select none.
- Else, on a terminal, polyctl asks `How do you want to log in?` with `Sign in with your Google account in the browser` (every project your Google account sees), `Use the key file of a service account` (every project the service account sees) and `Use the Application Default Credentials of gcloud` (every project the credentials see). The browser login with the built-in client is preselected at a first login, the stored method at a re-login, so Enter keeps the method of an account (an account without a stored method is an `adc` account). Application Default Credentials are listed also on a machine without them: choosing them there prints how to create them with gcloud and exits with code 3, as `--set method=adc` does.
- Non-interactively, the method of the account when it is logged in again, else `adc`.

An account of your own OAuth client keeps to such a client and needs `client_id` and `client_secret` again; the question then reads `Sign in in the browser with an OAuth client of your own`. To move it to the built-in client, remove it with `polyctl auth logout gcp --profile <name>` and log in again.

The built-in client:

- It is the OAuth client of the Google Cloud SDK's application-default login, so the consent screen names **Google Auth Library** and asks for access to your Google Cloud data and your e-mail address. gcloud itself is not needed. The screen lets you grant each permission separately: tick both, as a login without the Google Cloud permission is refused (exit code 3) and adds no account. Should Google stop accepting it, `method=adc`, `method=service_account` and `method=oauth` with your own client remain available.
- Its id and secret are part of the program (Google does not treat the secret of a desktop client as confidential) and are never stored: the account records `oauth_client: builtin` in `config.yaml` and its refresh token in the credential store, and takes the client from the polyctl binary in use.
- A polyctl build without a built-in client behaves as follows instead: on a terminal the question lists the browser login as `Sign in in the browser with an OAuth client of your own`, and preselects `adc` when Application Default Credentials exist, else the service account key file. `--set method=adc` without the credentials prints how to create them with gcloud and exits with code 3. `method=oauth` then needs `client_id` and `client_secret`, and an account of the built-in client cannot be used (exit code 3) until you log in again.

Projects. One account works on every project its credentials see ([Enabled and disabled](#enabled-and-disabled)) and asks nothing about them: none is a default. See [GCP: Projects](platforms/gcp.md#projects).

- The login checks the credentials against one project, the home project of the account: `project=<id>` when given; else the one stored before, when the credentials list it or cannot list projects; else the project of the Application Default Credentials or of the service account key, when listed; else the first project the credentials list. Credentials that list no project take the project of the credentials or the one stored before; without either, a terminal asks for the id and the non-interactive flow is a usage error naming `--set project=<id>`.
- The home project must be reachable (exit code 3 otherwise). The other projects are not probed at a login: a sync skips the ones that hold nothing ([GCP: Projects](platforms/gcp.md#projects)). It is not where new resources go: a create asks for its project like any other command ([Enabled and disabled](#enabled-and-disabled)).
- `disabled_projects=<id>,<id>,...` sets the disabled projects, the home project among them if you like; given empty, none is disabled. Without it a re-login keeps the stored list. Disabling every project the credentials list is a usage error.
- `projects=<id>,<id>,...`, which chose the projects of an account in 0.4.0, is accepted and no longer used: a note on stderr says so. Without `project` its first id (or the stored home project, when it is listed) is the home project, so a 0.4.0 command line keeps working.
- Stored in `config.yaml` as `project` (the home project) and `disabled_projects` (comma-separated; absent when none is disabled). A `config.yaml` written by an earlier release, whose `project` was the default project, keeps loading; that project is no longer a default.
- When the credentials list more than one enabled project the login says how many and names `polyctl gcp project disable`, which leaves some out. `polyctl gcp project enable` and `disable` change the disabled projects without a new login.
- A login that disables more projects drops what the inventory cached of them (stored instance passwords stay); one that changes the home project or enables projects again makes the cached inventory of the account due: the next online command that reads a set syncs it, and the commands that route by domain sync the zone set before their lookup ([routing rule 5](commands.md#routing-rules)).

**Non-interactive:** nothing is asked, no browser is opened, and the method is `adc` when nothing selects another. `service_account` needs `key_file` (and `project` if the key names none). `oauth` needs `client_id` and `client_secret=-` for your own client, or in a build without a built-in one; it prints the consent URL and waits up to 5 minutes for the browser to return. The disabled projects of the previous login are kept.

`--no-browser` prints the consent URL instead of opening a browser; open it in a browser on the same machine, as the code returns to `127.0.0.1`.

```sh
polyctl auth login gcp --profile acme                                          # browser login
polyctl auth login gcp --profile acme --set method=adc --set project=acme-prod
polyctl auth login gcp --profile acme --set project=acme-prod --set disabled_projects=acme-lab,acme-old
polyctl auth login gcp --profile acme-ci --set method=service_account --set key_file=./sa.json --set project=acme-ci
printf '%s\n' "$CLIENT_SECRET" | polyctl auth login gcp --profile me --set method=oauth --set client_id=<id> --set client_secret=- --set project=acme-prod
```

### Alibaba Cloud

Keys: `method`, `site`, `access_key_id`, `access_key_secret`, `region`, `disabled_accounts`, `aliyun_profile`.

Two methods. On a terminal polyctl asks `How do you want to log in?` with both, whatever the machine holds: `Enter an AccessKey` (`access_key`, one account, preselected at a first login) and `Use the profiles of the aliyun CLI` (`aliyun_profile`, every account the `~/.aliyun` profiles reach). A re-login preselects the method of the account. `--set method`, `access_key_id` or `access_key_secret` answers the question, and so do `aliyun_profile` and `disabled_accounts`, which choose `aliyun_profile`. Then it asks for the site.

- **`access_key`**: a RAM AccessKey pair from <https://ram.console.aliyun.com/manage/ak>. polyctl asks for the key id and secret, then the region. The key can also come from `--set` or, when neither key is given with `--set`, from `ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET`. On a terminal those variables are never used without asking, at a first login and a re-login alike: after the site, polyctl verifies the key and asks `ALIBABA_CLOUD_ACCESS_KEY_ID is set (LTAI..., account 1234567890). How do you want to log in?` (a key Alibaba Cloud refuses reads `..., but the AccessKey is not valid: <error code>`, see [auth login](#auth-login)), with the options `Use the AccessKey from ALIBABA_CLOUD_ACCESS_KEY_ID` and `Enter another AccessKey`, which is preselected. A key given with `--set` asks nothing about the environment.
- **`aliyun_profile`**: the login works on every account the profiles of the aliyun CLI config reach (`~/.aliyun/config.json`, or `ALIBABA_CLOUD_CLI_CONFIG`), read when used, so a profile added later is covered. No key is copied. It asks nothing after the site: it checks which account each profile reaches and prints how many profiles and accounts the login covers, and the profiles it leaves out with the reason (a `CloudSSO` profile, an unsupported mode, credentials refused). Without a CLI config, or with one without a profile, it exits with code 4 naming the file: create a profile with `aliyun configure`, or log in with an AccessKey. A config whose profiles reach no account is exit code 3. The accounts, their regions and enabling or disabling them are in [Alibaba Cloud: Accounts](platforms/aliyun.md#accounts).
- **`site`** (`cn` = aliyun.com, `intl` = alibabacloud.com) is required when adding an account; there is no default. It selects the registrar API and console links. It cannot change later: a different `--set site` is a usage error; remove and re-add the account instead. For main accounts polyctl cross-checks the site with the billing API and warns if it looks wrong (skipped for RAM users without billing permission). Accounts added before the site was required derive it from the region; log in again with `--set site=` to record it.
- **`region`**: default region for ECS (default `cn-hangzhou`). Alidns is region-independent. With `aliyun_profile` each account uses the region of its CLI profile unless `--set region` is given, which then applies to every account.
- **`disabled_accounts=<id>,<id>`** (`aliyun_profile` only, which it chooses): the accounts left out; a re-login keeps them. With a key or `--set method=access_key` it is exit code 2.
- **`aliyun_profile=<name>`** is accepted as `--set method=aliyun_profile`; the name is not used. A login of an earlier release that copied the key of one CLI profile keeps working on that account until you log in again.

**RAM permissions** (grant as needed):

| Commands | Policy |
| --- | --- |
| DNS, domains, ECS reads | `AliyunDNSFullAccess`, `AliyunDomainFullAccess`, `AliyunECSReadOnlyAccess` |
| ECS writes (instances, security groups, key pairs, `ecs instance ssh-key`) | `AliyunECSFullAccess` |
| Security group VPC lookups, `aliyun vpc` listings | `AliyunVPCReadOnlyAccess` |
| `aliyun vpc` and `aliyun eip` writes | `AliyunVPCFullAccess` (plus `AliyunResourceManagerReadOnlyAccess` to find a resource group by name) |
| `aliyun cas` | `yundun-cert:*` actions |
| `aliyun alb` | `AliyunSLBFullAccess` or `alb:*`; `ensure` also `AliyunVPCFullAccess`, `AliyunECSReadOnlyAccess`, `yundun-cert:ListUserCertificateOrder`, `AliyunResourceManagerReadOnlyAccess` |
| Listener check of `aliyun cas certificate delete` | `alb:ListLoadBalancers`, `alb:ListListeners`, `alb:GetListenerAttribute`, `alb:ListListenerCertificates`, `ecs:DescribeRegions` |

**Non-interactive:** `--set site=cn|intl` plus the key (`--set` or environment) or `--set method=aliyun_profile`. The region is never asked: `--set region`, else the previous login's, else `cn-hangzhou` (with `aliyun_profile`, each CLI profile's).

```sh
polyctl auth login aliyun --profile acme --set region=cn-hangzhou
printf '%s\n' "$AK_SECRET" | polyctl auth login aliyun --profile ci --set site=intl --set access_key_id=LTAI... --set access_key_secret=-
polyctl auth login aliyun --profile acme --set site=cn --set method=aliyun_profile
```

## Upgrading from 0.1.x

In 0.1.x a profile was one account on one platform; now it is a set of accounts, one per platform.

**Automatic:**

- `config.yaml` is converted: each old profile becomes a profile of the same name with that one platform. Names, metadata and inventory are kept; `current_profile` is ignored.
- Secrets move from the bare profile name to `<profile>/<platform>` on the first command that opens the credential store. If the old backend is unreachable, the account stays marked `legacy_secret: true`, keeps working from the old entry, and the move is retried later (`-v` shows errors).
- Cached DNS records are converted when `inventory.db` is opened.

**What changes for you:**

- `auth login <platform>` without `--profile` targets the only profile (with several, it asks or exits 5), not a profile named after the platform. Re-authenticate a converted profile with its old name: `polyctl auth login cf --profile cloudflare`.
- `auth logout` takes an optional platform: `auth logout <platform> --profile <name>` removes one account.
- To merge one-platform profiles, log in again under a common `--profile` and remove the old ones. To just rename, use `polyctl auth rename cloudflare acme`.
- Without a terminal, nothing is read from stdin unless a flag says so. Pass secrets with `--set token=-` and confirmations with `--yes`: `echo "$TOKEN" | polyctl auth login cf --set token=-`; `auth login aws` needs `--set method=`.

**Renamed flags, variables and commands** (old spellings exit with code 2):

- `--config <file>` is now `--config-dir <dir>` (the directory holding `config.yaml`).
- `--non-interactive` / `POLYCTL_NON_INTERACTIVE=1` are new (`--no-input` / `POLYCTL_NO_INPUT` from pre-0.2 `main` builds are gone).
- `POLYCTL_OUTPUT` now overrides `output:` in `config.yaml` (flag > environment > config > default).
- `--no-browser` is a flag of `auth login` and `auth manage` only.
- An unknown subcommand (`polyctl dns nosuch`, `polyctl help dns nosuch`) is a usage error (exit 2), not help with exit 0.
- `dns update` is now `dns ensure <domain> <name> <type> <value>`; `dns update --add` is now `dns add`.
- `polyctl dns set` was removed, use `polyctl dns ensure <domain> <name> <type> <value>`. `dns set` was keyed on name + type and left records of other types alone; `dns ensure` is the same on a name without records of other types, and on a name that holds one record of the type (it is updated in place, and records of other types beside it are left alone). It differs only on a name that holds records of other types and none of the type: with one, `dns ensure` now replaces it (deletes it, then creates the record: confirmed on a terminal, `--yes` in a script, exit code 2 without it); with several, it stops with exit code 5 in a script, also with `--yes`. To write a record beside such records, use `dns add`; to replace them, `dns delete` first. This also applies to 0.5.x `dns ensure -r` / `-f` runs, which created the record beside records of other types.
- `ns set <domain> --ns a,b` is now `ns set <domain> a b` (all trees).
- `--proxied true|false` is now `--proxied` / `--proxied=false`.
- `inventory list --platform` / `--type` take lists.
- `domain which` now honours `--profile` / `--platform`.
- Record data is `value` everywhere: table column `VALUE`, JSON/YAML field `value` (was `content`).

| 0.1.x | now |
| --- | --- |
| `cf token verify` | `cf whoami` |
| `namecom hello` | `namecom whoami` |
| `aws sts whoami` / `aliyun sts whoami` | `aws whoami` / `aliyun whoami` |
| (none) | `gcp whoami`, `godaddy whoami` |
| `cf dns update\|delete <zone> --id <id>` | `cf dns update\|delete <zone> <name> [<type> [<value>]]`, or `--id <id>` (`<zone> <id>` still works) |
| `namecom dns update\|delete <domain> --id <id>` | `namecom dns update\|delete <domain> <name> [<type> [<value>]]`, or `--id <id>` (`<domain> <id>` still works) |
| `aliyun dns record update\|delete <domain> --id <id>` | `aliyun dns record update\|delete <domain> <name> [<type> [<value>]]`, or `--id <id>` (`<domain> <id>` still works) |
| `aliyun dns record add` | `aliyun dns record create` |
| `godaddy dns replace` | `godaddy dns upsert` |
| `godaddy domain available` | `godaddy domain check` |
| `aws route53domains domain list\|get` | `aws route53domains list\|get` |
| `aws ec2 list\|start\|stop` | `aws ec2 instance list\|start\|stop` |
| `gcp compute list\|start\|stop` | `gcp compute instance list\|start\|stop` |
| `aliyun ecs list\|start\|stop` | `aliyun ecs instance list\|start\|stop` |

`--id` is an optional flag on `dns delete`, `cf dns update|delete`, `namecom dns update|delete`, `aliyun dns record update|delete`, `godaddy dns delete` and `gcp dns record delete`. All `whoami` commands now print `profile`, `platform`, `identity`.

**Login options:**

- Unknown `--set` keys are a usage error (0.1.x ignored them).
- Alibaba Cloud: `from_cli=` is now `aliyun_profile=`; `site=cn|intl` is required when adding an account.
- GoDaddy: `key=` / `secret=` are now `api_key=` / `api_secret=`.
- Option values have one spelling: GCP `method=adc|service_account|oauth`, GoDaddy `method=pat|api_key` and `env=production|ote`, name.com `env=production|test`. Stored accounts keep working.
