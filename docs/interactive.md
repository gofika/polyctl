# Interactive and non-interactive use

How polyctl decides whether it may ask questions, what it asks on a terminal, and what scripts must pass instead.

- [Choosing the flow](#choosing-the-flow)
- [Missing input on a terminal](#missing-input-on-a-terminal)
- [Scripts, CI and stdin](#scripts-ci-and-stdin)
- [What to pass instead of answering](#what-to-pass-instead-of-answering)
  - [Browser logins without a terminal](#browser-logins-without-a-terminal)
  - [Confirmations](#confirmations)

## Choosing the flow

| Situation | Flow |
| --- | --- |
| stdin **and** stderr are terminals | interactive |
| stdin or stderr is not a terminal (pipe, redirect, `</dev/null`, CI, cron) | non-interactive |
| `--non-interactive`, or `POLYCTL_NON_INTERACTIVE` set to `1` / `true` / `yes` | non-interactive, also on a terminal |

`--non-interactive=false` keeps a terminal interactive when the environment variable is set.

The help of the commands calls the two flows "on a terminal" (interactive) and "in scripts" (non-interactive); `polyctl --help` defines the words once.

- **Interactive**: missing arguments are picked from an arrow-key list, destructive actions ask for confirmation (default No), logins prompt for credentials and open a browser.
- **Non-interactive**: never shows a menu, asks, reads an answer or opens a browser. A missing input fails at once with a usage error (exit code 2) that names the argument, flag, `--set` key or environment variable to pass, before anything is written.

`--yes` / `-y` answers confirmations in both flows. On a terminal a missing argument is still asked for; `--non-interactive --yes` asks nothing at all and destructive actions proceed.

## Missing input on a terminal

- **Pick from a list.** A required argument with no default is offered as a list of candidates (from the platform, the local inventory or local files): type to filter, Enter to choose. Entries show what tells them apart (region or zone, status, fingerprint, expiry, account), and the sensible one is preselected (the key pair holding your `~/.ssh` key, the opposite of a switch's current state).
- **Aligned columns.** The facts of an entry are columns that start at the same position in every row; `-` stands for a fact an entry does not have (a record without a TTL), and a column no entry has a value for is not shown. A terminal too narrow for the padding shows the entries unpadded.
- **Only usable candidates.** Only available or active items that fit the choices already made (region, zone, VPC, bucket). Deprecated or retired items and arm64 types or images are never listed.
- **Create a new one.** Where polyctl can create the resource, the list ends with "Create a new ..." or "Import a new ...". New names are checked as you type; key pairs get no default name.
- **A name the list does not have.** The entry for another value ("Another name...", "New profile...", "Another domain...") stays in the list while you type and shows what you typed, `Another name: blog`; Enter there takes the text along to the next question.
- **Defaults are not asked.** Configured defaults (`defaults` in `config.yaml`, the profile's region or project, naming templates) and built-in defaults (disk size, instance type, image, TTL) are used silently.
- **Ambiguity is a choice.** A name matching several resources, a domain owned by several accounts, or a platform in several profiles is asked about instead of exit code 5.
- **A flag without its value lists its values.** A flag that takes a value but is given without one (last on the line, or followed by another flag), such as `aws ec2 instance create --region`, lists what it can be: `--region` of the AWS and Alibaba Cloud commands the enabled regions of the logins (of `--profile`), `--output` and `--profile` their values, and the flags a create asks for when they are missing (`--subnet`, `--type`, `--key-pair`, `--vswitch`, `--security-group`, `--zone`, `--network`, `--az`, `--vpc`) the same list, their `config.yaml` default skipped. In scripts it stays exit code 2, `flag needs an argument`. Other flags without their value are the same error on a terminal too.
- **Values that cannot be listed** (a record value, an address or a name to find, a new hostname) are typed and checked as typed. A proposed value is highlighted: Enter takes it, typed or pasted text replaces it, and the arrow keys or Backspace edit it.
- **Credentials are hidden.** An API key, an access key id, a secret, a token, a password or a code from the browser shows as stars and its length, `API key: ************ (12 characters)`, which tells whether a paste arrived whole (on Windows the length alone, after Enter). Backspace takes back a character, Ctrl-U all of them. Several values pasted at once, one per line, answer one question each. `--set key=-` of `auth login` asks the same way on a terminal.
- **A refused login is asked again.** When the platform refuses the credentials you typed, `auth login` says why and offers to enter them again; the platform, the profile and the way to log in stay as chosen. A No ends with exit code 3.
- **Nothing to choose.** An empty list is `nothing to do: ...` and exit code 0 for a command acting on an existing resource; for a create it is a usage error (exit code 2) naming the flag.
- **Leaving** with Esc, Ctrl-C or Ctrl-D prints `cancelled`, changes nothing and exits 0.
- `--dry-run` still asks for missing input. `--yes` answers confirmations only and never picks anything.

Commands without required input ask nothing in either flow, for example `auth list`, `auth status`, `sync`, `inventory`, `domain index`, `domain list` and every platform `list` without arguments.

## Scripts, CI and stdin

In the non-interactive flow stdin is data, not a conversation: a piped `y` confirms nothing. stdin is read only where a command says so:

- `--set key=-` on `auth login` reads that key's value, one line per such key in the order given.
- `aws rds instance create --password-stdin` reads the master password (one line).

No login reads a token from stdin on its own, so an open pipe without data never blocks. Notes and errors are plain lines on stderr; results go to stdout.

A re-authentication (`auth login` for an account the profile already has) reuses what the previous login recorded (username, start URL, account, role, project, region, method), so usually only the secret has to be passed again.

```sh
# scripts and CI: nothing is asked
printf '%s\n' "$NAMECOM_TOKEN" | polyctl auth login namecom --profile acme --set username=acme --set token=-
polyctl dns delete example.com www A --yes
polyctl aliyun ecs instance stop i-0123456789 --yes

# the same guarantees on your own terminal
polyctl --non-interactive auth logout         # usage error: --profile <name> is required
POLYCTL_NON_INTERACTIVE=1 polyctl dns delete example.com www A
#   usage error: confirmation required: pass --yes to proceed (would delete 2 records in zone example.com)
```

## What to pass instead of answering

The usage error always names what is missing. The table covers accounts, the platform-neutral commands and the inputs that are not a simple resource argument.

### Accounts and logins

| Command | Interactive flow asks | Non-interactive flow requires |
| --- | --- | --- |
| `auth login` | the platform | `auth login <platform>` |
| `auth login <platform> --set key=-` | the value of `key` (hidden for secrets) | the value on stdin, one line per `key=-` |
| `auth login <platform>`, with several profiles | "Log in to <platform> in which profile?": a profile, or "New profile..." and its name | `--profile <name>` (exit code 5 without it); a new name creates that profile |
| `auth login <platform>`, of another account than the one in the profile | whether it goes to a new profile, with its name, or takes the place of the stored one | nothing is asked: the stored one is replaced, and a note names it; `--profile <new name>` keeps both |
| `auth rename` | the profile, then the new name | `auth rename <old> <new>` |
| `auth logout [platform]` | the accounts to remove, "Remove N entries?" and "Keep cached inventory?" (`--yes` skips both questions); for an AWS login made with `--create-key`, "Also delete the access key ...?" (`--yes` deletes it) | `--profile <name>`; `--keep-inventory` keeps the cache; `--yes` deletes the access key an AWS `--create-key` login created |
| `auth manage` | everything, in a menu | not available: use `auth list`, `login`, `status`, `rename`, `logout --profile` |
| a platform command that is not a list, several profiles hold the platform and none holds what it names | the profile (once per run) | `--profile <name>` (exit code 5 without it) |
| `auth login cf` | with `CLOUDFLARE_API_TOKEN` set, whether to use that token (the accounts it sees shown, or that it is not valid or could not be verified), log in with the browser or enter another, the way taken without the variable preselected; else how to log in (`Approve polyctl in the browser`, preselected at a first login, or `Enter an API token`, each with what it covers; a re-login preselects the method of the account); the browser approval waits up to 5 minutes (`--no-browser` prints the URL); nothing about the accounts (every account the login sees is enabled, none is a default) | `CLOUDFLARE_API_TOKEN` or `--set token=-`; `--set account_id=<id>` for a token that cannot list its accounts; `--set disabled_accounts=<id>,<id>,...` to keep accounts out |
| `auth login cf --set method=token` | the API token | `CLOUDFLARE_API_TOKEN` or `--set token=-`, as above |
| `auth login cf --set method=oauth` | browser approval | not available: leave `--set method=oauth` out and pass `CLOUDFLARE_API_TOKEN` or `--set token=-` |
| `auth login namecom` | username and API token | `--set username=<user> --set token=-` |
| `auth login godaddy` | how to log in (`Enter a Personal Access Token`, preselected at a first login, or `Enter an API key and its secret`, each with what it covers; a re-login preselects the method of the account; `--set token`, `api_key` or `api_secret` answers it), then the token, or the key and secret | `--set token=-`, or `--set api_key=<key> --set api_secret=-` |
| `auth login spaceship` | the API key and its secret | `--set api_key=<key> --set api_secret=-` |
| `auth login aws` | how to log in (`Sign in to the AWS console, then create an access key`, preselected at a first login, `Sign in to the AWS console in the browser`, `Enter an access key` or `Use a profile of ~/.aws/config`, each with what it covers; the profile method is listed also when the shared files hold no profile, and then says how to create one (exit code 4); a re-login preselects the way of the account; `--create-key`, or an option only one method takes, answers it, as `--set access_key_id` does for `keys`), then what the method needs, as below | `--create-key` or `--set method=console\|keys\|profile` (a re-login keeps its way) |
| `auth login aws --create-key` | the console sign-in as below; then, when the IAM user already has two access keys, which one to delete (id, created, last used) and a confirmation | the console sign-in as below; an IAM user with two access keys is exit code 1 naming them |
| `auth login aws --set method=keys` | with `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` set, whether to use that key (its id and account shown, or that it is not valid or could not be verified) or enter another (preselected); else access key id, secret, optional session token | `--set access_key_id=<id> --set secret_access_key=-` (`--set session_token=-`), or `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ `AWS_SESSION_TOKEN`) |
| `auth login aws --set method=profile` | nothing: every account the profiles of `~/.aws/config` / `~/.aws/credentials` reach is enabled and none is a default (no profile is exit code 4) | nothing: the credentials are checked with `--set aws_profile=<name>`, else the previous login's profile, else `default`, else the others by name; `--set disabled_accounts=<id>,<id>` keeps accounts out (else the previous login's are kept) |
| `auth login aws --set method=console` | nothing: polyctl opens the browser to sign in to the AWS console and takes the sign-in back on `127.0.0.1`; with `--no-browser` it prints the URL to open on any device and asks for the authorization code the browser shows | nothing: the URL is printed and polyctl waits for the sign-in in a browser on this machine |
| `auth login gcp` | how to log in (`Sign in with your Google account in the browser`, preselected at a first login, `Use the key file of a service account` or `Use the Application Default Credentials of gcloud`, each with what it covers; Application Default Credentials are listed also when the machine has none, and then print the gcloud command that creates them (exit code 3); a re-login preselects the method of the account; `--set key_file`, `client_id` or `client_secret` answers it; a build without the built-in client preselects `adc` when Application Default Credentials exist, else the key file); for the browser, approval with the built-in OAuth client (`--no-browser` prints the URL), and nothing about the projects (every project the credentials see is enabled, none is a default); the id of one project only when the credentials list none and nothing names one | `adc`: Application Default Credentials must exist (exit code 3 otherwise); `--set project=<id>` when the credentials list no project and name none; `--set disabled_projects=<id>,<id>,...` to keep projects out (else the disabled projects of the previous login are kept) |
| `auth login gcp --set method=service_account` | the key file; the project when the key names none | `--set key_file=<path>` (`--set project=<id>` when needed) |
| `auth login gcp --set method=oauth` | browser approval; client id and secret first for an OAuth client of your own | `--set client_id=<id> --set client_secret=-` for an OAuth client of your own (required in a build without a built-in one) |
| `auth login aliyun` | how to log in (`Enter an AccessKey`, one account, preselected at a first login, or `Use the profiles of the aliyun CLI`, every account they reach; a re-login preselects the method of the account; `--set method`, `access_key_id` or `access_key_secret` answers it, and so do `aliyun_profile` and `disabled_accounts`, which choose the aliyun CLI); the site (`cn` / `intl`, no default); for the aliyun CLI nothing more (the login says which accounts the profiles reach; no config or no profile is exit code 4); for an AccessKey, with `ALIBABA_CLOUD_ACCESS_KEY_ID` and `ALIBABA_CLOUD_ACCESS_KEY_SECRET` set, whether to use that key (its id and account shown, or that it is not valid or could not be verified) or enter another (preselected); else AccessKey ID and Secret; then the default region | `--set site=cn\|intl` (kept from the first login) and `--set access_key_id=<id> --set access_key_secret=-`, or `ALIBABA_CLOUD_ACCESS_KEY_ID` + `ALIBABA_CLOUD_ACCESS_KEY_SECRET`, or `--set method=aliyun_profile` (`--set disabled_accounts=<id>,<id>` keeps accounts out); region defaults to the previous login's, then `cn-hangzhou` (each CLI profile's for the aliyun CLI) |

### Platform-neutral commands

| Command | Interactive flow asks | Non-interactive flow requires |
| --- | --- | --- |
| any command given a name that several owners or resources have | which one | `--profile` / `--platform`, or the id (exit code 5 otherwise). When the candidates are of one login (zones of one name in several Cloudflare accounts of a login, or in several projects of a GCP account) neither flag chooses: use the platform's own command, `polyctl cf ... --account <id or name>` or `polyctl gcp dns ... --project <id>`, or its zone id, as the error says |
| `dns list` / `add` / `ensure` / `delete` without `<domain>` | the zone, from the indexed zones | `<domain>` |
| `dns add` with a record given only in part (`<domain>`, `<domain> <name>`, `<domain> <name> <type>`) | what is missing, in the order name, type, value: the name from the names of the zone, `@` for the apex, or typed in (never taken to be the apex without asking); the type, the one the name already has preselected; the value | `<name> <type> <value>` |
| `dns ensure` without a record, `--record` and `--file`, or with a record given only in part | one record, as `dns add` asks for it, with the current value of the record proposed; values until one is left empty. With `--record` or `--file` and no positional record: nothing | `<name> <type> <value>...`, `--record` or `--file` |
| `dns ensure` on a name that holds several records of other types, or ones the record cannot share the name with | the records are listed, then: replace them (confirmed), keep them and add the record beside them (when the types can share the name), or cancel | nothing: exit code 5, with or without `--yes`; use `dns add` to add the record beside them, or `dns delete` first. See [What ensure changes](commands.md#what-ensure-changes) |
| `dns ensure` on a name that holds several records of the type, none of them with the value | the records are listed, then: add the record beside them, replace them with it, or cancel | nothing: exit code 5; use `dns add`, or `--prune-duplicates` to replace them |
| `cf dns create` / `namecom dns create` / `aliyun dns record create` / `godaddy dns add` / `godaddy dns upsert` / `spaceship dns add` / `spaceship dns upsert` / `aws route53 record upsert` / `gcp dns record upsert` with a record given only in part | what is missing, as `dns add` asks for it; the upserts show the current values of the set, propose the first and ask for values until one is left empty | `<name> <type> <value>` (`<value>...` for the upserts) |
| `dns delete` with only `<domain>` | the records to delete (multiple choice; SOA and apex NS not offered) | `<name> [<type> [<value>]]`, `--id` or `--all` |
| `dns delete <domain> <name>` when the name has records of several types | the records of the name to delete (multiple choice, none ticked; with their ids), after a line that names the types | `<type>` (exit code 5 otherwise, with or without `--yes`) |
| `cf dns delete` / `namecom dns delete` / `godaddy dns delete` / `spaceship dns delete` / `aliyun dns record delete` with only `<zone>` (`<domain>`), or with a `<name>` of several types | the records to delete, as `dns delete` lists them | `<name> [<type> [<value>]]` or `--id`; `<type>` for a name of several types (exit code 5 otherwise, with or without `--yes`) |
| `cf dns update` / `namecom dns update` / `aliyun dns record update` with only `<zone>` (`<domain>`), or when several records match | the one record to update; without a flag that changes something, the new value (the current one is proposed) | `<name> [<type> [<value>]]` or `--id` (exit code 5 when several records match, with the candidates listed); a flag that changes something |
| `aws route53 record delete` / `gcp dns record delete` with a `<name>` of several types | the record set of the name, after a line that names the types | `<type>` (exit code 5 otherwise, with or without `--yes`) |
| `domain info` / `which` / `ns check` / `ns get` / `ns set` without `<domain>` | the domain, from the index | `<domain>` |
| `domain ns set <domain>` without nameservers (also `namecom` / `godaddy` / `spaceship` / `aliyun` / `aws route53domains`) | the nameservers of an indexed DNS zone of the domain, or typed | `<nameserver>...` |
| `find` without a query | the IP address, DNS name, resource name or id | `<ip\|dns-name\|name\|id>` |
| `cert ensure` / `cert get` without `<domain>` | the domain or certificate | `<domain>` |
| `cert deploy` without `<domain>` or `--all` | every due certificate, or one | `<domain>` or `--all` |
| `cert ensure` / `cert deploy`, first ACME registration | the e-mail address, then agreement to the CA's terms | `--email` (or `cert.email`) and `--agree-tos` (or `cert.agree_tos: true`) |
| every command in [Confirmations](#confirmations) | yes/no (default no) after showing what it affects | `--yes` |

### Platform commands

Platform commands follow the same rules: a missing resource argument (zone, instance, group, volume, certificate...) is picked from a list, and scripts pass the positional argument or flag the usage error names. A name several resources share is exit code 5 in scripts; pass the id. Inputs worth knowing in advance:

- **GCP resources of one name in several projects** (also zones, regions or accounts): on a terminal polyctl asks which one this call means, in a list that shows the project and the zone or region of each. Scripts get exit code 5 with the candidates listed and the flags that choose named: `--project <id>`, `--zone <zone>` (or `--region <r>` / `--global`), `--profile <name>`, whichever differ among the candidates, or the numeric id (the zone id `<project>/<managed zone>` for a managed zone). This holds for instances, load balancers and their components, firewall rules, SSL certificates, networks and managed zones. See [GCP: Projects](platforms/gcp.md#projects).
- **Cloudflare zones or R2 buckets of one name in several accounts**: on a terminal polyctl asks which one this call means, in a list that shows the account of each. Scripts get exit code 5 with the candidates listed and what chooses named: `--account <id or name>`, the zone id for a zone, and `--profile <name>` when the candidates are of different logins. See [Cloudflare: Accounts](platforms/cf.md#accounts).
- **Where a new resource goes** (`gcp compute instance create`, `firewall create` / `ensure`, `ssl-certificate create`; `cf zone create` / `ensure`; `aws ec2 instance create`, `key-pair import` / `ensure`, `security-group create` / `ensure`, `volume create`, `elbv2 ... create`, `acm certificate request` / `import`, `rds instance create`, `cloudfront distribution create`): no project or account is a default. `--project` / `--account` names it; else the only enabled one is used without a question; with several, a terminal lists them, with a note naming the flag that skips the question, and scripts get exit code 5 with the candidates and the flag. Cloudflare credentials that cannot list their accounts are offered the account their login stores and the accounts of their zones; with none, a new zone needs `--account <id>` (exit code 2).
- **Cloudflare accounts.** `cf account enable` without accounts opens a list to tick: every account the credentials see, the enabled ones ticked; what is ticked on Enter is enabled and the rest is disabled, and nothing else is asked. At least one stays ticked. `cf account disable` never opens the list: it takes the accounts to disable, and without one it is exit code 2 on a terminal too. Scripts pass the ids or names to either command (exit code 2 without them). A name two visible accounts carry, in these commands and in `--account`, is a list to choose from on a terminal and exit code 5 for scripts, which pass the id. See [Cloudflare: Accounts](platforms/cf.md#accounts).
- **AWS accounts.** `aws account enable` without arguments opens a list to tick, as for Cloudflare: what is ticked on Enter is enabled and the rest is disabled. `aws account disable` never opens the list. Scripts pass AWS profile names or account ids (exit code 2 without them). A login made with the AWS console or access keys has one account: these commands are exit code 7 there. See [AWS: Accounts](platforms/aws.md#accounts).
- **Alibaba Cloud accounts.** `aliyun account enable` without arguments opens the same list to tick. `aliyun account disable` never opens the list. Scripts pass aliyun CLI profile names or account ids (exit code 2 without them). A login made with an AccessKey has one account: these commands are exit code 7 there. A command that creates something on a login of several enabled accounts lists them on a terminal; scripts pass `--account` (exit code 5 without). See [Alibaba Cloud: Accounts](platforms/aliyun.md#accounts).
- **GCP projects.** `gcp project enable` without ids opens a list to tick: every project the credentials see, the enabled ones ticked; what is ticked on Enter is enabled and the rest is disabled, and nothing else is asked. At least one stays ticked. `gcp project disable` never opens the list: it takes the projects to disable, and without one it is exit code 2 on a terminal too. Scripts pass the ids to either command (exit code 2 without them). See [GCP: Projects](platforms/gcp.md#projects).
- **Key pairs** (`aliyun ecs instance create` / `ensure`, `aliyun ecs key-pair ensure`, `aws ec2 key-pair ensure`, `aws ec2 instance create`) without `--ssh-key`, `--ssh-key-file`, `--key-pair` or a default (`defaults.aws.key_name`, `defaults.aliyun.ecs_key_pair`): on a terminal you pick an existing key pair or import one from `~/.ssh/*.pub`, another file or a pasted key. Scripts pass `--key-pair <existing>`, or `--ssh-key` / `--ssh-key-file` with `--key-pair` to import (exit code 5 when the key is registered under several names and `--key-pair` picks none).
- **Windows on AWS**: `aws ec2 instance create --os windows` (or a Windows `--ami`) with `--key-pair` needs `--key-file`, the RSA private key used to decrypt the password (never stored).
- **RDS password**: `aws rds instance create` takes `--password-stdin` or `--password-env <VAR>`; on a terminal without either it is typed twice (at least 8 characters).
- **Instance SSH keys** (`ssh-key list` / `add` / `remove` on AWS, GCP, Alibaba Cloud): scripts pass `<name|id>`, `--ssh-key` / `--ssh-key-file` / `--fingerprint`. On AWS and Alibaba Cloud an encrypted local key needs an SSH agent (`SSH_AUTH_SOCK`; on Windows the OpenSSH agent service is used without it), and an unknown host key needs `--accept-new-host-key`. See [instances](instances.md).
- **GCP instance create** of a Linux instance needs an SSH key (`--ssh-key`, `--ssh-key-file`, `defaults.gcp.ssh_keys`) unless the project metadata holds keys or enables OS Login; `--subnet` when the network has several ordinary subnetworks in the region.
- **Region of a new instance or database** (`aws ec2 instance create`, `aws rds instance create`, `aliyun ecs instance create`, and `aliyun ecs instance ensure` of a new instance): `--region`, else `defaults.<platform>.region`; the login's region is not used. A terminal lists the enabled regions of the account, the region most of the profile's resources of that kind are in preselected (else the login's); scripts get exit code 2. Compute Engine takes `--zone`, which names the region.
- **Subnet of an AWS instance**: optional. Without `--subnet` or `defaults.aws.subnet_id` a default subnet of a zone that offers the type is used; a terminal lists `No preference` first, then the subnets of the region.
- **Create never creates dependencies**: when a create has nothing to pick from (no VPC, subnet, vSwitch, idle EIP, target group, certificate), it is a usage error naming the flag; the `ensure` commands create what is missing. The one exception is the `polyctl-bastion-ssh` / `-rdp` group or firewall rule an instance create makes for its login port ([Opening the login port](instances.md#opening-the-login-port)); `--access=false` leaves it out.
- **Several choices typed at once** (`security-group rule add`, `alb acl entry add`): one rule or CIDR per line, an empty line ends the list.

Each platform page lists its commands and flags: [Cloudflare](platforms/cf.md), [Name.com](platforms/namecom.md), [GoDaddy](platforms/godaddy.md), [Spaceship](platforms/spaceship.md), [AWS](platforms/aws.md), [GCP](platforms/gcp.md), [Alibaba Cloud](platforms/aliyun.md).

### Browser logins without a terminal

These logins need a person in a browser but nothing typed into polyctl, so they also work non-interactively: polyctl prints the URL, does not open a browser and waits a bounded time.

- `auth login aws --set method=console` prints the sign-in URL and waits up to 10 minutes for the sign-in in a browser on this machine.
- `auth login gcp --set method=oauth` prints the consent URL and waits up to 5 minutes (on a terminal, until Ctrl-C).

The browser login of Cloudflare (`auth login cf` on a terminal, `--set method=oauth`) is interactive only.

### Confirmations

These commands ask one yes/no question (default no) before they delete, stop or overwrite something, after showing what is affected. `--yes` answers yes and nothing is asked, in both flows. In the non-interactive flow `--yes` is required: without it the command is a usage error (exit code 2) naming `--yes`. Declining, or leaving the question with Ctrl-C or Ctrl-D, changes nothing and is exit code 0 (`cancelled`). A `--dry-run` asks nothing and needs no `--yes`. This is the one list of confirming commands; the other pages point here.

- Core: `dns ensure` before it replaces the records of another type on a name (the records that go are listed first; one record is replaced after this confirmation, several only after a choice on a terminal, see [What ensure changes](commands.md#what-ensure-changes)), `dns delete` when the selector matches several records (they are listed first with their ids and the way to delete one of them only, `<value>` or `--id`, also when a script without the confirmation is refused; answering no repeats that hint), `dns delete --all` (a script without the confirmation is refused before the zone is read), and `cert deploy --prune-expired` before it deletes expired certificates.
- Accounts: the interactive `auth logout` (its two confirmations), `auth logout --profile` of a profile with several accounts (one account is removed at once) and the removal inside `auth manage`. In the non-interactive flow `auth logout` needs `--profile` instead, and `auth manage` is not available.
- AWS: `ec2 instance stop` (not asked for an instance stopped already; a script without the confirmation is refused before any lookup), `ec2 instance delete` (alias `terminate`), `ec2 instance resize` of a running instance (a stopped one needs no confirmation), `ec2 security-group delete` and `rule remove`, `ec2 volume detach` (`--force` always needs `--yes`) and `delete`, `elbv2 load-balancer delete`, `target-group delete` and `listener delete`, `rds instance delete`, `acm certificate delete` (refused while something uses the certificate), `cloudfront distribution disable` (not asked for one disabled already) and `cloudfront distribution delete` (one question for disabling and deleting), and `route53 record delete` (the values of the record set are listed first; a script without the confirmation is refused before anything is read when it gives `<name> <type>`, and once the `<name>` is known to mean one record set when it gives the name alone; a missing set is exit code 4 and asks nothing).
- GCP: `compute instance stop` (not asked for an instance stopped already; a script without the confirmation is refused before any lookup), `delete` (alias `terminate`), `reboot` (a hard reset), `resize` of a running instance, `update` of the Shielded VM options of a running instance and `password --reset` (a script without the confirmation is refused before any lookup), `compute disk delete` (an attached disk is refused before anything is asked), `compute snapshot delete`, `compute snapshot-schedule update` (the disks the schedule is on are shown first), `delete` (a schedule on a disk is refused before anything is asked), `attach`, `detach`, and `create` with `--disk` (without it nothing is asked), `compute address delete` (an address in use is refused before anything is asked), `compute instance detach-disk`, `compute instance metadata remove`, `compute instance reinstall` (a temporary external IP is asked about first, with yes preselected), `compute instance nic update` (what is unchanged already asks nothing), `compute firewall delete`, `compute ssl-certificate delete`, `compute load-balancer delete`, the `delete` of `compute backend-service`, `forwarding-rule`, `health-check` and `instance-group`, and `dns record delete` of a whole record set (its values are listed first with their ids and, for several, the way to delete one of them only; a script without the confirmation is refused before anything is read when it gives `<name> <type>`, and once the `<name>` is known to mean one record set when it gives the name alone; one value, `<value>` or `--id`, asks nothing). `sql instance update` asks before every change, and names the restart when the change brings one (point-in-time recovery, or the automated backups switched off). `sql instance restore` asks before it makes the new instance, which is billed until it is deleted, and `sql instance delete` after showing what becomes of the backups (an instance with deletion protection is refused before anything is asked).
- Alibaba Cloud: `ecs instance stop` (a script without the confirmation is refused before the account is opened), `delete` (alias `terminate`), `reboot --force` (a forced stop; a plain reboot asks nothing) and `resize` of a running instance, `ecs security-group delete` and `rule remove` (nothing to remove asks nothing), `alb load-balancer delete`, `listener delete`, `server-group delete` and `acl delete`, `cas certificate delete`, and `dns record delete` when the selector matches several records (as the core `dns delete`, with `--line` as one more way to delete one of them only; one record is deleted at once).
- Instances: `ssh-key remove` of `aws ec2 instance`, `gcp compute instance` and `aliyun ecs instance` (a script without the confirmation is refused before the instance is looked up; nothing to remove asks nothing).
- Cloudflare: `dns delete` when the selector matches several records (as the core `dns delete`: listed first with their ids and the way to delete one of them only, `<value>` or `--id`; one record is deleted at once), `r2 domain detach`, `zone delete`, and `cache rule set --replace` / `redirect rule set --replace` when they would delete rules.
- name.com: `dns delete` when the selector matches several records (as the core `dns delete`; one record is deleted at once).
- GoDaddy: `dns delete` when the selector matches several records (as the core `dns delete`; one record is deleted at once). `dns add` and `dns upsert` do not confirm.
- Spaceship: `dns delete` when the selector matches several records (as the core `dns delete`; one record is deleted at once). `dns add` and `dns upsert` do not confirm.
