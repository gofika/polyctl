# GCP

Commands under `polyctl gcp`: Cloud DNS, Compute Engine instances, disks, snapshots and snapshot schedules, firewall rules, networks, SSL certificates and load balancers, Cloud SQL instances with their backups, a check of the backups of every disk and database, and the Redis instances of Memorystore.

- [Login and permissions](#login-and-permissions)
- [Projects](#projects)
- [Common behaviour](#common-behaviour)
- [Command summary](#command-summary)
- [Cloud DNS](#cloud-dns)
- [Instances](#instances)
- [Disks and snapshots](#disks-and-snapshots)
- [Firewall rules](#firewall-rules)
- [Networks and subnetworks](#networks-and-subnetworks)
- [Static addresses](#static-addresses)
- [SSL certificates](#ssl-certificates)
- [Load balancers](#load-balancers)
- [Cloud SQL](#cloud-sql)
- [Backup check](#backup-check)
- [Memorystore for Redis](#memorystore-for-redis)

## Login and permissions

```sh
polyctl auth login gcp --profile acme                                             # browser login, gcloud not needed
polyctl auth login gcp --profile ci --set method=service_account --set key_file=./sa.json
polyctl auth login gcp --profile adc --set method=adc --set project=acme-prod     # Application Default Credentials
polyctl auth login gcp --profile adc --set project=acme-prod --set disabled_projects=acme-lab,acme-old   # keep unused projects out
polyctl auth login gcp --profile me --set method=oauth --set client_id=<id> --set client_secret=-
```

- `method` is `oauth` (preselected at a first login on a terminal, where the login asks for the method and a re-login preselects the method of the account: consent in the browser with polyctl's built-in OAuth client, or your own with `client_id` / `client_secret`; refresh token stored), `service_account` (JSON key file, stored in the credential store) or `adc` (default without a terminal: Application Default Credentials from `gcloud auth application-default login`). Details, including what the consent screen shows and builds without a built-in client, in [Accounts](../accounts.md#gcp).
- One account works on every project its credentials see ([Projects](#projects)), and a login asks nothing about them: none is a default. The login checks the credentials against one project, the **home project** (`--set project=<id>`, else the previous login's when listed, else the project of the credentials when listed, else the first listed); a service account key that names no project needs `--set project=<id>` in scripts. `--set disabled_projects=a,b` sets the disabled projects (given empty, none is disabled); without it a re-login keeps them. `--set projects=...` of 0.4.0 is accepted with a note and no longer used. See [Accounts: GCP](../accounts.md#gcp).
- `polyctl gcp whoami` checks the credentials and shows the home project, how many projects are enabled, the disabled projects, the account and the login method. It checks them by reading the home project or, when the credentials may not do that, its Cloud DNS zones. `gcp project list` / `gcp project current` show the projects.
- The Compute Engine API must be enabled in a project whose Compute Engine resources are used. A command that works on one project (a change, or a list or lookup of the project named with `--project`) and meets a disabled API is exit code 3 and names what is missing. A list, lookup or sync over the enabled projects does not fail for it: the project holds nothing there and is skipped with exit code 0 and a note ([Projects in which an API is not enabled](#projects)).
- A missing permission (`compute.instances.*`, `compute.addresses.*`, `compute.firewalls.*`, `compute.sslCertificates.*`, `compute.targetHttpsProxies.setSslCertificates`, ...) is a real failure, exit code 3, and names what is missing; in a sync over several projects it fails that project alone, as [Projects](#projects) says.
- The Cloud SQL commands need the Cloud SQL Admin API (`sqladmin.googleapis.com`) enabled in the project of the instances, the Redis commands the Memorystore for Redis API (`redis.googleapis.com`). Every login already covers it (the scope `cloud-platform`): none has to be repeated. A project without the API is treated as the Compute Engine API is: skipped with a note in a list over the projects, exit code 3 for a command on that project alone. See [Cloud SQL](#cloud-sql) for the permissions and for the project the requests are counted against.

See [Accounts](../accounts.md) for profiles and all login options.

## Projects

One GCP account of a profile works on **every project its credentials see**, the ones created later included. A project is **enabled** unless you disabled it, and none is a default. The model is the same for Cloudflare and AWS accounts and is explained once in [Accounts: Enabled and disabled](../accounts.md#enabled-and-disabled).

| | Covers |
| --- | --- |
| Inventory sync (`polyctl sync`, automatic refreshes), `find`, `inventory list` | every enabled project |
| Looking up a resource by name (instance, load balancer and its components, firewall rule, certificate, network, managed zone) | every enabled project |
| Domain routing of the platform-neutral `dns` commands, `cert deploy` | every enabled project |
| List commands (`instance list`, `firewall list`, `dns zone list`, ...) | every enabled project; each row names its project |
| Creating a resource (`instance create`, `firewall create`, `firewall ensure` of a rule that does not exist, `ssl-certificate create`) | the project of `--project`, else the only enabled one; with several, a list on a terminal and exit code 5 in scripts |
| A command that takes an instance (`load-balancer ensure <instance>`, `firewall ensure --instance`) | the project of the instance |

```sh
polyctl gcp project list                      # visible projects; ENABLED says yes or no
polyctl gcp project current                   # the disabled projects (works offline)
polyctl gcp project enable                    # on a terminal: one list of every project, the enabled ones ticked
polyctl gcp project enable acme-lab           # take one back
polyctl gcp project disable acme-lab acme-old # keep projects that are not used out of every sync, list and lookup
polyctl gcp project disable acme-lab --dry-run -o json     # report only
```

- **Enabled** is everything the credentials list (lifecycle `ACTIVE`) minus what you disabled. Nothing has to be enabled: a project created tomorrow is covered by the next sync of each set. **Disable** the projects that are certainly not used; they cost requests in every sync otherwise.
- **No default.** A command that creates something puts it in the project `--project` names, else in the only enabled project. With several, a terminal lists them (a note names `--project` to skip the question next time) and the non-interactive flow exits with code 5, naming the projects and `--project <id>`; `--dry-run` follows the same rule. A lookup by name reads every enabled project.
- Only the disabled projects are stored (`disabled_projects` in `config.yaml`, next to `project`, the home project the login checked the credentials against); `enable` and `disable` change them without a new login. A `config.yaml` of an earlier release whose `project` was the default project keeps loading; that project is no longer a default. The enabled projects are read from Google Cloud: once per command that syncs or reads live across the projects (one Resource Manager request), and not at all by a command the cached inventory answers, by a create, or by a command given a full id.
- `project list` needs the network (`--offline`: exit code 6). Columns: `PROJECT_ID`, `NAME`, `NUMBER`, `STATE`, `ENABLED` (`yes` / `no`); stderr says `<n> projects via gcp/<profile>, <e> enabled, <d> disabled`. JSON and YAML are a list of `{"profile", "project_id", "name", "project_number", "state", "enabled", "selected"}`; `selected` is a deprecated copy of `enabled`, kept for scripts written for 0.4.0. The disabled projects the credentials do not list are shown without name and state, with a note naming `polyctl gcp project enable <id>`, which forgets it.
- `project current` reads the local configuration only (works with `--offline`). It shows the GCP login of every profile (of `--profile` alone when given), one row per profile, like a list: JSON and YAML are a list of `{"profile", "disabled_projects", "method", "account"}` whatever the number of profiles; `disabled_projects` is always a list. The table has the columns `PROFILE`, `METHOD`, `ACCOUNT`, `DISABLED_PROJECTS` (`none` when nothing is disabled). Until 0.6.3 it showed one profile, as one object, and asked for the profile when several have a GCP login. The field `projects` of 0.4.0 is gone, since the enabled projects are no longer stored: read them with `polyctl gcp project list -o json`.
- `disable <id>...` changes nothing in Google Cloud. It drops what the inventory cached of the projects at once (stored instance passwords stay); nothing is synced again because of it. A project that is disabled already is left as it is (exit code 0); one the credentials do not see is exit code 4. With `--offline`, or with credentials that cannot list projects, the ids are taken as they are, with a note.
- Any project can be disabled, the home project included. Disabling every project is exit code 2 (use `polyctl auth logout gcp`).
- `enable <id>...` takes disabled projects back and makes the cached sets of the account due: each set is synced by the next online command that reads it, and the commands that route by domain (`polyctl dns`, `polyctl domain` other than `domain list`, which prints the index as it stands, and the DNS-01 challenge of `polyctl cert`) sync the zone set before they look a domain up, once ([routing rule 5](../commands.md#routing-rules)). A project that is enabled already is exit code 0 (nothing to do); one that is neither disabled nor visible is exit code 4 (name it with `--project` for one call). A disabled project that is no longer visible is simply forgotten. Works with `--offline` for projects that are disabled.
- **`enable` manages which projects are enabled. Without arguments, on a terminal, it opens the list**: every project the credentials see, the enabled ones ticked. What is ticked when you confirm is enabled, the rest is disabled; nothing else is asked. At least one stays ticked: Enter does not confirm a list without a tick, and ticking only projects the credentials do not see is exit code 2. The list needs the network (`--offline`: exit code 6) and credentials that can list projects (exit code 3 otherwise). In the non-interactive flow the ids are required (exit code 2).
- `disable` never opens the list: it is the shortcut that disables the projects named, for scripts and for the command a skip note prints, and without an id it is exit code 2 on a terminal too, with a message that names `polyctl gcp project enable`.
- `enable` and `disable` support `--dry-run`: the change report names `project/<id>` with `disabled` or `enabled`, and nothing is written, dropped or made due. No confirmation is asked by any of them: only `config.yaml` and a cache the next sync rebuilds change.
- `polyctl gcp project add` and `remove`, the names of 0.4.0, still work as hidden names of `enable` and `disable`, with the same flags. `remove` asked which projects to remove when none was named on a terminal: there it opens the list of `enable` now. With every project enabled from the start, `add` only has something to do for a project that was disabled.
- Whatever changed the disabled projects (also an edited `config.yaml`, or `--set disabled_projects` of a new login), the `gcp` commands never find or change a resource through a cached row of a disabled project; `--project` still reaches it.

**Projects in which an API is not enabled.** An enabled project in which the API of a type is not enabled, or whose billing is off, holds nothing of that type (a DNS-only project does not fail the instance sync), also when it is the only project of the account. Syncs and lists skip it with exit code 0, and a note on stderr names the skipped projects, the API, and `polyctl gcp project disable <id>... --profile <name>`, which stops asking them (the profile is named so that the command reaches the account of the note whatever profile the command would otherwise use). Each project is named once per run. The projects one listing skipped share a note; a run that reads several types (a `polyctl sync` of DNS zones and of instances) prints a note for each API it found switched off:

```text
note: gcp/acme: skipped 1 project in which an API is not enabled or billing is off: acme-lab (Cloud DNS API); they hold nothing there. To stop asking them: polyctl gcp project disable acme-lab --profile acme
note: gcp/acme: skipped 2 projects in which an API is not enabled or billing is off: acme-dns (Compute Engine API), acme-old (Compute Engine API); they hold nothing there. To stop asking them: polyctl gcp project disable acme-dns acme-old --profile acme
```

- When the skipped projects are every enabled project of the account, the note names no command: disabling them all would be refused.
- A sync asks such a project once per API and run, not once per resource type.
- A list or lookup of the project named with `--project` keeps the error (exit code 3): you asked for that project. This holds for the lists served from the inventory too (`dns zone list`, `compute instance list`, a lookup by name): the inventory holds nothing of a project the syncs skip, so the project is asked live. With `--offline` nothing is asked and the list is empty.
- Any other failure of one project (a removed permission, a quota or rate limit, the network) is a real failure: a warning names the project and `polyctl gcp project disable <id> --profile <name>`, the rows cached for that project are kept, the other projects are synced, and the set is synced again on its next use. When every enabled project fails, the sync fails and replaces nothing. A project list that fails for another reason than a missing permission fails the sync of the account, and nothing is replaced.

**Credentials that cannot list projects** (a service account without `resourcemanager.projects.list`, or a caller for which the Resource Manager API is not enabled) work on the **home project alone**. Other projects stay reachable with `--project` (read live, nothing cached). `project list` and the list of `enable` are exit code 3; disabling the home project is refused, since it is the one project of the account.

**`--project <id>`** on every `gcp dns` and `gcp compute` command names the project of that one call:

- Lookups and lists read only that project; a create goes to it without a question.
- The project need not be enabled: a disabled project, or one the credentials reach without listing it, is read live and nothing of it is written to the inventory (so `--offline` cannot serve it, the pick lists of the interactive flow, which read the inventory, do not offer its instances, and a load balancer there is found by its URL map name, not by a forwarding rule name).
- A zone id names its project: `--project` with a zone id of another project (`gcp dns record list acme-dns/example-zone --project acme-prod`) is exit code 2, and nothing is read or written.
- A value that cannot be a project id (empty, or with a slash, comma or space) is exit code 2. `gcp project ...` and the platform-neutral commands do not take the flag.

**Ids.** A managed zone id is `<project>/<managed zone>` (`acme-prod/example-zone`), a DNS record id starts with it (`acme-prod/example-zone|A|www.example.com|203.0.113.10`), and a certificate's inventory id is `<project>/<region or global>/<name>`. Instance, forwarding rule and address ids are the numeric ids of Compute Engine. Where a command takes a zone or a record id, a bare managed zone name (`example-zone`, `example-zone|A|...`) is still accepted and means the zone of that name: in the project of `--project` when given, else in the enabled projects. A record id with a bare zone name given to `gcp dns record delete <zone> --id` is of the project of `<zone>`.

**The same name in several projects** (or zones, regions, accounts):

- On a terminal polyctl asks which one this call means. The list shows the project and the zone or region of each candidate, and what else tells them apart (id, status, addresses, DNS name).
- In the non-interactive flow the command fails with exit code 5. The error lists every candidate as `gcp/<profile> project <project> <zone or region> (<id>, <status>)` and names the flags that choose among them, only those whose value differs: `--profile`, `--project`, and `--zone` (or `--region` / `--global`), plus the numeric id or the zone id where there is one.
- Read-only commands that answer for every owner (`domain which`, `find`, the lists) ask nothing and report all of them.
- With every visible project enabled, one name in two projects is met more often than with a hand-picked list. Disabling the project that is not used removes its candidate.

**Performance.** A sync reads the enabled projects four at a time, and so do the lists and name lookups that read live. Each enabled project costs requests in every sync of every type, so disabling the unused ones is what keeps a sync short. The zones of a project are listed once per full sync, for the zone and the record set together.

**Upgrading.**

- *From 0.4.0.* An account used to work on the projects chosen for it (`projects` in `config.yaml`, `gcp project add` / `remove`). Now every project its credentials see is enabled: after the upgrade an account covers more than before, without a new login. The first run of this version makes the cached GCP sets due once (their rows are kept). A set that is due is synced by the next online command that reads it (the lists and lookups of `polyctl gcp ...`, `sync`), and the platform-neutral commands that route by domain (`polyctl dns`, `polyctl domain` other than `domain list`, which prints the index as it stands, and the DNS-01 challenge of `polyctl cert`) sync the zone set before they look the domain up, once ([routing rule 5](../commands.md#routing-rules)): a zone in a project that was not covered before is found without `--refresh`. With `--offline` nothing is synced and the old rows are served. The key `projects` is no longer read and disappears the next time the account's metadata is written; choose which projects stay enabled with `polyctl gcp project enable` (the list), or disable the ones named with `polyctl gcp project disable <id>...`. A service account that had added projects it cannot list works on its home project alone: name the others with `--project`.
- *From before 0.4.0.* Cached rows did not carry their project. The first run of 0.4.0 or later drops the cached GCP rows once (stored instance passwords are kept) and the next `polyctl gcp ...` list or lookup, or `polyctl sync`, syncs them again; with `--offline` right after that upgrade, GCP data is "not in the local inventory" until one online run. The platform-neutral `polyctl dns` / `polyctl domain` commands do not sync a set that has no rows at all on their own while another account is indexed: a GCP zone is then "not found" (exit code 4) with the account named as not indexed yet, until `polyctl domain index` or `--refresh`.
- `config.yaml` and the credential store stay readable by an older polyctl (it sees the home project as its default project, and 0.4.0 the projects of a `projects` key that is still there). Should an older polyctl sync into the same directory again, run `polyctl sync --platform gcp` with the new one afterwards.

## Common behaviour

- Profile selection: `--profile` (must have a GCP account, else exit code 3) > the only profile with one > [the rule of profiles](../accounts.md#profiles): a list covers every profile, a command on something that exists goes to the profile holding it, and a create asks or exits 5. A `--profile` with no GCP account is exit code 7 for the network and subnet commands.
- List commands honour `--refresh` / `--offline`; writes always go to the platform. Commands that read live need the network (`--offline` is exit code 6).
- Writes print a change report and support `--dry-run` (reads run, nothing is written). See [Configuration](../configuration.md).
- Asynchronous writes wait by default; `--no-wait` returns once the change is requested, `--timeout` (default `10m`) bounds each wait. Running out of time is exit code 1.
- Destructive commands ask for confirmation (default no). `--yes` skips it and is required in the non-interactive flow (otherwise exit code 2). A declined confirmation is exit code 0. See [Interactive use](../interactive.md).
- `ensure` commands are idempotent: they change only what differs, report `unchanged` otherwise, and never delete.
- Names of Compute Engine resources: a lower-case letter first, then lower-case letters, digits and hyphens, at most 63 characters (otherwise exit code 2).
- Quota and capacity errors (`QUOTA_EXCEEDED`, `ZONE_RESOURCE_POOL_EXHAUSTED`) are exit code 1 with a hint to try another zone or machine type. Quota and rate limit errors of the other APIs (a Cloud DNS managed zone that holds its maximum of records answers 403 `quotaExceeded`) are exit code 1 too, not 3: they are not a credentials problem.
- Failures of `firewall ensure`, `load-balancer ensure` and [`backup check`](#backup-check) are also sent to `hooks.on_failure` (`gcp.compute.firewall.ensure.failed`, `gcp.compute.load-balancer.ensure.failed`, `gcp.backup.check.failed`).
- Lists across every zone and region (instances, addresses, forwarding rules, certificates, load balancer components) ask the API for partial results. A zone or region the API cannot reach is reported as a failure of `<project>/<zone or region>`: a sync keeps that scope's inventory rows from the previous sync instead of dropping them (when the global scope of a project cannot be reached, the sync of that type fails for the project and keeps all its rows), list commands print a warning naming the scopes, and lookups that must see every scope (subnetworks, URL maps, the proxies using a certificate, `cert deploy` targets) fail with exit code 1. A lookup by name that finds nothing while a zone or region could not be read is exit code 1 too, not 4: the resource may be there.
- Every command works on the enabled projects of the account, or on the project of `--project`; see [Projects](#projects). Rows and change reports name the project (`project` in JSON, a PROJECT column in tables, `target.project` in reports).
- Inventory types: `zone`, `dns_record`, `instance`, `load_balancer`, `eip` (static addresses), `certificate`. Firewall rules, networks, subnetworks, disks, snapshots, Cloud SQL and Redis instances are always read live.

## Command summary

```text
gcp whoami
gcp project list | current
gcp project enable [<project-id>...] [--dry-run]   # without <project-id>, on a terminal: the list of enabled projects
gcp project disable <project-id>... [--dry-run]

# every gcp dns, gcp compute, gcp sql, gcp backup and gcp redis command also takes --project <id>
gcp dns zone list | get <zone>
gcp dns record list <zone> [<name>] [--type]
gcp dns record upsert <zone> <name> <type> <value>... [--ttl 300] [--priority <n>]
gcp dns record delete <zone> (<name> [<type> [<value>]] [--priority <n>] | --id <project/zone|TYPE|name|value>) [--yes]   # <type> only for a name with record sets of several types

gcp compute instance list
gcp compute instance get <name|id> [--zone <z>] [--field <name>]   # <name>: a field of -o json, such as external_ip_type
gcp compute instance start|stop <name|id> [--zone <z>] [--wait] [--timeout 10m]
gcp compute instance create <name> [flags]                      # see Instances
gcp compute instance delete <name|id> [--zone <z>] [--release-ips] [--wait] [--timeout 10m]   # alias: terminate
gcp compute instance resize <name|id> --machine-type <type|size> [--zone <z>] [--start[=false]] [--wait-port <n>] [--timeout 10m]
gcp compute instance reinstall <name|id> (--os <os> [--os-version <v>] | --image <path>) [--boot-disk-size <GB>] [--disk-type <type>] [--snapshot] [--detach-data-disks] [--delete-old-boot-disk] [--promote-ips[=false]] [--startup-script-file <f>] [--ssh-key-file <f>] [--learn-integrity-policy=false] [--keep-host-keys] [--zone <z>] [--yes]
gcp compute instance reboot <name|id|ip> [--zone <z>] [--wait] [--timeout 3m]
gcp compute instance update <name|id> [--deletion-protection[=false]] [--ip-forward[=false]] [--secure-boot[=false]] [--vtpm[=false]] [--integrity-monitoring[=false]] [--learn-integrity-policy] [--start[=false]] [--wait-port <n>] [--zone <z>] [--yes]
gcp compute instance nic update <instance> [<nic>] [--no-external-ip | --external-ip <name|ip|ephemeral>] [--stack-type ipv4-only|ipv4-ipv6] [--release-ips] [--zone <z>] [--yes]   # a change flag at least
gcp compute instance password <name|id> [--zone <z>] [--reset [--user <name>] [--password-timeout 10m]]
gcp compute instance ssh-key list|add|remove <name|id> ...     # see Instances
gcp compute instance access <name|id> [--ip <addr>] [--zone <z>]
gcp compute instance firewall <name|id> [--port <proto:port>] [--direction ingress|egress] [--zone <z>]
gcp compute instance attach-disk <name|id> <disk> [--boot] [--auto-delete[=false]] [--device-name <name>] [--zone <z>]
gcp compute instance detach-disk <name|id> <disk|device> [--zone <z>] [--yes]
gcp compute instance metadata list <name|id> | get <name|id> <key> [--zone <z>]
gcp compute instance metadata set <name|id> [<key>=<value>...] [--from-file <key>=<path>]... [--zone <z>]
gcp compute instance metadata remove <name|id> <key|pattern>... [--zone <z>] [--yes]
gcp compute instance serial-output <name|id> [--port 1] [--start <byte>] [--follow] [--zone <z>]
gcp compute instance ssh <name|id> [--iap] [--user <name>] [--identity-file <f>] [--port 22] [--ssh-flag <option>]... [--forget-host-key] [--accept-new-host-key] [--zone <z>] [-- <command>...]
gcp compute address list [--region <r> | --global] [--type external|internal] [--status reserved|in-use|reserving] [--ip-version ipv4|ipv6]
gcp compute address get <name|ip> [--region <r> | --global]
gcp compute address delete <name|ip> [--region <r> | --global] [--yes] [--no-wait] [--timeout 10m]
gcp compute address promote <name|id> [--zone <z>]               # the temporary IPs of an instance, made static

gcp compute disk list [--zone <z>] | get <disk> [--zone <z>]
gcp compute disk create <name> --zone <z> [--os <os> [--os-version <v>] [--arch x86_64|arm64] | --image <path> | --from-snapshot <snapshot>] [--size <GB>] [--type pd-balanced]
gcp compute disk update <disk> --auto-delete[=false] [--zone <z>] [--yes]
gcp compute disk delete <disk> [--zone <z>] [--yes]
gcp compute snapshot list [--disk <disk>] [--zone <z>]
gcp compute snapshot create [<snapshot>] --disk <disk> [--zone <z>] [--description <text>] [--wait] [--timeout 30m]
gcp compute snapshot delete <snapshot> [--yes]
gcp compute snapshot-schedule list [--region <r>] | get <schedule> [--region <r>]
gcp compute snapshot-schedule create <name> (--region <r> | --disk <disk>... [--zone <z>]) --start-time <HH:00> --retention-days <n> [--every day|<n>h|<days>] [--on-disk-delete keep|apply-retention] [--storage-location <location>] [--description <text>] [--yes]
gcp compute snapshot-schedule update <schedule> [--region <r>] [--retention-days <n>] [--on-disk-delete keep|apply-retention] [--every day|<n>h|<days>] [--start-time <HH:00>] [--yes]
gcp compute snapshot-schedule delete <schedule> [--region <r>] [--yes]
gcp compute snapshot-schedule attach|detach <schedule> <disk>... [--region <r>] [--zone <z>] [--yes]

gcp compute firewall list [--network <n>] | get <name>
gcp compute firewall create <name> --allow <proto[:ports]>... (--source-range <cidr>... | --direction egress --destination-range <cidr>...) [...]
gcp compute firewall update <name> [--allow ...] [--source-range ... | --add-source-range ...] [--destination-range ...] [--target-tag ...] [--description ...] [--priority ...]
gcp compute firewall delete <name>
gcp compute firewall ensure [<name>] (--preset lb-health-check | --allow ... --source-range ...) [...]

gcp compute network list | get <name>
gcp compute subnet list [--network <n>] [--region <r>] [--proxy-only]

gcp compute ssl-certificate list [--global | --region <r>] [--expiring-in <days>]
gcp compute ssl-certificate create <name> --cert-file <pem> --key-file <pem> (--global | --region <r>) [--description <text>]
gcp compute ssl-certificate update <name> --cert-file <pem> --key-file <pem> [--global | --region <r>] [--keep-old]
gcp compute ssl-certificate delete <name> [--global | --region <r>]

gcp compute load-balancer ensure <instance> --protocol http|https|tcp [...]
gcp compute load-balancer cert set <lb> --domain <d> [--cert-file <pem> --key-file <pem>] [--days 30] [--new-ip] [--keep-old] [--region <r> | --global]
gcp compute load-balancer list | get <name> | delete <name> [--global | --region <r>]
gcp compute backend-service | forwarding-rule | health-check  list | get <name> | delete <name>  [--global | --region <r>]
gcp compute instance-group list | get <name> | delete <name> [--zone <z>]

gcp sql instance list | get <instance>
gcp sql instance create <name> --database-version <version> --tier <size|tier> (--region <region> | --zone <zone>) [--edition enterprise|enterprise-plus] [--high-availability] [--disk-size <GB>] [--disk-type <type>] [--network <network>] [--public-ip] [--database-flag <name[=value]>]... [--root-password-file <path> | --root-password-stdin | --root-password-env <VAR>] [the flags of update] [--yes] [--no-wait] [--timeout 1h]
gcp sql instance update <instance> [--disk-auto-resize[=false]] [--disk-auto-resize-limit <GB>] [--backup[=false]] [--backup-start-time <HH:MM>] [--retained-backups <n>] [--point-in-time-recovery[=false]] [--log-retention-days <n>] [--keep-backups-on-delete[=false]] [--final-backup[=false]] [--final-backup-retention-days <n>] [--deletion-protection[=false]] [--yes] [--no-wait] [--timeout 30m]
gcp sql instance resize <instance> [<size|tier>] [--yes] [--no-wait] [--timeout 30m]   # vCPUs and memory; restarts the instance
gcp sql instance stop | start <instance> [--yes] [--no-wait] [--timeout 30m]
gcp sql instance restore <instance> [<new-instance>] (--backup <id|latest> | --point-in-time <time>) [--deleted] [--yes] [--no-wait] [--timeout 1h]   # always into a new instance
gcp sql instance delete <instance> [--yes] [--no-wait] [--timeout 1h]
gcp sql database list <instance>
gcp sql database create <instance> <database> [--charset <name>] [--collation <name>] [--yes]
gcp sql database delete <instance> <database>... [--yes]
gcp sql user create <instance> <user> [--host <host>] (--password-file <path> | --password-stdin | --password-env <VAR>) [--yes]
gcp sql user set-password <instance> <user> [--host <host>] (--password-file <path> | --password-stdin | --password-env <VAR>) [--yes]
gcp sql flag list <instance> [<text>] [--all]
gcp sql flag set <instance> <name>=<value>... [--remove <name>,<name>] [--yes] [--no-wait] [--timeout 30m]   # restarts the instance for some flags
gcp sql flag remove <instance> <name>... [--yes] [--no-wait] [--timeout 30m]
gcp sql disk get <instance>
gcp sql disk shrink <instance> [<GB>] [--yes] [--no-wait] [--timeout 6h]   # the instance is down meanwhile
gcp sql operation list <instance> [--limit 20]
gcp sql backup list [<instance>] [--deleted]
gcp sql backup create <instance> [--description <text>] [--no-wait] [--timeout 30m] [--yes]
gcp sql backup delete <instance> <backup-id>... [--deleted] [--yes]

gcp backup check [--max-age 26h] [--exclude <name|pattern>]...   # exit code 1 when a disk or database has a gap

gcp redis instance list [--region <r>] | get <instance> [--region <r>]
```

## Cloud DNS

- `<zone>` is a managed zone id (`<project>/<managed zone>`), a managed zone name or a DNS name. A managed zone name wins over a DNS name. A name several zones answer to (one managed zone name in two projects, or a public and a private zone of one DNS name) is a pick on a terminal and exit code 5 otherwise; `--project` or the zone id chooses. Until this version a DNS name of such a public and private pair silently meant the first of the two.
- `zone list` shows the zones of every enabled project with their project; in JSON a zone's `id` is the zone id and `extra.project` / `extra.managed_zone` are its two parts. Each row, and the output of every zone and record command, names the `project`.
- The record is written like a zone file line: `polyctl gcp dns record upsert example-zone www A 203.0.113.10 203.0.113.11`. `<name>` is relative to the zone (`www`, `a.b`), `@` for the zone apex, or a full name inside the zone; `<type>` is case-insensitive; each `<value>` is one argument (quote one that contains spaces, and put `--` before one that starts with `-`).
- Record sets are shown one record per value; `upsert` sets the whole record set to the values given and prints the command that sets the former ones again (`to go back: ...`), `delete` removes the set or, with a `<value>`, one value. Deleting a whole set lists its values with their ids, says for several values how to delete one of them only (`<value>` or `--id`), and asks first ([Confirmations](../interactive.md#confirmations)); the non-interactive flow needs `--yes`, and a set that does not exist is exit code 4 and asks nothing. One value (`<value>`, `--id`) is removed without a question. Writes are applied as one atomic change.
- `<type>` of `delete` is needed only to tell record sets apart: a name with one record set needs none. A name with record sets of several types is not deleted as a whole: a terminal offers its record sets to pick one, and the non-interactive flow names the types and exits with code 5, also with `--yes`. The SOA and NS sets of the zone apex are not meant by `@` alone.
- A wrong number of record arguments is exit code 2, and the message shows the usage (`usage: polyctl gcp dns record upsert <zone> <name> <type> <value>...`). On a terminal, what is left out is asked in the order zone, name, type, value: the record may stop after the zone, the name or the type. The name is chosen from the names the zone already has, `@` for the apex, or typed in (it is never taken to be the apex without asking); the type from the types the platform writes, the one the name already has preselected. `upsert` shows the current values of the set, proposes the first and asks for values until one is left empty. `delete` with only `<zone>` offers the record sets of the zone.
- Former form (0.5.x): `upsert` and `delete` still read the record from `--name`, `--type` and `--value` (`upsert`: repeated for several values, and without `--name`, the zone apex; on a terminal it asks for the name instead). These flags are no longer listed in the help. A positional record together with one of them is exit code 2.
- `--priority` applies to MX values that do not start with one (`"10 mail.example.com"`); an SRV value starts with its own. The types Cloud DNS writes and their value forms: [Record types](../commands.md#record-types).
- `--ttl 0` keeps the existing TTL; a new set gets 300.
- Hostnames in values get the final dot Cloud DNS expects, and TXT and SPF values are quoted, so that a value is written as on any other platform.
- `delete` of a whole set in the non-interactive flow without `--yes` is exit code 2: for `<name> <type>` before anything is read, for a name alone once the zone says that it means one record set. A name alone is looked up in the zone as it is, not in the inventory. `--dry-run` asks nothing.
- `--id` (`project/zone|TYPE|name|value`, as shown by `list`) picks one record instead of `<name> <type>`, and cannot be combined with a record (arguments or the former flags) or `--priority` (exit code 2).

## Instances

### Finding an instance

`get`, `start`, `stop`, `delete`, `resize`, `reinstall`, `reboot`, `update`, `nic update`, `attach-disk`, `detach-disk`, `metadata`, `serial-output`, `ssh`, `password`, `ssh-key`, `access` and `address promote` take the name or numeric id. polyctl finds the project and zone from the inventory of every enabled project of every selected GCP account (synced once when the instance is unknown, always with `--refresh`), then reads it live.

- One name in several zones, projects or accounts: on a terminal polyctl asks which instance is meant (the list shows id, status, zone, addresses, project and account). In the non-interactive flow it is exit code 5; the error lists the candidates and names what chooses: `--project`, `--zone`, `--profile` (those that differ) or the instance id.
- `--zone` pins the instance: only an instance in that zone is used (instance names are unique only within a zone). It also finds an instance the inventory does not know. A name held only in other zones is not found, and the message names those zones.
- `--project` pins it in the same way: only an instance of that project is used. With both flags the instance must be in that zone of that project. A disabled project is searched live.
- Not found is exit code 4, or 0 for `get` ([Nothing found](../configuration.md#nothing-found)).
- `reboot` also takes an internal or external IP.

### get, start, stop, reboot

- `get` shows an instance in any status, read live:
  - **System**: `system` is the system of the boot disk as [disk get](#disks-and-snapshots) names it (`windows` for a Windows license, else `debian`, `ubuntu`, ... from the licenses or the image, else empty), with `source_image`, `licenses` and `guest_os_features` of the boot disk.
  - **IPs**: the internal IP of the first network interface and the first external IP, each with `*_ip_type` `static` (a reserved address of the instance's region holds it, named in `*_ip_address`) or `ephemeral`, and the `network_tier` of the external one. IPv6 goes the same way: the `stack_type` of the first interface (`IPV4_ONLY`, `IPV4_IPV6` or `IPV6_ONLY`), its `internal_ipv6` and the first `external_ipv6`, each a /96 range written with its length (`2001:db8:a0:490:0:2::/96`), with `*_ipv6_type` and `*_ipv6_address`. `network_interfaces` lists every interface the same way; the table shows the interfaces after the first, and IPv6 only for an interface that has it. Addresses that cannot be read (`compute.addresses.list`) are a warning, and the types stay empty.
  - **Settings**: network tags, `service_account` and its `scopes` (without `https://www.googleapis.com/auth/`), Shielded VM (`secure_boot`, `vtpm`, `integrity_monitoring`), scheduling (`provisioning_model` `STANDARD` or `SPOT`, `preemptible`, `on_host_maintenance`, `automatic_restart`, `termination_action`), IP forwarding, deletion protection, `labels`, the keys of the instance's metadata (`metadata_keys`; the values with [metadata get](#metadata)) and the disks.
- `--field <name>` prints one field of `-o json` for scripts, raw: a list comma-separated, `labels` as `key=value` pairs, a bool `true` or `false`; `disks` and `network_interfaces` are not fields. The names `external-ip`, `internal-ip` and `machine-type` work too. A field that is empty is exit code 1 with empty stdout and the reason on stderr, as `--field external_ip` on an instance without an external IP, `--field external_ip_address` when that IP is ephemeral, or `--field external_ipv6` when no interface has an external IPv6. A field that needs the addresses (`*_ip_type`, `*_ip_address`, `*_ipv6_type`, `*_ipv6_address`) or the boot disk (`source_image`) and cannot read them fails with that error (exit code 3 for a missing permission).
- `start` / `stop`: an instance already in that state is `unchanged`. `stop` asks for confirmation. A stopped instance loses its ephemeral external IP; a static address stays bound. `--wait` waits for the operation (`--timeout`), and `start --wait` prints the addresses. On a terminal, without `<name|id>`, `start` offers the stopped instances and `stop` the running ones.
- `reboot` is a hard reset (like `gcloud compute instances reset`): no graceful OS shutdown, addresses kept; the instance stays `RUNNING` and is never stopped and started. The instance must be `RUNNING` (otherwise exit code 1). Asks for confirmation. An IP that instances of several projects share is ambiguous, like a name. `--wait` waits for the reset (`--timeout`, default `3m`).

### update

```sh
polyctl gcp compute instance update app-prod --deletion-protection
polyctl gcp compute instance update web-1 --ip-forward
polyctl gcp compute instance update app-prod --secure-boot --learn-integrity-policy --yes
polyctl gcp compute instance update app-prod --learn-integrity-policy
```

- `--deletion-protection[=false]` switches the deletion protection in place (`setDeletionProtection`), on a running or stopped instance, without a restart. Compute Engine then refuses to delete the instance, whoever asks, until the protection is off; stopping, resetting and a shutdown from inside the instance still work. Both directions ask for confirmation (`--yes` in scripts); what is set already is `unchanged` and asks nothing. An instance of a managed instance group cannot be protected (exit code 1). `instance get` shows the current value. The protection covers the instance: whether a disk goes with an instance that is deleted is its auto-delete setting, see [disk update](#disks-and-snapshots).
- `--ip-forward[=false]` switches IP forwarding (`canIpForward`) in place on a running or stopped instance, without a restart: polyctl sends the whole instance back with that field changed, and allows Google Cloud to refresh it but not to restart it (`mostDisruptiveAllowedAction=REFRESH`).
- `--secure-boot`, `--vtpm` and `--integrity-monitoring`, each with `=false` to switch it off, set the Shielded VM options (`updateShieldedInstanceConfig`, all three sent). Compute Engine changes them only on a stopped instance, so they go as for [resize](#resize): a running instance has its temporary IPs made static, is stopped (confirmed; `--yes` in scripts), changed and started again; a stopped one stays stopped. `--start` starts the instance at the end, `--start=false` leaves a running one stopped. If the change fails, the instance stays stopped with its old options.
- Integrity monitoring checks the measurements of the vTPM: `--vtpm=false` switches it off too, with a note. `--vtpm=false --integrity-monitoring` is exit code 2, and so is `--integrity-monitoring` on an instance whose vTPM is off, unless `--vtpm` comes with it.
- `--learn-integrity-policy` makes the measurements of the last boot the baseline integrity monitoring compares each boot with (`setShieldedInstanceIntegrityPolicy`), as after a new kernel or boot loader. A running instance that is not restarted learns it at once. After a start by the same command, polyctl first waits until the system has finished that boot, up to `--timeout`: until serial port 1 shows a login prompt, systemd reaching the multi-user target or the guest agent starting (`GCE Agent Started`, Windows too), or until the port of `--wait-port` accepts connections. Only output written after the start counts: polyctl notes where the console stands before the stop, and for an instance that was stopped, what the console holds at the first read after the start is left out. When it cannot tell (the end of the boot does not show, or three reads of the console in a row fail), the row is `skipped`, a note names the command that learns it, and the exit code is 0.
- On a stopped instance `--learn-integrity-policy` needs `--start` (exit code 1 without it); with `--start=false`, `--integrity-monitoring=false` or `--vtpm=false` it is exit code 2. Without integrity monitoring the row is `skipped`.
- A value that is set already is `unchanged`; `--learn-integrity-policy=false` does nothing. Without an option flag it is exit code 2 in scripts; on a terminal you choose the option from a list, then on or off, the current value marked.
- `--wait-port <n>` then waits until that TCP port accepts connections, as for resize.
- IAM: `compute.instances.setDeletionProtection` for the deletion protection; `compute.instances.update` for IP forwarding; `compute.instances.updateShieldedInstanceConfig` and the permissions of `stop`, `start` and [address promote](#address-promote) for the Shielded VM options; `compute.instances.setShieldedInstanceIntegrityPolicy` for the baseline, and `compute.instances.getSerialPortOutput` to follow a boot.

### nic update

```sh
polyctl gcp compute instance nic update app-vpn nic1 --no-external-ip --stack-type ipv4-only --release-ips --dry-run
polyctl gcp compute instance nic update app-vpn nic1 --no-external-ip --stack-type ipv4-only --release-ips --yes
polyctl gcp compute instance nic update web-1 --external-ip web-ip
```

- Changes one network interface in place, on a running or a stopped instance, without a restart. `<nic>` is the name of the interface (`nic0`, `nic1`, as [get](#get-start-stop-reboot) shows them); with one interface it may be left out. Several without `<nic>` are a list to choose from on a terminal and exit code 5 in scripts, the error naming each with its network and IPs; an unknown one is exit code 4.
- `--stack-type ipv4-only|ipv4-ipv6` switches the interface between IPv4 only and dual-stack (`updateNetworkInterface` with the `stackType` and the fingerprint of the interface, read again once when it changed meanwhile). `ipv4-ipv6` needs a dual-stack subnetwork (exit code 1 otherwise), and the interface gets the IPv6 of its subnetwork, external or internal as the IPv6 access type of the subnetwork says; `ipv4-only` removes its IPv6 range. Compute Engine does not change the stack type of an IPv6-only interface: exit code 7.
- `--no-external-ip` removes the external IPv4 (`deleteAccessConfig`). `--external-ip <name|ip>` gives the interface a static external IPv4 address of the region of the instance that nothing uses, in the network tier of the address; `--external-ip ephemeral` an ephemeral one, in the tier of the IP it replaces. An interface has one external IPv4 at most: the IP in place is removed first, then the new one added (`addAccessConfig`). An address in use is exit code 1, one that is not an external IPv4 address exit code 2, one not in the region exit code 4.
- The stack type is changed first, then the external IPv4. What is in place already is `unchanged`; when nothing changes, nothing is asked and the exit code is 0.
- When the interface ssh connects to loses its external IP (the first interface that has one, `nic0` as a rule; on a stopped instance, the ephemeral IP it would get at its next start counts), a warning says that ssh over the internet stops; ssh through IAP (`instance ssh --iap`) is not affected. When no interface keeps an external IPv4, a note says that `instance ssh` needs `--iap`.
- The static addresses the change unassigns (the external IPv4, and the IPv6 range of `ipv4-only`) stay reserved. Without `--release-ips`, a warning names each with the [address delete](#static-addresses) command that deletes it: a static external IPv4 address is billed while it is reserved ([network pricing](https://cloud.google.com/vpc/network-pricing)). `--release-ips` deletes them once Compute Engine reports them `RESERVED` (up to `--timeout`), a row `address/<name> deleted` each; one that something else uses by then is `skipped`. The internal IPv4 of the interface stays.
- When a change fails, `--release-ips` releases nothing: the error names each static address the command unassigned before, which stays reserved, with the command that deletes it. When the new external IPv4 cannot be added after the old one was removed, the interface has none: the error says so and names the address `--external-ip` gives back.
- The interface is shown with its changes and you confirm them (`--yes` in scripts). `--dry-run` shows the same, the addresses `--release-ips` would delete included, and changes nothing. On a terminal, without a change flag, you choose what to change, then the new value: for the external IPv4 none, ephemeral or a reserved address of the region, the current value marked.
- IAM: `compute.instances.updateNetworkInterface` for the stack type; `compute.instances.deleteAccessConfig` and `compute.instances.addAccessConfig`, with `compute.networks.useExternalIp` and `compute.subnetworks.useExternalIp` (and `compute.addresses.use` for a static address), for the external IPv4; `compute.addresses.list` and `compute.subnetworks.get` to plan the change, and `compute.addresses.get` and `compute.addresses.delete` for `--release-ips`.

### create

```sh
polyctl gcp compute instance create web-1 --machine-type e2-standard-4 --zone us-central1-a \
  --disk 100 --os ubuntu --ssh-key-file ~/.ssh/id_ed25519.pub --tag http-server --dry-run
polyctl gcp compute instance create tmp-1 --machine-type 2H4G --os debian --os-version 12 --static-ip=false
polyctl gcp compute instance create win-1 --machine-type e2-standard-4 --zone us-central1-a --os windows
```

`create` is not an ensure: an instance of that name in the zone is exit code 1.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--zone` | `defaults.gcp.zone` | Zone (required one way or the other, else exit code 2). |
| `--machine-type` | `defaults.gcp.machine_type` | Machine type, or a size such as `2H4G` (see [Machine sizes](#machine-sizes)). Checked in the zone first (exit code 2). |
| `--os` | `debian` | `debian`, `ubuntu`, `centos`, `rocky`, `almalinux`/`alma`, `rhel`, `windows`, `suse`, `opensuse`, `cos`. The latest public image for the machine type's architecture is used. |
| `--os-version` | latest | Release such as `12` or `22.04`. |
| `--image` | | `projects/<p>/global/images/<name>` or `.../family/<family>`; overrides `--os`. Must match the machine type's architecture (exit code 2). |
| `--boot-disk-size` | image minimum | Boot disk `{name}-boot` in GB; smaller than the image minimum is exit code 2. |
| `--disk-type` | `pd-balanced` | Boot disk type (`pd-standard`, `pd-balanced`, `pd-ssd`, `pd-extreme`). |
| `--disk` | 0 (none) | Adds an empty data disk `{name}-data` of that size in GB. |
| `--data-disk-type` | `--disk-type` | Data disk type. |
| `--network` | `defaults.gcp.network`, else `default` | VPC network. |
| `--subnet` | `defaults.gcp.subnet`, else the network's only ordinary subnetwork in the region | Must exist (exit code 4) and belong to the network (exit code 2). Several candidates is exit code 2. |
| `--static-ip` | `true` | Reserves `{name}-external-ip` (premium tier) and `{name}-internal-ip` and binds them; existing ones are reused. `--static-ip=false` uses ephemeral addresses. |
| `--ssh-key` | | Public key itself, optionally `user:<key>` (repeatable). |
| `--ssh-key-file` | | Every key line of the file (repeatable, `~` expanded). |
| `--ssh-user` | | User for keys without a `user:` prefix; otherwise the whole part before `@` of the e-mail address that ends the key comment (`john.smith@laptop` gives `john.smith`). |
| `--ssh-key-instance-only` | off | Write keys to instance metadata even when project metadata already holds them. |
| `--metadata` | | Metadata item `<key>=<value>` of the instance (repeatable), under the rules of [metadata set](#metadata). |
| `--startup-script-file` | | Script the instance runs at every boot: `startup-script`, or `windows-startup-script-ps1` for a Windows image. Together with `--metadata` of either key it is exit code 2. |
| `--tag` | | Network tag (repeatable; added to `defaults.gcp.tags`). |
| `--service-account` | `default` | Service account e-mail, or the default compute service account. |
| `--spot` | off | Spot instance (no automatic restart). |
| `--ip-forward` | off | Allow IP forwarding. |
| `--windows-user` | `polyctl-admin` | Windows only: the administrator user the guest agent creates. |
| `--password-timeout` | `10m` | Windows only: wait for the guest agent to set the password. |
| `--no-wait` / `--timeout` | wait, `10m` | By default waits until the instance is `RUNNING` and prints its addresses. |
| `--access` | `defaults.gcp.access`, else `true` | Opens SSH (Windows: RDP) to this machine's public IPv4 address; `--access=false` does not. |

Notes:

- Linux instances log in with an SSH key only; polyctl never sets a password. Keys go into the instance's `ssh-keys` metadata, together with `defaults.gcp.ssh_keys`. A Linux create without any key is allowed only when the project metadata holds SSH keys or enables OS Login; otherwise exit code 2 before anything is written.
- A key the project metadata already holds for that user is not repeated (unless `--ssh-key-instance-only`). With `block-project-ssh-keys=TRUE` all keys go to the instance. With `enable-oslogin=TRUE` you get a warning: OS Login ignores `ssh-keys`.
- The instance gets Shielded VM (vTPM, integrity monitoring), automatic restart and the host maintenance policy Compute Engine picks for the machine type (live migration, or stop for GPU machine types that cannot migrate; with `--spot` it stops and does not restart), and no deletion protection. Both disks are deleted with the instance.
- The names derived from the instance name (`{name}-boot`, `{name}-data`, and with `--static-ip` the two address names) must also be valid Compute Engine names (at most 63 characters). With the default address names an instance name longer than 51 characters is exit code 2 before any call; shorten it, change `naming.gcp_instance_*_ip`, or pass `--static-ip=false` (then up to 58 characters).
- Windows instances get a user and password from the guest agent once running; see [Instances](../instances.md). `password <name|id>` shows them again, `--reset` sets a new one.
- Nothing is rolled back on failure: reserved addresses stay and are reused by the next create of the same name.
- **Login port** (shared behaviour in [Opening the login port](../instances.md#opening-the-login-port)): unless `--access=false`, the firewall rule `polyctl-bastion-ssh` (Windows: `polyctl-bastion-rdp`) of the network, `INGRESS`, `tcp:22` (`tcp:3389`), target tag of the same name, lets this machine's address in, and the instance is created with that network tag next to `--tag`. The rule is created once per network; its source ranges are every machine's entry, and its description (`polyctl access: <user>@<host>=<cidr> ...`, at most 2048 characters: the earliest machines lose their name first) says which range is whose and marks the rule as polyctl's. A rule of that name with another description, or one that was changed so that it no longer allows the port (or is disabled, a deny rule, or targets another tag), is refused before anything is written (exit code 1). When another run creates the rule between this run's read and its create, this machine's entry is added to that rule. Rule names are unique per project, so when `polyctl-bastion-ssh` belongs to another network, this network's rule is `polyctl-bastion-ssh-<network>`. A firewall rule holds IPv4 or IPv6 ranges, not both, and the instance is IPv4-only: only the IPv4 address gets an entry. An enabled ingress allow rule of the network that targets the instance (all instances, one of its tags or its service account) and lets the address reach the port already needs no entry (`skipped`). Rows: `firewall-rule/polyctl-bastion-ssh` (its id the rule name) and `firewall-rule/polyctl-bastion-ssh/rule`. IAM: `compute.firewalls.list`, `compute.firewalls.get`, `compute.firewalls.create`, `compute.firewalls.update`, `compute.networks.updatePolicy` (in `roles/compute.securityAdmin` with `roles/compute.instanceAdmin.v1`).
- Static address names come from `naming.gcp_instance_external_ip` / `naming.gcp_instance_internal_ip`.
- **Image.** The latest public image of `--os` and `--os-version` is found in the image list on every run, never written into polyctl; deprecated, obsolete, deleted and not `READY` images are never picked. `debian` is the default because it boots from the smallest disk (10 GB); `ubuntu` picks the newest LTS. The architecture is the one the API reports for the machine type, else `arm64` for the Arm families (`t2a`, `c4a`, `n4a`, `a4x`) and `x86_64` for the others; a size is always `x86_64`. Nothing found (Windows has no `arm64` image) is exit code 4.
- **Several SSH keys.** `--ssh-key` and `--ssh-key-file` repeat and combine: Compute Engine metadata holds any number of keys. On AWS and Alibaba Cloud an instance binds one key pair, and the two flags take one key and exclude each other.
- **On a terminal**, what is missing is asked: the zone (`UP`, not deprecated); the machine type of the zone (x86_64, current families, not deprecated, the E2 presets first, `e2-medium` preselected) or a size; the network when the project has none named `default`; the subnetwork when the network has several in the region; and the name, checked as it is typed against the name rules and the instances of the zone. A configured default is used without asking. A Linux instance that would have no key is offered a public key of `~/.ssh/*.pub`, another file or a key typed in, for its own `ssh-keys` metadata; a key the project metadata holds for that user is pointed out.

### access

`access <name|id>` `[--ip <addr>]` (shared behaviour in [Opening the login port](../instances.md#opening-the-login-port)) opens SSH (Windows: RDP) of an existing instance to this machine's public IPv4 address: the bastion rule of the instance's network (as in [create](#create)) gets this machine's entry, and the instance gets its network tag next to its other tags (`setInstanceTags` with the tags' fingerprint, read again and retried once when they changed meanwhile; the instance may be stopped). An IPv6 `--ip` is exit code 2: the rule takes IPv4 ranges only. An instance with 64 network tags already is exit code 1 before anything changes. IAM: as for create, plus `compute.instances.setTags`.

### firewall

```sh
polyctl gcp compute instance firewall app-prod --port tcp:10800
polyctl gcp compute instance firewall web-1 --port 25 --direction egress
```

`firewall <name|id>` lists the firewall rules that apply to each network interface of the instance (`instances.getEffectiveFirewalls`), in the order Google Cloud evaluates them:

1. the hierarchical firewall policies: the organization's, then the folders' from the top down;
2. the system firewall policies, global then regional;
3. the VPC firewall rules of the interface's network that target every instance, a network tag of the instance or its service account: the lowest priority number first, and at the same priority a deny before an allow;
4. the global, then the regional network firewall policies of the network. They come before the VPC firewall rules when the network's `networkFirewallPolicyEnforcementOrder` is `BEFORE_CLASSIC_FIREWALL`; a network polyctl cannot read is taken to have the default, `AFTER_CLASSIC_FIREWALL`, with a note;
5. the implied rules (priority 65535): deny ingress, allow egress.

Within a policy the matching rule with the lowest priority number decides: `allow` and `deny` end the evaluation, `goto_next` goes on to the next stage, and so does a policy without a matching rule. Policy rules for load balancers (`targetType` other than `INSTANCES`) and rules whose target secure tags are all `INEFFECTIVE` are left out. TARGET says why a rule applies: all instances, the tag, the service account, the secure tag, or the networks of a hierarchical rule.

- `--direction` is `ingress` (the default: traffic to the instance, the rules list its sources) or `egress` (traffic it sends, the rules list its destinations).
- `--port` takes one port: `tcp:10800`, `udp:53`, `sctp:9`, a TCP port or alias (`443`, `ssh`), or `icmp`. Only the rules whose protocols match it are listed, and the verdict follows the table: the address ranges the traffic is allowed from and denied from (to, for egress). The action of most addresses is said once, as "every other IPv4 address"; in `-o json` it is the range `0.0.0.0/0` (`::/0`), and an address in two ranges gets the action of the longer prefix. Addresses that `apply_security_profile_group` sends to layer 7 inspection are listed as inspected. IPv6 is evaluated for an interface that has IPv6.
- A partial verdict: a rule that matches the other end by what polyctl cannot turn into addresses (the network tags and service accounts of other instances, FQDNs, regions, threat intelligence lists, address groups, secure tags) is counted as not matching it, and a rule with conditions polyctl does not check (the destination ranges of an ingress rule, source network types) as not matching at all. Each such rule that comes before the decision for some address is named in a note, and the verdict is marked partial.
- Disabled rules are listed apart and play no part in the verdict.
- Without the permission `compute.instances.getEffectiveFirewalls`, the VPC firewall rules of the network (`firewalls.list` in the network's project) are shown alone: a warning, or a note of the verdict, says the firewall policies were not read, and `policies_read` is `false`.
- Egress to TCP port 25 gets a note: Google Cloud blocks it to external IP addresses whatever the rules allow.
- `-o json` prints one object: `instance`, `zone`, `project`, `profile`, `direction`, `port` and `interfaces`. Each interface has `name`, `network`, `internal_ip`, `external_ip`, `enforcement_order` (when network firewall policies apply), `policies_read`, `rules` and `disabled`, each rule with `stage`, `policy`, `name`, `priority`, `action`, `protocols`, `sources` or `destinations`, `conditions` and `target`; with `--port`, the `verdict` (`allowed`, `denied`, `inspected`, `partial`, `notes`). The exit code is 0 whatever the verdict.
- IAM: `compute.instances.getEffectiveFirewalls` (else `compute.firewalls.list`), and `compute.networks.get` when network firewall policies apply.

### attach-disk, detach-disk

```sh
polyctl gcp compute instance attach-disk web-1 data-2
polyctl gcp compute instance detach-disk app-prod app-prod-disk --yes
polyctl gcp compute instance attach-disk app-prod debian-boot --boot --auto-delete
```

- `attach-disk <name|id> <disk>` attaches a disk of the zone and project of the instance, read-write. A disk of that name only in another zone or project is exit code 1, naming where it is and how to move it (a snapshot, and a disk made of it in the instance's zone); none is exit code 4. A data disk can be attached to a running instance; mount it inside the instance, where it shows up as `/dev/disk/by-id/google-<device name>`. `--device-name` names the device (Compute Engine picks `persistent-disk-<n>` otherwise).
- A disk attached to the instance already is `unchanged`; `--auto-delete` or `--auto-delete=false` then changes only whether it is deleted with the instance (`setDiskAutoDelete`). A disk attached to another instance is exit code 1, naming the `detach-disk` that frees it.
- `--boot` attaches the boot disk, under the rules of Compute Engine: the instance is stopped (`TERMINATED`) and has no boot disk (exit code 1 otherwise, naming `instance stop` or `detach-disk`), the disk has the architecture of the machine type, and an instance with Shielded VM gets a disk that supports UEFI (`UEFI_COMPATIBLE`). Compute Engine also wants the old and the new boot disk both to support UEFI or neither; `attach-disk` cannot see a boot disk detached before, [reinstall](#reinstall) checks it. Start the instance afterwards.
- `detach-disk <name|id> <disk>` takes the name of the disk or, when the instance holds no disk of that name, its device name. It shows how the instance holds the disk and asks for confirmation (`--yes` in scripts); on a running instance it reminds you to unmount the disk first. The disk keeps its data and is no longer deleted with the instance. A disk the instance does not hold is `unchanged`; a name that is neither a disk of the instance's zone nor a device of the instance is exit code 4. A boot disk is detached from a stopped instance only (exit code 1 otherwise), and the instance does not start before it has a boot disk again.
- On a terminal, a missing instance is chosen from the inventory, the disk of `attach-disk` from the disks of the instance's zone that no instance uses, and the disk of `detach-disk` from the disks of the instance.
- Both wait for the operation by default (`--no-wait`, `--timeout`). IAM: `compute.instances.attachDisk`, `compute.instances.detachDisk`, `compute.instances.setDiskAutoDelete` and `compute.disks.use`, in `roles/compute.instanceAdmin.v1`.

### metadata

```sh
polyctl gcp compute instance metadata list app-prod
polyctl gcp compute instance metadata set web-1 env=prod --from-file startup-script=./setup.sh
polyctl gcp compute instance metadata remove app-prod windows-keys 'windows-startup-script-*' 'sysprep-specialize-script-*' --yes
```

- `list <name|id>` shows the items of the instance's own metadata (not those of the project) with their size and the first line of the value; `-o json` gives every value whole.
- `get <name|id> <key>` prints one value as it is, for scripts, with a newline added when it does not end with one. On a terminal its control characters are escaped; redirected to a file, its bytes are kept. A key the instance does not have is exit code 4. On a terminal, without `<key>`, the item is chosen from a list.
- `set <name|id>` writes `<key>=<value>` arguments (a value may hold `=`) and `--from-file <key>=<path>` files (repeatable, `~` expanded), on a running or stopped instance. Every other item is kept: the metadata is sent back with its fingerprint, and read again and retried once when it changed meanwhile, as for [SSH keys](#ssh-keys). A value that is set already is `unchanged`; when all are, nothing is written. A key is letters, digits, `-` and `_`, at most 128 characters, and a value holds at most 256 KB; a key given twice is exit code 2. `ssh-keys` and `sshKeys` are written by `ssh-key add`, `windows-keys` by `password --reset`: `set` refuses them (exit code 2). On a terminal, without a value, one key and value are asked.
- A startup script runs at every boot: `startup-script` on Linux, `windows-startup-script-ps1` on Windows. `set` warns when the key is the one of the other system, and on a running instance notes that `instance reboot` runs the script now. What the script prints shows up on the console: [serial-output](#serial-output).
- `remove <name|id> <key>...` takes keys and patterns with `*` and `?` (quote them for the shell). It lists the items that match with their size and asks for confirmation (`--yes` in scripts). A key that matches nothing is skipped; nothing to remove is exit code 0. Any item can be removed, `ssh-keys` and `windows-keys` included. On a terminal, without `<key>`, the items are ticked in a list.
- IAM: `compute.instances.get` and `compute.instances.setMetadata`, in `roles/compute.instanceAdmin.v1`.

### serial-output

```sh
polyctl gcp compute instance serial-output app-prod
polyctl gcp compute instance serial-output app-prod --follow
polyctl gcp compute instance serial-output app-prod --start -4096 > console.log
```

- `serial-output <name|id>` prints what a running instance wrote to a serial port (`getSerialPortOutput`): `--port 1`, the default, is the console, with the boot and the startup scripts, so you can see whether a script ran without logging in. Port 4 is the one the Windows guest agent answers on.
- A port keeps the last 1 MB. `--start <byte>` starts from a byte of the output, and a negative one counts back from the end (`--start -4096`: the last 4 KB). A note on stderr says which `--start` reads on from there, and another when the output before the requested byte is gone.
- `--follow` reads the port every 2 seconds and prints what comes, until Ctrl-C or until the instance stops, both exit code 0. It prints text: with `-o json` or `-o yaml` it is exit code 2.
- On a terminal the console's colours, cursor moves and carriage returns are left out and other control characters escaped; redirected to a file or a pipe, the output is written as it is. `-o json` prints one read: `contents`, with `start` and `next` (the `--start` of the next read).
- The output can be read only while the instance runs: a read of a stopped instance fails, and the error names its status. IAM: `compute.instances.getSerialPortOutput`, in `roles/compute.instanceAdmin.v1`.

### ssh

```sh
polyctl gcp compute instance ssh app-prod --iap
polyctl gcp compute instance ssh app-prod --iap -- curl -s --socks5 127.0.0.1:10800 https://ifconfig.me
polyctl gcp compute instance ssh web-1 --user deploy --ssh-flag=-L8080:localhost:80
```

- `ssh <name|id>` runs the system's `ssh` (OpenSSH) to a running instance: to its external IP, or with `--iap` through the TCP forwarding of [IAP](https://cloud.google.com/iap/docs/using-tcp-forwarding). Words after `--` are the command ssh runs on the instance instead of a login shell. polyctl changes nothing on the instance, its firewall rules or its metadata; to add a key, use [ssh-key add](#ssh-keys).
- **IAP.** ssh reaches the instance through a `ProxyCommand` that runs polyctl itself, as `gcloud compute ssh --tunnel-through-iap` runs `gcloud compute start-iap-tunnel --listen-on-stdin`: with the access token of the account it opens a WebSocket to `tunnel.cloudproxy.app`, to `--port` (22) of the instance's first network interface, and carries ssh's connection over its stdin and stdout. No local port is opened, and the tunnel lasts as long as the ssh that uses it, a `ControlPersist` master or `ssh -f` included. The instance needs no external IP. A firewall rule of its network must let IAP's range `35.235.240.0/20` reach the port, and the account needs `iap.tunnelInstances.accessViaIAP` (in `roles/iap.tunnelResourceAccessor`). A tunnel IAP refuses ends ssh, and the error is that of the tunnel, with IAP's close code and reason. For 4003 (`failed to connect to backend`) the error names the firewall rule and the port, exit code 1; for 4033 (`not authorized`) the permission, exit code 3. A tunnel that drops is not reconnected: the ssh session ends.
- **User.** `--user`, else the user of the keys the instance accepts: its `ssh-keys` metadata, and the project's unless `block-project-ssh-keys=TRUE`, expired `google-ssh` keys left out. The user whose key matches a local public key (the `.pub` next to `--identity-file`, else `~/.ssh/*.pub`) wins; else the only user. Several are a list on a terminal and exit code 5 in scripts. With OS Login, or without any key, `--user` is required (exit code 2): OS Login names the user after the account.
- **Host key.** ssh keeps it in `~/.ssh/known_hosts` under the name `compute.<instance id>` (`HostKeyAlias`), whatever the address, so direct and IAP logins share one entry. A host key ssh does not know is asked about by ssh on a terminal; `--accept-new-host-key` trusts it (`StrictHostKeyChecking=accept-new`), for scripts. A key that changed is refused by ssh until the old entry is removed: [reinstall](#reinstall) removes the old keys of the instance, and `--forget-host-key` removes them before ssh runs.
- **Old host keys.** `--forget-host-key` removes the entries of `compute.<id>` and of the external IP, and those of the internal IP whose keys are among theirs: an internal IP can be that of a machine of another network, so an entry of it with another key stays, with a warning. The files are those ssh reads, as `ssh -G` names them with the `--ssh-flag` options: `UserKnownHostsFile`, by default `~/.ssh/known_hosts` and `~/.ssh/known_hosts2`. `ssh-keygen -F` finds the entries, hashed ones included, and `ssh-keygen -R` removes their lines, keeping the previous file as `<file>.old`; `@cert-authority` and `@revoked` lines stay. Also left, each with a warning that names its `ssh-keygen -R` command: a line with a pattern (such as `10.128.*`), which `ssh-keygen -R` would remove although it covers other hosts too, and the entries of the system's files (`GlobalKnownHostsFile`). stderr names each entry removed, with its line, key type and fingerprint; `--dry-run` names them and removes nothing. Trusting the new key stays with ssh, or `--accept-new-host-key`. A lookup or a removal that fails is exit code 1, before ssh runs.
- `--identity-file` is passed as `ssh -i`, and each `--ssh-flag` as an option of ssh (repeatable: port forwarding, `-t` for a remote command that needs a terminal, `-v`). Other settings come from `~/.ssh/config` and the SSH agent as usual.
- Exit code: 0 when ssh exits 0. A remote command or a session that ends with another status is exit code 1, the status in the error; ssh's own failures (status 255) are exit code 1 too, after ssh's message. `--dry-run` prints the ssh command line and connects nothing. A stopped instance is exit code 1, naming `instance start`; one without an external IP, naming `--iap`.
- IAM: `compute.instances.get` and `compute.projects.get` (the keys of the project), and for `--iap` the IAP permission above.

### address promote

```sh
polyctl gcp compute address promote app-prod --dry-run
```

- `address promote <name|id>` reserves the ephemeral external and internal IP of the instance's first network interface as static addresses that keep the IPs, with the names of [create](#create) (`naming.gcp_instance_external_ip` / `naming.gcp_instance_internal_ip`, by default `{name}-external-ip` and `{name}-internal-ip`). The instance keeps running. An external address keeps the network tier of its IP.
- An IP that a static address holds already is `unchanged`, under whatever name; an instance without an IP to make static is exit code 0. A name that a static address of another IP holds already is exit code 1 before anything is reserved: release or rename that address first.
- A static IP stays with the instance when it stops, and is kept after the instance is deleted until it is released ([address delete](#static-addresses), `instance delete --release-ips`). `resize` of a running instance promotes the IPs the same way before it stops the instance.
- IAM: `compute.addresses.list`, `compute.addresses.create`, `compute.addresses.get` and `compute.subnetworks.use` (an internal address), in `roles/compute.networkAdmin`.

### Machine sizes

`--machine-type` of `create` and `resize` (and `defaults.gcp.machine_type`) also takes `<cores>H<memory>G`, such as `2H2G`, `2H4G`, `6H12G`. It resolves in the zone on every run:

- A predefined E2 type of that shape first: `e2-micro` (2H1G), `e2-small` (2H2G), `e2-medium` (2H4G), `e2-standard-<n>` (n vCPU, 4n GiB), `e2-highcpu-<n>` (n, n), `e2-highmem-<n>` (n, 8n).
- Otherwise the E2 custom type `e2-custom-<cores>-<MiB>` (`2H3G` is `e2-custom-2-3072`): an even 2-32 vCPUs, 0.5-8 GiB per vCPU, at most 128 GiB, in 0.25 GiB steps.
- The choice is printed on stderr. No fit is exit code 4 with the nearest size; a memory beside one there is, `2H4.0001G`, is no fit either, and is not rounded.
- The shared-core types (`e2-micro`, `e2-small`, `e2-medium`) are tried first. The size is resolved in a dry run too, shown in the change report, and never remembered: the next run resolves it again. A size of 0 vCPUs or 0 GiB is exit code 2.
- `resize` to a size the instance's machine type already has is `unchanged`.

### resize

```sh
polyctl gcp compute instance resize web-1 --machine-type e2-standard-8 --yes
```

- The type is checked in the instance's zone first (exit code 2). The same type is `unchanged`.
- A running instance is stopped after confirmation. Its ephemeral IPs are made static first (`{name}-external-ip` / `{name}-internal-ip`) so they survive the stop; an external IP keeps its network tier (a standard tier IP becomes a standard tier address).
- The instance ends in the power state it had. `--start` starts a stopped one; `--start=false` leaves a running one stopped.
- `--wait-port <n>` waits up to 5 minutes until that TCP port (22 for SSH) accepts connections.
- Making an IP static reuses an address that already holds it. When that fails for the external IP, the command stops before the instance is stopped; for the internal IP it is a warning. An address that changed anyway is reported on stderr, and `--wait-port` tries the internal IP, then the external one.
- Each step (stop, change, start) waits, polling every 5 seconds, up to `--timeout`. A failed type change leaves the instance stopped with its old type: run the command again.
- On a terminal, a missing instance is chosen from the inventory and a missing `--machine-type` from the machine types of the instance's zone (x86_64, current families, not deprecated, the E2 presets first), or typed as a size. In the non-interactive flow `--machine-type` is required (exit code 2).

### reinstall

```sh
polyctl gcp compute instance reinstall app-prod --os debian --detach-data-disks --snapshot \
  --startup-script-file setup.sh --ssh-key-file ~/.ssh/id_ed25519.pub --dry-run
polyctl gcp compute instance reinstall web-1 --image projects/my-images/global/images/family/web --yes
```

- `reinstall <name|id>` installs a Linux system on an instance: a new boot disk is made from the image and takes the place of the old one. The instance is kept, and with it its internal and external IPs, network tags, machine type, service account and scopes, labels, Shielded VM settings and deletion protection. `--os` (and `--os-version`) is the latest public image of that system, picked as [create](#create) picks it for the architecture of the machine type; `--image` is an image path or family. A Windows image is exit code 7: a Windows Server instance is made with `instance create --os windows`.
- The new disk has the minimum size of the image unless `--boot-disk-size` (smaller is exit code 2), the type of the old boot disk unless `--disk-type`, and the device name, interface and auto-delete of the old one. It is named `<name>-boot`, or `<name>-boot-<yyyymmdd>` (then with `-<hhmmss>`) when the zone has a disk of that name; `--boot-disk-name` names it. Before anything is written, the image is checked against the instance as [attach-disk --boot](#attach-disk-detach-disk) checks a disk, and UEFI support of the old and the new disk must match.
- The steps, in this order, each waited for up to `--timeout` (a snapshot at least 30 minutes):
  1. the temporary IPs made static, when that is asked for (see IPs below);
  2. the new disk created;
  3. a running instance stopped;
  4. with `--snapshot`, a snapshot of the old boot disk and of each disk `--detach-data-disks` detaches, taken while the instance is stopped and named as [snapshot create](#snapshots) names them (`-2` after the time when two long disk names are cut alike);
  5. the old boot disk detached, and before it the other persistent disks when `--detach-data-disks` is given;
  6. the new disk attached as the boot disk;
  7. SSH keys and the `--startup-script-file` written into the metadata;
  8. the instance started, when it was running (`--start` starts a stopped one, `--start=false` leaves a running one stopped).
- Once the instance runs from the new disk (or is ready to), the metadata items of Windows (`windows-keys`, `windows-startup-script-*`, `windows-shutdown-script-*`, `sysprep-specialize-script-*`) are removed, and the disks it keeps are labelled: `polyctl-old-boot-of=<instance>` on the old boot disk, `polyctl-detached-from=<instance>` on the detached ones. A label that cannot be set is a warning. The stored Windows login of the instance is removed.
- **Host keys.** The new system has new SSH host keys. Once the instance runs from the new disk (or is ready to), the reinstall removes the old ones from known_hosts as [ssh --forget-host-key](#ssh) does: a `known-host/<name>` row per name and file, named in the summary before the confirmation and listed by `--dry-run`. A removal that fails is a warning, its row `skipped`. When polyctl cannot look (OpenSSH not installed, `ssh -G` failing), a warning names the `ssh-keygen -R` commands, and the reinstall goes on. `--keep-host-keys` leaves the old keys.
- **Integrity baseline.** With Shielded VM integrity monitoring, the boots of the new system do not match the baseline of the old one. As the last step, the reinstall learns a new baseline from the first boot of the new system, as [update --learn-integrity-policy](#update) does after a start: once the system has finished that boot, up to `--timeout`. When polyctl cannot tell, the row is `skipped` with a note and the reinstall still succeeds. `--learn-integrity-policy=false` keeps the old baseline, as does a reinstall that leaves the instance stopped; a note at the end names `polyctl gcp compute instance update <name> --learn-integrity-policy`.
- **Rollback.** When a step fails before the instance runs from the new disk, Ctrl-C included, the instance gets back what it had: the new disk is detached, the old boot disk and the detached disks are attached again as they were, the metadata items the reinstall wrote get their old values, and an instance that was running is started. The rollback first waits for the operations the failed step left running on the instance and the new disk, then prints the commands that do the rest by hand: a second Ctrl-C ends polyctl at once and leaves them on the screen. A rollback deletes nothing; the new disk is kept and the `disk delete` that removes it is printed. A rollback step that fails ends it, and the commands that finish it are printed again; when the instance cannot be read, all the commands are. A failure while the new disk is created leaves the instance as it was; a new disk that exists all the same is named, with its `disk delete`. The exit code is that of the failure (1 after Ctrl-C).
- `--delete-old-boot-disk` deletes the old boot disk once the instance runs from the new one, after a snapshot of it unless `--snapshot=false`, and only when that snapshot is `READY`. It needs the instance to start: for a stopped instance without `--start`, or with `--start=false`, it is exit code 2. A delete that fails keeps the disk (exit code 1; the new system stays).
- **IPs.** An ephemeral external IP changes when the instance stops. On a terminal the reinstall offers to make it static first, as [address promote](#address-promote) does. In scripts a temporary external IP is exit code 2 unless `--promote-ips` makes the temporary IPs static or `--promote-ips=false` lets the external one change. An ephemeral internal IP stays with the instance through a stop: it is a note, and `--promote-ips` makes it static too (a failure there is a warning, and the reinstall goes on). Only the IPs address promote handles are made static: a temporary external IP of another network interface changes with the stop, a warning.
- **Logging in.** As for a Linux [create](#create): `--ssh-key`, `--ssh-key-file` and `defaults.gcp.ssh_keys` go into the instance's `ssh-keys` metadata, unless it or the project metadata holds them already. Without a key, the instance needs keys in its metadata, project keys it accepts, or OS Login; otherwise a terminal offers a local key and a script gets exit code 2. A `startup-script` the instance has is kept and runs on the new system; `--startup-script-file` replaces it. What it prints: [serial-output](#serial-output).
- Data disks that stay attached are not mounted by the new system, and local SSDs stay attached.
- Refused before anything is written, with exit code 1: an instance of a managed instance group (change its template), an instance that is neither `RUNNING` nor `TERMINATED`, and one without a zonal boot disk. With exit code 7, as polyctl does not take customer-supplied encryption keys and attaching or snapshotting such a disk, or starting an instance with one, needs the key: a boot disk encrypted with one, and a data disk encrypted with one when `--detach-data-disks` detaches it or the instance is running or is to start (detach that disk first). A boot disk encrypted with a Cloud KMS key is a warning: the new disk is encrypted with a Google-managed key.
- On a terminal, a missing instance is chosen from the inventory and a missing `--os` from the systems, and the reinstall is confirmed (`--yes` in scripts). Before that, stderr shows the instance, the new disk, what happens to each disk, what is kept, the temporary external IPs that change, and the downtime. `--dry-run` lists the steps and writes nothing.
- At the end stderr names the new boot disk, the IPs with their addresses, the network tags, and the disks and snapshots kept. `--wait-port <n>` then waits until that TCP port accepts connections.
- IAM: the permissions of `stop` and `start`, [attach-disk and detach-disk](#attach-disk-detach-disk), [metadata set](#metadata), [disk create and delete](#disks-and-snapshots), [snapshot create](#snapshots) and, when IPs are made static, [address promote](#address-promote); `compute.disks.setLabels`; with integrity monitoring, those of [update --learn-integrity-policy](#update); and for a rollback `compute.zoneOperations.list` (without it, the rollback does not wait: a warning).

### delete

```sh
polyctl gcp compute instance delete tmp-1 --release-ips --yes
```

- Shows the instance, its disks and kept static addresses, then asks for confirmation.
- An instance with deletion protection is exit code 1; [update](#update) `--deletion-protection=false` switches the protection off.
- Disks created with the instance (auto-delete) go with it; disks attached later and static addresses are kept. The disks keep costing money, and so does a static external IPv4 address while it is reserved ([network pricing](https://cloud.google.com/vpc/network-pricing)); the summary marks those addresses.
- On a terminal, once you confirmed the deletion, polyctl asks whether to delete `{name}-external-ip` and `{name}-internal-ip` too, when the instance has them; a yes is `--release-ips`.
- `--release-ips` also deletes `{name}-external-ip` and `{name}-internal-ip` once the instance is gone, when they are `RESERVED` (an address another resource uses is skipped), and implies `--wait`. `--wait` waits until the instance is deleted (`--timeout`, default `10m`).
- The stored Windows login of the instance is removed.

### SSH keys

```sh
polyctl gcp compute instance ssh-key list web-1
polyctl gcp compute instance ssh-key add web-1 --ssh-key-file ~/.ssh/id_ed25519.pub [--user deploy]
polyctl gcp compute instance ssh-key remove web-1 --fingerprint SHA256:abc... --yes
```

Shared behaviour is in [Instances](../instances.md#managing-ssh-keys). On Compute Engine:

- `add` and `remove` edit only the instance's own `ssh-keys` metadata through the API; every other line and metadata item is kept. The metadata is sent back with its fingerprint; when it changed meanwhile, it is read again and the change retried once. No SSH login; the instance may be stopped. Keys in the legacy `sshKeys` item count as present and are removed too.
- **User**: `--user`, else the whole `user` of the `user@host` that ends the key's comment (dots and hyphens included; a local part with other characters, such as `john+ci`, gives no user); a terminal asks, the non-interactive flow is exit code 2. `remove` without `--user` removes the key for every user that has it.
- **Project-wide keys** are listed `read-only` and never changed (`add` of a key already there is `unchanged`). With `block-project-ssh-keys=TRUE` they are listed `ignored`, and `add` puts the key into the instance metadata.
- **Expired keys** (`google-ssh` with a past `expireOn`) are listed `ignored`; `add` adds the key again without an expiry.
- **OS Login** (`enable-oslogin=TRUE` on the instance, else on the project): `list` marks every key `ignored`; `add` and `remove` are exit code 7 and point at `gcloud compute os-login ssh-keys add`. An organization policy that forces OS Login (`compute.requireOsLogin`) is not detected.

### Windows password

```sh
polyctl gcp compute instance password win-1                 # stored login
polyctl gcp compute instance password win-1 --reset --yes   # set a new one
```

- `create` of a Windows instance asks the guest agent to create `--windows-user` (default `polyctl-admin`; 1-20 characters without spaces or `"/\[]:;|=,+*?<>@`, else exit code 2) and waits up to `--password-timeout` (default `10m`). If the agent does not answer in time, the serial port cannot be read (`compute.instances.getSerialPortOutput`) or `--no-wait` is given, the create still succeeds and a note names `--reset`. `--windows-user` and `--password-timeout` with a Linux image are exit code 2.
- `password` shows the stored login; nothing stored is exit code 4 with a hint to use `--reset`.
- A name whose login is stored for several instances is a pick on a terminal and exit code 5 otherwise; the candidates show the project and zone of each, and the instance id, `--project` or `--zone` chooses. The login is stored by zone and instance id, so `--project` tells the instances apart by the inventory: it leaves out an instance the inventory knows to be of another project.
- `--reset` sets a new password on a running Windows instance (also one polyctl did not create) for the stored user, else `polyctl-admin`, or `--user`. The old password stops working, so it asks for confirmation. A Linux instance is exit code 2, a stopped one exit code 1, no answer within `--password-timeout` exit code 1.
- **How the password is set.** Compute Engine Windows images have no password of their own, so polyctl asks the guest agent for one the way `gcloud compute reset-windows-password` does: it generates an RSA-2048 key for the request (kept in memory only), writes its public half into the `windows-keys` metadata of the instance, reads the password the agent encrypted with it from serial port 4 (every 10 seconds, up to `--password-timeout`) and decrypts it. The user is created when it does not exist, as an administrator. `--user` and `--password-timeout` need `--reset` (exit code 2 without it). A dry run generates, writes and asks nothing.

## Disks and snapshots

Zonal persistent disks and the snapshots of disks of the enabled projects, always read live: they are not in the inventory. Regional disks, replicated in two zones, are left out of the lists and lookups here; [snapshot schedules](#snapshot-schedules) go on them too, and [`backup check`](#backup-check) shows them.

```sh
polyctl gcp compute disk list --zone asia-east2-b
polyctl gcp compute disk get app-prod-boot -o json
polyctl gcp compute disk create web-2-boot --zone asia-east2-b --os debian --os-version 13
polyctl gcp compute disk create data-2 --zone asia-east2-b --size 200 --type pd-ssd
polyctl gcp compute disk update app-prod-disk --auto-delete=false
polyctl gcp compute disk delete app-prod-disk --yes
```

- `list` shows the disks of every enabled project, in every zone or in the zone of `--zone`: `SIZE`, `TYPE`, `STATUS`, `SCHEDULE` (the [snapshot schedules](#snapshot-schedules) of the disk, `none` for a disk without one), `SYSTEM`, `IMAGE` (the source image), `USED-BY` (the instances the disk is attached to) and, for each of them, `BOOT` (it is the boot disk) and `AUTO-DELETE` (it is deleted with the instance). A zone the API cannot reach is a warning that names it; the other zones are listed.
- `SYSTEM` is `windows` for a disk with a Windows license, else the `--os` name of the image project of its licenses or of its source image (`debian`, `ubuntu`, ...), else empty.
- JSON and YAML: a list of `{"profile", "project", "zone", "name", "id", "size_gb", "type", "status", "system", "source_image", "source_snapshot", "licenses", "architecture", "guest_os_features", "labels", "users", "attachments", "snapshot_schedules", "creation_timestamp", "last_attach_timestamp", "last_detach_timestamp"}`; each attachment is `{"instance", "boot", "auto_delete", "device_name", "mode"}`. `get` prints one such object.
- `get <disk>` adds the licenses, the guest OS features (`UEFI_COMPATIBLE`, ...), the labels, the snapshot schedules and how each instance holds the disk (boot or not, auto-delete, device name, read-write or read-only).
- **Finding a disk.** `get`, `update` and `delete` take the name and find the disk in every zone of every enabled project of every selected account. `--zone` pins the zone and `--project` the project. One name in several places is a pick on a terminal and exit code 5 otherwise, the error naming `--zone`, `--project` or `--profile`; none is exit code 4 (0 for `get`), naming where it was searched. Without `<disk>` a terminal lists the disks.
- `create <name>` makes a disk in `--zone`, in the project of `--project`, else in the only enabled project (several: a list on a terminal, exit code 5 in scripts). The disk holds one of:
  - `--os` (and `--os-version`): the latest public image of that system, picked as [instance create](#create) picks it, for `--arch` (`x86_64` unless given; `arm64` for an Arm instance);
  - `--image`: that image (`projects/<p>/global/images/<name>` or `.../family/<family>`);
  - `--from-snapshot`: a READY snapshot of the project;
  - none of them: nothing; `--size` is then required.
- `--size` defaults to the minimum of the image or the disk size of the snapshot; less is exit code 2. `--type` is `pd-balanced` unless given. A disk of that name in the zone is exit code 1. The command waits until the disk is ready (`--no-wait`, `--timeout`). On a terminal the zone, the name (checked as it is typed) and the content are asked: an image per system, the READY snapshots of the project newest first, or an empty disk of a size typed in.
- `update <disk> --auto-delete[=false]` says whether an attached disk is deleted together with its instance (`setDiskAutoDelete`), boot disks included. The disk stays attached and in use. It shows how each instance holds the disk and asks for confirmation (`--yes` in scripts); a disk that has the setting already is `unchanged`. A disk several instances hold is changed on each of them. The instance is read again right before the change: when the disk is no longer attached as it was shown, nothing is sent (exit code 1). The setting belongs to the attachment: a disk no instance uses has none, so `--auto-delete=false` is `unchanged` and `--auto-delete` exit code 1. On a terminal, without `<disk>`, the attached disks are offered, and without `--auto-delete` you choose on or off. `instance attach-disk` sets it when it attaches the disk, and changes it on a disk that is attached already.
- `delete <disk>` refuses a disk that is attached to an instance (exit code 1, naming `instance detach-disk`). It shows the disk with its newest READY snapshot, or a warning that it has none, and asks for confirmation (`--yes` in scripts). The snapshots of the disk are kept. A disk that is being deleted already is `unchanged`. On a terminal, without `<disk>`, the detached disks are offered.
- IAM: `compute.disks.list`, `compute.disks.get`, `compute.disks.create`, `compute.disks.delete`, `compute.images.useReadOnly` (a disk from an image), `compute.snapshots.list` and `compute.snapshots.useReadOnly` (a disk from a snapshot), and `compute.instances.list` (`list`) or `compute.instances.get` (`get`, `update`) to show how instances hold a disk, and `compute.instances.setDiskAutoDelete` with `compute.disks.update` (`update`); all are in `roles/compute.instanceAdmin.v1`, and the disk, image and snapshot ones in `roles/compute.storageAdmin`.

### Snapshots

```sh
polyctl gcp compute snapshot create --disk app-prod-boot --wait
polyctl gcp compute snapshot list --disk app-prod-boot
polyctl gcp compute snapshot delete app-prod-boot-20261218-030405 --yes
```

- A snapshot is a copy of a disk as it was at one moment. It is kept in the project of the disk, in the storage location Compute Engine picks (the multi-region nearest to the disk), and outlives the disk. [`disk create --from-snapshot`](#disks-and-snapshots) makes a disk of it.
- `create [<snapshot>] --disk <disk>` takes a snapshot of the disk, found as `disk get` finds it (`--zone` pins the zone; on a terminal, without `--disk`, the disks are listed). Without `<snapshot>` it is named after the disk and the UTC time, `<disk>-<yyyymmdd>-<hhmmss>`, the disk's name cut to fit 63 characters. A snapshot of that name in the project is exit code 1. A disk in use by a running instance is snapshotted as it is at that moment, with a note: stop the instance first for a clean copy. Without `--wait` the command returns once the snapshot is requested (`CREATING`); `--wait` waits until it is `READY` (`--timeout`, default `30m`), and a snapshot that ends `FAILED` is exit code 1.
- `list` shows the snapshots of every enabled project, newest first: `DISK` (the disk it is of), `SIZE` (the size of that disk), `STORED` (what the snapshot stores, and is billed for), `STATUS`, `SYSTEM` (as for disks), `CREATED` and `LOCATION`. `--disk` keeps the snapshots of the disks of that name, a disk deleted since included, and `--zone` those of the disks of that zone. JSON and YAML: a list of `{"profile", "project", "name", "id", "disk", "disk_zone", "disk_size_gb", "storage_bytes", "status", "storage_locations", "system", "licenses", "labels", "creation_timestamp"}`.
- `delete <snapshot>` finds the snapshot by name in every enabled project (several: a pick on a terminal, exit code 5 otherwise, naming `--project` or `--profile`; none: exit code 4). It shows the disk the snapshot is of, with a warning when that disk no longer exists (the snapshot may be the last copy of its data), and asks for confirmation (`--yes` in scripts). Disks made from the snapshot are kept. A snapshot that is being deleted already is `unchanged`.
- IAM: `compute.snapshots.list`, `compute.snapshots.get`, `compute.snapshots.create`, `compute.snapshots.delete` and `compute.disks.createSnapshot`, in `roles/compute.storageAdmin` and `roles/compute.instanceAdmin.v1`.

### Snapshot schedules

```sh
polyctl gcp compute snapshot-schedule list
polyctl gcp compute snapshot-schedule create daily-30d --disk data-1 --disk data-2 --start-time 18:00 --retention-days 30
polyctl gcp compute snapshot-schedule update daily-30d --retention-days 60
polyctl gcp compute snapshot-schedule attach daily-30d data-3
polyctl gcp compute snapshot-schedule detach daily-14d data-1 data-2
polyctl gcp compute snapshot-schedule delete daily-14d
```

- A snapshot schedule takes a snapshot of each disk it is on, every hour, day or week, and deletes it after a number of days. The newest snapshot of a disk is not deleted by its schedule: it stays until the disk has a newer one. A schedule belongs to a region and goes on the disks of that region, in its own project; a disk can have ten schedules, and a schedule can be on 1000 disks. Schedules are read live, like disks. [`disk list`](#disks-and-snapshots) shows the schedules of each disk, and `none` for a disk without one.
- `list` shows the schedules of every enabled project, in every region or in that of `--region`: `EVERY` (`day`, a number of hours such as `6h`, or days of the week such as `mon,thu`), `START-UTC` (the hour of the day, in UTC, the snapshots start in; one hour for each day of a weekly schedule whose days differ), `KEEP` (the days a snapshot is kept, `no limit` without a retention), `ON-DISK-DELETE` (`keep`: the snapshots of a deleted disk stay until you delete them; `apply-retention`: they are still deleted after the retention), `LOCATION` (the storage location the schedule names, else `default` with what the snapshot settings of the project say: `nearest multi-region`, `region of the disk` or a location) and `DISKS` (the disks it is on, `none` for a schedule on no disk). The disks of a zone or region that cannot be read are missing there, after a warning that names it. The other kinds of resource policy of a region are not listed.
- JSON and YAML: a list of `{"profile", "project", "region", "name", "status", "frequency", "every_hours", "start_time", "days", "retention_days", "on_disk_delete", "storage_locations", "storage_default", "guest_flush", "snapshot_labels", "disks", "description", "creation_timestamp"}`. `frequency` is `hourly`, `daily` or `weekly`; `every_hours` is there for an hourly schedule; `days` are the `{"day", "start_time"}` of a weekly one, and `start_time` is then the hour they share, or empty. `retention_days` 0 means no limit. `storage_default` is `nearest-multi-region`, `local-region` or a location: it is there when the schedule names no location and the snapshot settings could be read. Each of `disks` is `{"name", "zone"}`; a regional disk has an empty `zone` and a `region`. `get` prints one such object.
- **Finding a schedule.** `get`, `update`, `delete`, `attach` and `detach` take the name and find the schedule in every region of every enabled project of every selected account; `--region` pins the region and `--project` the project. One name in several places is a pick on a terminal and exit code 5 otherwise; none is exit code 4 (0 for `get`). Without `<schedule>` a terminal lists the schedules.
- `create <name>` needs `--start-time` (an hour of the day in UTC, on the hour, such as `18:00`; the snapshots start within that hour) and `--retention-days`. `--every` is `day` unless given: `<n>h` for every 1 to 23 hours, or days of the week (`mon,thu`), all at `--start-time`. With `--on-disk-delete apply-retention` the snapshots of a deleted disk are still deleted after the retention; without it they stay until you delete them. `--storage-location` names a region or a multi-region; without it the snapshot settings of the project say. A resource policy of that name in the region is exit code 1.
- **Where it goes.** `--disk <disk>`, which may be repeated, puts the new schedule on those disks, found as `disk get` finds them (`--zone` pins their zone), and takes their project and region (for a regional disk, create the schedule with `--region`, then `attach` it); disks of two projects or regions are exit code 2. Without `--disk` the schedule goes to `--region`, in the project of `--project`, else in the only enabled project, and takes snapshots once `attach` puts it on a disk. The schedule and its disks are shown, with a note for a disk that keeps another schedule, and you confirm (`--yes` in scripts). On a terminal a missing region, name, start time or retention is asked for.
- `update <schedule>` changes `--retention-days`, `--on-disk-delete`, `--every` and `--start-time`; what is left out stays. The change holds for every disk the schedule is on, which are shown before the question, and for the snapshots taken from then on: the ones taken before keep the retention they were taken with. To keep the snapshots of some disks longer, create another schedule and put it on them. What is that way already is `unchanged` and asks nothing. A schedule that someone else changed while the question was open is not touched (exit code 1). Without a flag, a terminal lists what can be changed. A weekly schedule whose days start at different hours needs `--start-time` with `--every`, and `--on-disk-delete apply-retention` needs a retention.
- `attach <schedule> <disk>...` puts the schedule on disks of its project and region, and `detach` takes it off; `--zone` tells two disks of one name in the region apart: it takes the zone of the disk, or the region of a regional disk. A disk of another region is exit code 1, naming `create --disk`. A disk that has the schedule already (`attach`) or does not have it (`detach`) is `unchanged`. `attach` notes the other schedules a disk keeps; `detach` warns of a disk that is left without any. After a `detach` the snapshots the schedule took are kept and deleted after its retention as before, but for the newest one, which stays until the disk has a newer snapshot. Both ask for confirmation (`--yes` in scripts). On a terminal, without `<disk>`, `attach` offers the disks of the region without the schedule and `detach` the disks it is on.
- `delete <schedule>` refuses a schedule that is on a disk (exit code 1, naming the `detach` that takes it off), and asks for confirmation (`--yes` in scripts). The snapshots it took are kept, and are no longer deleted after its retention.
- `create`, `update`, `delete`, `attach` and `detach` take `--dry-run`, which shows what would change and asks nothing.
- **Longer retention for some disks of a shared schedule.** Create a schedule for them, which puts it on them at once, then take the shared one off. In this order the disks are never without a schedule, and the other disks of the shared one are not touched:

  ```sh
  polyctl gcp compute snapshot-schedule create daily-30d --disk data-1 --disk data-2 --start-time 18:00 --retention-days 30
  polyctl gcp compute snapshot-schedule detach daily-14d data-1 data-2
  polyctl gcp compute disk list
  ```

  The snapshots `daily-14d` took of them keep their 14 days. The storage location and the snapshot labels of the shared schedule are not copied: `snapshot-schedule get` shows them, and `create --storage-location` sets the first.
- IAM: `compute.resourcePolicies.list`, `.get`, `.create`, `.update`, `.delete` and `.use`, `compute.disks.addResourcePolicies`, `compute.disks.removeResourcePolicies` and `compute.disks.list`, all in `roles/compute.instanceAdmin.v1`; `compute.snapshotSettings.get` shows what the default storage location is, and without it `LOCATION` says `default` alone.

## Firewall rules

```sh
polyctl gcp compute firewall create allow-ssh-internal --network default --allow tcp:22 --source-range 10.0.0.0/8 --target-tag ssh-internal
polyctl gcp compute firewall update allow-ssh-internal --allow tcp:22,2222
polyctl gcp compute firewall ensure --preset lb-health-check --network default --region us-central1 --instance web-1
```

- `list` shows the rules of every network, or of `--network` (exact name), of every enabled project, each project's rules sorted by priority: the lower number wins, and at the same priority a deny rule wins over an allow rule.
- `get`, `update` and `delete` find `<name>` in the enabled projects of every profile (of `--profile` alone): one project holding it is used; several are a pick on a terminal and exit code 5 otherwise (pass `--project`, or `--profile` when they are of several profiles); none is exit code 4 (0 for `get`), naming what was searched. With one profile and one project enabled, or with `--project`, the rule is read in that project straight away.
- `create` fails when the rule exists (exit code 1). The rule is created in the project of `--project`, else in the only enabled project (several: a list on a terminal, exit code 5 in scripts).
  - `--allow` (required, repeatable): `tcp`, `udp`, `icmp` or `all`; only `tcp`/`udp` take ports, such as `tcp:80,443,8000-8100` or aliases (`ssh`, `http`, `https`, `mysql`, ...).
  - An ingress rule requires `--source-range` (use `0.0.0.0/0` to mean everyone; polyctl will not open it implicitly). `--direction egress` requires `--destination-range` instead.
  - No `--target-tag` means every instance of the network. `--network` defaults to `defaults.gcp.network`, else `default`. `--priority` 0-65535, default 1000.
  - On a terminal, what is missing is asked: the network when the project has none named `default`, the name (checked as it is typed against the rules of the project), the allowed protocols (common ones, or typed) and the ranges (the ranges of the network's subnetworks, the IAP range for SSH and RDP, `0.0.0.0/0` never preselected, or typed).
- `update` changes only the given fields. `--allow`, `--source-range`, `--destination-range` and `--target-tag` replace the list; `--add-source-range` adds to it. Network and direction cannot change (exit code 2: delete and recreate; `--network` and `--direction` are accepted only to say so, and the help does not list them). `--target-tag ""` makes the rule apply to every instance: only a full replacement can clear a list, so the rule is then read and sent back whole. Values that are already set are `unchanged`, and nothing is sent. Without a field to change it is exit code 2; on a terminal, what to change is asked (the allowed protocols, ranges to add, the target tags, the description or the priority, each with its current value), then its new value.
- `delete` asks for confirmation. A missing rule is exit code 4.
- `ensure` creates a missing rule or adds the missing ranges, tags and protocols to an existing one; it never removes anything (`update --source-range` replaces ranges). `--priority` and `--description` change an existing rule only when given. A rule on another network, with the other direction, disabled, a deny rule, or targeting service accounts is exit code 1: polyctl does not move, turn, enable or retarget it. A rule without target tags applies to every instance and gets no tag. Without `--preset`, `<name>`, `--allow` and a range are required, as for `create`. A rule `<name>` that one profile holds is ensured in that profile; one no profile holds is created as `create` does.
  - `--preset lb-health-check` makes the rule load balancer health checks and proxies need: name `allow-lb-health-check-{network}` (`naming.gcp_lb_firewall`), sources Google's health check ranges (`35.191.0.0/16`, `130.211.0.0/22`) plus the subnetworks of the network in `--region` (proxy-only included), all TCP ports, target tag `defaults.gcp.lb_network_tag` (`lb-health-check`) or `--target-tag`, priority 1000. A name longer than 63 characters is shortened with a hash. The subnetwork ranges are the primary and the secondary ones. An existing rule that allows tcp on some ports is kept as it is; `--allow` sets other protocols or ports. Run it again per region whose load balancers use the network. Without `--instance`, the rule is ensured in the profile and project that hold it; a rule nobody holds is created as `create` does (the preset without a region asks a terminal for the project first, since the regions come from its subnetworks).
  - `--instance` (with optional `--zone`, which pins the instance to that zone) also adds the target tag to that instance, in the account that holds it; its network and region become the defaults. Without it, `--region` defaults to the region of `defaults.gcp.zone`.
  - On a terminal, without `<name>` and `--preset`, a list offers the health check rule of the preset, the rules of the project and "Create a new rule..."; then what the rule lacks is asked, as for `create`, or the protocols to add to an existing rule. The preset without a region asks for one of the regions where the network has subnetworks.

## Networks and subnetworks

Read-only, always live.

- `network list` shows mode (`auto`, `custom`, `legacy`), routing mode, MTU and subnetwork count. `network get <name>` adds the subnetworks with their ranges.
- `subnet list` lists every region (or `--region`), optionally of one `--network` (exact name). `--proxy-only` keeps only proxy-only subnetworks (purpose `REGIONAL_MANAGED_PROXY`, `GLOBAL_MANAGED_PROXY` or `INTERNAL_HTTPS_LOAD_BALANCER`).
- Both lists cover every enabled project. `network get <name>` looks for the name in each of them, of every profile (several holders: a pick on a terminal, exit code 5 otherwise, `--project` chooses); without `<name>` on a terminal it asks for the project first when several are enabled.

## Static addresses

The static (reserved) IP addresses of the enabled projects: regional and global, external and internal, IPv4 and IPv6. To make the temporary IPs of an instance static, see [address promote](#address-promote).

```sh
polyctl gcp compute address list --region asia-east2 --status reserved
polyctl gcp compute address get app-vpn-pub-ip2 -o json
polyctl gcp compute address delete 203.0.113.6 --yes
```

- `list` shows the addresses of every enabled project from the inventory (type `eip`): `ADDRESS` (an IPv6 range with its prefix length, such as `2001:db8:a1:874::/96`), `TYPE` (`EXTERNAL` or `INTERNAL`), `VERSION` (`IPV4` or `IPV6`), `TIER` (the network tier of an external address), `STATUS` (`RESERVED` when nothing uses it, `IN_USE`, `RESERVING`) and `USED-BY` (the resources that use it). `--region <r>` or `--global` keeps one scope. `--type external|internal`, `--status reserved|in-use|reserving` (`in_use` works too) and `--ip-version ipv4|ipv6` keep the addresses of that kind. No address left is exit code 0 with an empty list. The polyctl commands that reserve or release addresses, or change what uses them (`instance create`, `resize`, `update` and `reinstall`, `address promote`, the load balancer and certificate commands), make the cached addresses due: the next `list` reads them again. `instance delete`, `instance nic update` and `address delete` write the addresses they change to the inventory as they leave them, the ones nothing uses any more `RESERVED`: Compute Engine shows an address in use until an instance deletion is through, and a `list` read then would keep that.
- JSON and YAML: a list of `{"profile", "name", "id", "project", "scope", "region", "address", "type", "ip_version", "network_tier", "status", "purpose", "network", "subnetwork", "used_by", "users"}`. `scope` is `regional` or `global` (`region` is then empty), `used_by` names the resources that use the address and `users` holds their URLs. `get` prints one such object, with `description` and `creation_timestamp` when the address has them.
- **Finding an address.** `get` and `delete` take the name or the IP (an IPv6 range with or without its length) and read every region of every enabled project of every selected account live. `--region` or `--global` pins the scope and `--project` the project. One name or IP in several places is a pick on a terminal and exit code 5 otherwise, the error naming `--region <r> or --global`, `--project` or `--profile`; none is exit code 4 (0 for `get`), naming where it was searched. A project or a region that cannot be read is a warning; when the others hold no such address, polyctl cannot tell where it is: exit code 1. Without `<name|ip>` a terminal lists the addresses (for `delete`, those nothing uses).
- `delete` refuses an address in use (exit code 1, naming what uses it, and for the external IPv4 or an IPv6 range of an interface the [nic update](#nic-update) command that unassigns it, with `--project` and `--profile`; an IPv6-only interface keeps its IPv6, so there is none for it). It shows the address with its IP, type, tier and status, and asks for confirmation (`--yes` in scripts). It waits until the address is released (`--no-wait`, `--timeout`), and removes it from the inventory.
- Billing ([network pricing](https://cloud.google.com/vpc/network-pricing)): a static external IPv4 address is billed while it is reserved, at a higher rate when nothing uses it. External IPv6 addresses of instances and internal addresses are not billed.
- IAM: `compute.addresses.list`, `compute.addresses.get` and `compute.addresses.delete`, and `compute.globalAddresses.get` / `compute.globalAddresses.delete` for a global address, in `roles/compute.networkAdmin`.

## SSL certificates

Self-managed certificates for load balancers. A regional certificate serves regional load balancers of its region, a global one global load balancers; `create` needs exactly one of `--region` or `--global`. `update` and `delete` need one only when a regional and a global certificate, or certificates of two regions, have the same name: that is a pick on a terminal and exit code 5 otherwise, naming the two flags. Google-managed certificates are shown but never changed.

```sh
polyctl gcp compute ssl-certificate create web-example-com-cert-20261117 --cert-file fullchain.pem --key-file privkey.pem --region us-central1
polyctl gcp compute ssl-certificate list --expiring-in 30
```

- `list` shows the type (`SELF_MANAGED` or `MANAGED`), domains, expiry (UTC), whole days left and the HTTPS proxies using each certificate, for every enabled project, in every scope or in the one of `--region` / `--global`. No certificate is exit code 0 with an empty list and a note. An unused self-managed certificate is marked `*` (an orphan to delete by hand). `--expiring-in <days>` filters.
- `update` and `delete` find `<name>` (in the scope of `--region` / `--global`, or in every scope) in the enabled projects of every profile, like the firewall commands: several holders are a pick on a terminal and exit code 5 otherwise (pass `--project`). On a terminal, without `<name>`, the project is asked first when several are enabled. `create` goes to the project of `--project`, else to the only enabled project (several: a list on a terminal, exit code 5 in scripts).
- `create` uploads `--cert-file` (full chain, leaf first) and `--key-file` (unencrypted PEM key). `@-` reads stdin. Both given as `@-` read one text that holds both. polyctl checks before upload that the PEM is readable, that the key is not encrypted and matches the leaf, and that the leaf has not expired (exit code 2 otherwise): Compute Engine would accept a key that does not belong to the certificate, and an expired certificate. An existing name is exit code 1. `--description` defaults to `SSL certificate for <domain>`. On a terminal, what is missing is asked: the certificate, from the unexpired certificates of polyctl's certificate store or two files checked as they are typed; the scope (Global, or a region that is `UP`, the region of `defaults.gcp.zone` preselected); and the name, for which the templated name (`naming.gcp_ssl_certificate`) of the certificate's domain is proposed.
- `update <name>` replaces a certificate in use: it uploads a new one named `{slug}-cert-{YYYYMMDD}` (`naming.gcp_ssl_certificate`), switches every HTTPS proxy of the scope from `<name>` to it, then deletes `<name>` unless `--keep-old`. The new name gets `-2`, `-3`... when it already holds another certificate. A certificate already holding the same leaf (compared by the SHA-256 of its DER) is `unchanged`; a re-run after a failed switch reuses the uploaded one. An old certificate still used elsewhere is `skipped`, not a failure. A missing certificate is exit code 4, and a Google-managed one cannot be replaced (exit code 1). On a terminal, without `<name>`, the self-managed certificates of every scope are offered, and missing files are asked as for `create`, the store entry that covers the certificate's domain preselected.
- `delete` asks for confirmation. A certificate still used by a proxy is exit code 1, naming the proxies; a missing one is exit code 4. On a terminal, without `<name>`, the certificates of every scope that no proxy uses are offered.

### load-balancer cert set

```sh
polyctl gcp compute load-balancer cert set lb-web-1 --domain example.com --dry-run
polyctl gcp compute load-balancer cert set lb-web-1 --domain www.example.com --cert-file fullchain.pem --key-file privkey.pem
```

Puts the certificate of `--domain` on every HTTPS proxy of a load balancer. `<lb>` is a forwarding rule name or the load balancer (URL map) name.

- Without files, the certificate comes from polyctl's store (`polyctl cert ensure`) and is issued or renewed first when it has `--days` (default `cert.renew_days`, 30) or fewer left. Given files must cover `--domain` (exit code 2). A domain whose DNS account polyctl does not hold cannot be issued: exit code 1, pass the files instead.
- Certificates of that domain on the proxy are replaced; old ones are deleted unless `--keep-old`. A second run writes nothing. A certificate the new one does not fully cover (a wildcard-only certificate under an apex-only `--cert-file`, or one that also names another domain) is not replaced: it stays on the proxy beside the new one (SNI), reported `skipped` with the names it would lose.
- A regional load balancer with only an HTTP proxy is upgraded: an HTTPS proxy and a `:443` forwarding rule are created on the same IP as the `:80` rule (an ephemeral IP is first reserved as `<lb>-ip`; for an internal load balancer such as `INTERNAL_MANAGED` it is an internal `SHARED_LOADBALANCER_VIP` address in the `:80` rule's subnetwork, and an internal address of another purpose already holding the IP is exit code 1 before anything is written). `--new-ip` uses a new IP instead (DNS must change). The HTTPS proxy is named after the HTTP proxy, with `https-` after `naming.gcp_proxy_prefix` (`proxy-web-1` gives `proxy-https-web-1`), the rule after the `:80` rule (`fr-web-1` gives `fr-https-web-1`), whose labels are copied. A regional load balancer whose HTTPS proxy has no `:443` rule gets one the same way. Global load balancers are not upgraded (exit code 1).
- The certificate and proxy operations are always waited for (`--timeout` bounds each wait); `--no-wait` only affects the creation of a new `:443` rule. `--dry-run` checks the store without issuing anything, reads everything and reports what would be done.
- `<lb>` is looked up in the inventory and the URL maps of the selected accounts: several are a pick on a terminal and exit code 5 otherwise, none is exit code 4. On a terminal, without `<lb>`, the HTTP(S) load balancers are offered (a global one only with an HTTPS proxy), and without `--domain` the domains of the certificates on its HTTPS proxies and of the local store, or another domain, typed.

## Load balancers

Regional external Application and proxy Network Load Balancers (`EXTERNAL_MANAGED`). A load balancer is named after its forwarding rule's `polyctl-lb` label, else its URL map, else the rule's name.

### ensure

```sh
polyctl gcp compute load-balancer ensure web-1 --protocol http --dry-run
polyctl gcp compute load-balancer ensure web-1 --protocol https --ssl-certificate web-example-com-cert-20261117
polyctl gcp compute load-balancer ensure db-1 --protocol tcp --port 3306 --address lb-tcp-db-1-ip
```

Builds or completes a load balancer in front of an existing instance, in the instance's region and network. Missing components are created, existing ones reused; a component that differs in a way polyctl cannot change in place is exit code 1 with nothing written (delete it or use `--name`). Nothing is deleted or rolled back, so a re-run continues from a failed step.

Requirements, checked before anything is written (also in `--dry-run`):

- `--protocol https` needs `--ssl-certificate`, an existing regional certificate in the region (exit code 4 otherwise).
- The network needs an active proxy-only subnetwork in the region (purpose `REGIONAL_MANAGED_PROXY`); without one it is exit code 1 with an example `gcloud compute networks subnets create` command.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--protocol` | | `http`, `https` or `tcp` (required). |
| `--port` | 80 (http), 443 (https) | Frontend port; required for tcp. |
| `--backend-port` | 80 for http/https, `--port` for tcp | Port the instance serves on. |
| `--backend-protocol` | `http` | With https: `https` re-encrypts to the backend. |
| `--health-check-port` | backend port | TCP health check port. |
| `--health-check-name` | `check-{health-check-port}` | Shared by the load balancers of the region. |
| `--name` | `lb-{instance}` (tcp: `lb-tcp-{instance}`) | Load balancer name; other components follow it (`ig-`, `bs-`, `proxy-`, `fr-`). |
| `--address` | ephemeral IP | Regional static external address, reserved when missing (suggested `{lb-name}-ip`). When the forwarding rule already exists, the address is reserved with its IP, in the rule's network tier. |
| `--region` | | Not needed: the load balancer is in the region of the instance. A region that differs from it is noted and not used; `--help` does not list the flag. |
| `--health-timeout` | `3m` | Wait for a `HEALTHY` backend (http/https). Timing out is reported `skipped` with a checklist, exit code 0. |
| `--no-wait` / `--timeout` | wait, `10m` | `--no-wait` skips the health wait; `--timeout` bounds each operation. |
| `--zone` / `--region` | the instance's | `--zone` pins the instance (only one in that zone is used); a different `--region` is noted and the instance's region used. |

Components: the health check firewall rule and instance tag (as `firewall ensure --preset lb-health-check`; skipped with a reason when the account may not manage firewall rules), a TCP health check, the instance group `ig-{instance}` with a named port, the backend service, for http/https a URL map and HTTP or HTTPS proxy, for tcp a TCP proxy, and the forwarding rule. Prefixes are set by `naming.gcp_lb_prefix`, `gcp_instance_group_prefix`, `gcp_backend_service_prefix`, `gcp_proxy_prefix` and `gcp_forwarding_rule_prefix`. An instance already in an instance group keeps it, so several load balancers (http, https, tcp) can share one group. The load balancer address is printed on stderr.

Names and details of the components:

- The instance group gets the named port of the backend: `http:80` for HTTP(S) on port 80, else `port-{port}:{port}`; other named ports are kept. An instance may belong to only one instance group that a backend service uses.
- The backend service is `bs-{instance}` (tcp: `bs-tcp-{instance}`); one without the instance group gets it added. The proxy is `proxy-{instance}` (https: `proxy-https-{instance}`, tcp: `proxy-tcp-{instance}`), the forwarding rule `fr-{instance}` (https: `fr-https-`, tcp: `fr-tcp-`), labelled `polyctl-lb={lb-name}`.
- http and https share the URL map, the backend service and the instance group: run `ensure` twice for both ports.
- The proxy-only subnetwork must have the role `ACTIVE`.
- `--profile`, `--zone` and `--region` that disagree with where the inventory finds the instance are noted, and the instance's own values used.
- On a terminal, what is missing is asked: the instance, from the running instances of the selected accounts; the protocol (`http` preselected); the port of a tcp load balancer; for https the certificate, from the unexpired certificates of the instance's region, or "Create a new certificate..." (from polyctl's certificate store or files, its name proposed from `naming.gcp_ssl_certificate`), which is created as the first step of the plan.

### list, get, delete

- `list`: one row per forwarding rule with its project, protocol, IP, port, backend and health, for every enabled project. `--region` / `--global` narrow it. Health is `HEALTHY`, `1/2 HEALTHY`, `UNHEALTHY`, `no status yet` for a backend that just joined, or `-` when it cannot be read. No load balancer is exit code 0 with an empty list and a note.
- `get <name>` (load balancer or forwarding rule name) shows the whole chain with backend health: forwarding rules, target proxies, URL map, backend services, health checks and instance groups with their named ports and members. The inventory tells which account holds it (synced once when unknown), then everything is read live. Several matches (in several projects, regions or accounts, or a regional and a global load balancer of one name) are a pick on a terminal and exit code 5 otherwise; the error names `--project`, `--region` / `--global` or `--profile`, whichever differ.
- `delete <name>` deletes the forwarding rules, then the proxies, URL maps and backend services only they use, in that order, waiting for each operation (`--timeout`). A component something else still uses is kept and reported `skipped`. Instance groups, health checks, firewall rules and static addresses are never deleted: other load balancers may share them. An ephemeral IP goes with its forwarding rule. Asks for confirmation; `--dry-run` reports what would be deleted.

### Components

`backend-service`, `forwarding-rule`, `health-check` (`--region` / `--global`) and `instance-group` (`--zone`) each have `list`, `get` and `delete`, for troubleshooting and clean-up. They cover every enabled project; a name several projects or scopes hold is a pick on a terminal and exit code 5 otherwise (`--project`, `--region` / `--global` or `--zone` choose). A region or zone that cannot be read is a warning; when the others hold no component of that name, polyctl cannot tell where it is: exit code 1, not 4. A regional and a global object of one name are two such candidates, for `load-balancer get` / `delete` too: until this version the regional one was used without asking. `delete` asks for confirmation and waits for the operation (`--timeout`, default `10m`); a component still used by another is exit code 1 naming the user (a backend service by a URL map, a target proxy or a forwarding rule; a health check or an instance group by a backend service). An ephemeral IP goes with its forwarding rule, a static address stays reserved. A `list` without a match is exit code 0 with an empty list and a note.

## Cloud SQL

The Cloud SQL instances (MySQL, PostgreSQL, SQL Server) of the enabled projects and their backups, always read live: they are not in the inventory, and `--offline` is exit code 6.

```sh
polyctl gcp sql instance list
polyctl gcp sql instance get db-1
polyctl gcp sql instance list --project acme-prod -o json
```

- Only the configuration and the state are shown: never a password, a user of the database or a connection string.
- `instance list` shows the instances of every enabled project: `VERSION`, `STATE` (`STOPPED` for an instance its owner stopped), `PRIVATE_IP`, `DISK`, `GROWS` (how large the disk may grow by itself: `no limit`, which is the default of Cloud SQL, `to 500GB`, or `no`), `BACKUP` (the start of the daily backup window in UTC and how many automated backups are kept, `off`, or `enhanced`), `STORED` (the multi-region or region the backups are stored in; `default`: the one Cloud SQL picks; `vault`: the backup vault of enhanced backups), `PITR` (point-in-time recovery: the days of logs kept, or `off`), `HA` (a standby in a second zone), `PROTECTED` (deletion protection), `ON-DELETE` (what becomes of the backups when the instance is deleted: `keep` or `delete`, with `+final` when a final backup is taken), `PUBLIC_IP` and `TIER`. A project in which the Cloud SQL Admin API is not enabled holds no instance and is skipped with a note. A region that cannot be read is a warning; the rest is listed.
- `instance get <instance>` shows one instance as a list of fields: its place, version, edition, tier (with its vCPUs and memory), disk and addresses, whether it is a read replica and of which primary, and how it is protected:
  - `disk auto-resize`: whether the disk grows as it fills up, and to how many GB at most;
  - `automated backups`: on or off, and the 4-hour window the daily backup starts in (UTC);
  - `backups kept`: how many automated backups are kept; `backup location`: the multi-region or region they are stored in;
  - `point-in-time recovery`: on or off, and the days of logs kept: the instance can be restored to any moment within them;
  - `high availability`: a standby in a second zone, or one zone;
  - `deletion protection`: on or off;
  - `backups after deletion`: whether the backups are kept or deleted once the instance is deleted, and `final backup`: whether one is taken as the instance is deleted, and for how long it is kept;
  - `database flags`: the [flags of the database server](#sql-flag) that are set.
- **Enhanced backups** are taken by the Backup and DR Service, by a backup plan, and kept in a backup vault. polyctl shows that an instance has them, and neither reads nor changes them: `backup list` and `instance restore` have the backups Cloud SQL keeps itself, and say so in a note.
- JSON and YAML: `list` prints a list of `{"name", "profile", "project", "region", "zone", "secondary_zone", "database_version", "edition", "tier", "state", "stopped", "replica", "primary", "replicas", "private_ips", "public_ips", "high_availability", "disk_size_gb", "disk_type", "disk_auto_resize", "disk_auto_resize_limit_gb", "deletion_protection", "backup", "database_flags", "labels", "create_time"}`; `database_flags` is an object of names and values, `backup` is `{"enabled", "enhanced", "start_time", "retained_backups", "location", "point_in_time_recovery", "log_retention_days", "retained_after_delete", "final_backup", "final_backup_retention_days"}`. `state` is that of the API, `RUNNABLE` for a stopped instance too: `stopped` tells. `disk_auto_resize_limit_gb` is `0` without a limit. `get` prints one such object.
- **Finding an instance.** `<instance>` is the name. polyctl finds it in every enabled project of every selected account; `--project` pins the project. One name in several projects is a pick on a terminal and exit code 5 otherwise; none is exit code 4 (0 for `instance get` and `backup list`), naming where it was searched. Without `<instance>` a terminal lists the instances. A command that a message names to run next carries `--project <id>` when this one had it, or when the name is in several projects; the lists a terminal shows after the instance is chosen then name it as `db-1 in project acme-prod`.
- **The project requests are counted against.** The Cloud SQL Admin API counts every request against a project. With the login of a person (`oauth`, or `adc` of a user account) polyctl names the project the request is about, which takes the role Service Usage Consumer (`serviceusage.services.use`) there; Owner and Editor hold it. A service account's requests are counted against the project of the service account, which needs the API enabled as well: with it off there, polyctl cannot tell what any project holds, and the commands fail with exit code 3 instead of skipping projects.
- IAM: `cloudsql.instances.list`, `cloudsql.instances.get`, `cloudsql.databases.list` and `cloudsql.backupRuns.list`, all in `roles/cloudsql.viewer`; `cloudsql.instances.update` (`instance update`, `resize`, `stop`, `start`, `flag set`, `flag remove`), `cloudsql.databases.create`, `cloudsql.instances.getDiskShrinkConfig` and `cloudsql.instances.performDiskShrink` (`disk get`, `disk shrink`) and `cloudsql.backupRuns.create` (`backup create`), in `roles/cloudsql.editor`; `cloudsql.databases.delete`, `cloudsql.backupRuns.delete` (`backup delete`), `cloudsql.users.list`, `cloudsql.users.create` and `cloudsql.users.update` (`user create`, `user set-password`), `cloudsql.instances.restoreBackup`, `cloudsql.instances.clone`, `cloudsql.instances.create` (`instance create`, `instance restore`) and `cloudsql.instances.delete` (`instance delete`), in `roles/cloudsql.admin`.

### sql instance create

```sh
polyctl gcp sql instance create db-3 --database-version MYSQL_8_4 --tier 4H16G --region us-central1 --disk-size 50 --disk-auto-resize-limit 200 --network prod --root-password-file root.pw --yes
polyctl gcp sql instance create db-4 --database-version POSTGRES_17 --tier 8H32G --region us-central1 --high-availability --database-flag max_connections=500
polyctl gcp sql instance create db-5 --database-version POSTGRES_17 --edition enterprise-plus --tier 8H64G --zone us-central1-b --root-password-file postgres.pw --dry-run
```

- `instance create <name>` creates an instance in the project of `--project`, or in the only enabled one; with several, a terminal asks and scripts get exit code 5. A name that exists in the project is exit code 2, and is never overwritten. The instance is billed until it is deleted.
- **Version, size and place** (required in scripts; a terminal lists them):
  - `--database-version`: the name the API has for it (`MYSQL_8_4`, `MYSQL_8_0_40`, `POSTGRES_17`, `SQLSERVER_2022_STANDARD`), or the way people write it (`mysql-8.4`, `postgres-17`);
  - `--tier`: a size, `4H16G` for 4 vCPUs and 16GB, or the exact name of a tier (`db-custom-4-16384`). The Enterprise edition takes 1 vCPU or an even number up to 96, with 0.9 to 6.5GB of memory for each and 3.75GB or more; Enterprise Plus has fixed sizes with 8GB for each vCPU (`2H16G` to `128H864G`, the tiers `db-perf-optimized-N-<vCPUs>`). [`sql instance resize`](#sql-instance-resize) changes it later. The N4, C4, C4A and C4D tiers are named exactly (C4D ones are created without the data cache, which they do not support). A name that is not that of a tier is exit code 2, as [`sql instance resize`](#sql-instance-resize) has it;
  - `--edition enterprise|enterprise-plus`: the one of the tier when that is named exactly, else `enterprise`. It is always sent: left out, Cloud SQL would take Enterprise Plus for the newer versions;
  - `--region`, or `--zone` for one zone of it;
  - `--high-availability`: a standby in a second zone, at twice the price. It needs the automated backups and point-in-time recovery.
- **The disk**: `--disk-size <GB>` (10 unless set, up to 65536) and `--disk-type ssd|hdd|hyperdisk-balanced`. The tier decides which types there are: `hyperdisk-balanced` and no other for N4, C4, C4A and C4D, `ssd` for the Enterprise Plus tiers `db-perf-optimized-N-<vCPUs>`, `ssd` or `hdd` for the rest. The disk grows as it fills up and never gets smaller by itself: `--disk-auto-resize-limit <GB>` sets how far, `--disk-auto-resize=false` keeps its size. Unless you say it, the limit is 1000GB, or twice the size of a disk of more than 500GB; Cloud SQL itself would set none, which is `0`. A terminal asks for it. At its limit the disk is full: `sql instance update` raises it.
- **The network**: a private address in the VPC network `--network` (else `defaults.gcp.network`, else `default`; `projects/<id>/global/networks/<name>` for a Shared VPC) and no public one. `--public-ip` gives it a public address, with a private one only when `--network` is there too. A public address alone lets nobody in but the Cloud SQL Auth Proxy and the connectors: polyctl does not set authorized networks.
- **Private services access.** Private addresses come from a peering of the network with Google (`servicenetworking-googleapis-com`), which is set up once for each network. Without it Cloud SQL refuses the instance, so the command looks first: exit code 1, with the three `gcloud` commands that set it up. A network it cannot read (one of another project, for example) is left to Cloud SQL.
- **How it is protected**: the flags of [`sql instance update`](#sql-instance-update), with daily backups, point-in-time recovery and deletion protection on unless a flag switches them off. What becomes of the backups after a deletion is off until `--keep-backups-on-delete` or `--final-backup` says otherwise.
- `--database-flag <name>=<value>` sets a flag of the database server, once for each flag; one that takes no value is given by its name alone. Names and values are checked as by [`sql flag set`](#sql-flag), which changes them later; a value that holds memory is held against the memory of the tier, as there. A text or a decimal number that Cloud SQL lists nothing of is held against nothing, as there: a note names those flags before the question, and the row has them in `"flags_unchecked"` in JSON.
- **The password of the built-in user** (`root`, `postgres`, `sqlserver`) comes from `--root-password-file <path>`, `--root-password-stdin` or `--root-password-env <VAR>`, one line, and is never printed. MySQL and SQL Server need one: a terminal asks for it, hidden, and in scripts one of the flags is required (without a password Cloud SQL would let `root` of MySQL in with none). `postgres` cannot log in before it has one: without a flag the command says how [`sql user set-password`](#sql-user) sets it.
- The command shows the whole instance, asks for confirmation (`--yes` in scripts; `--dry-run` prints `would_create`) and waits until it is there (`--timeout`, default `1h`; `--no-wait`). It then prints the state and the private address, and the commands that create a database and a user.

### sql instance update

```sh
polyctl gcp sql instance update db-1 --backup --backup-start-time 18:00 --retained-backups 14
polyctl gcp sql instance update db-1 --point-in-time-recovery --log-retention-days 7 --yes
polyctl gcp sql instance update db-1 --deletion-protection --yes
polyctl gcp sql instance update db-1 --disk-auto-resize-limit 500 --yes
polyctl gcp sql instance update db-1 --keep-backups-on-delete --final-backup --final-backup-retention-days 90 --yes
polyctl gcp sql instance update db-1 --point-in-time-recovery=false --dry-run
```

- `instance update <instance>` changes how an instance is protected and how large its disk may grow, and only what the flags name:
  - `--disk-auto-resize` / `=false`: whether the disk grows as it fills up;
  - `--disk-auto-resize-limit <GB>`: the size it grows to at most, no less than the size it has; `0` takes the limit off, which is the default of Cloud SQL;
  - `--backup` / `--backup=false`: the daily automated backup;
  - `--backup-start-time <HH:MM>`: the start, in UTC, of the 4-hour window the backup begins in;
  - `--retained-backups <n>`: how many automated backups are kept, 1 to 365;
  - `--point-in-time-recovery` / `=false`: recovery to any moment of the logs kept;
  - `--log-retention-days <n>`: the days of logs kept, 1 to 7 (1 to 35 on the Enterprise Plus edition);
  - `--keep-backups-on-delete` / `=false`: once the instance is deleted, its backups stay. On-demand backups then stay until you delete them; Cloud SQL deletes the automated ones over time, as the instance would have;
  - `--final-backup` / `=false`: a last backup is taken when the instance is deleted, and `--final-backup-retention-days <n>` keeps it for that many days, 1 to 365 (30 unless set);
  - `--deletion-protection` / `=false`: Cloud SQL refuses to delete the instance.
- **The disk.** Growing a disk needs no restart, and it never gets smaller by itself ([`sql disk shrink`](#sql-disk) does that). At its limit it grows no further: an instance whose disk is full can stop taking connections.
- A read replica has the disk settings of its primary, and only a primary has settings about its deletion: those flags are exit code 2 for a replica and name the primary. For an instance with enhanced backups its backup plan says what is kept after a deletion.
- **A restart.** Cloud SQL restarts the instance when point-in-time recovery, the backups kept after a deletion (`--keep-backups-on-delete`) or the final backup (`--final-backup`) are switched on or off, and when the automated backups are switched off: the connections to the database are closed and must be opened again. Switching point-in-time recovery off also deletes the logs kept so far: until it is on again, and for every moment before that, the instance can be restored from its backups only. The command says so on stderr (`warning: this restarts Cloud SQL instance ...`), in a dry run too, and the question it asks then begins with `Restart`.
- **What belongs together.** Point-in-time recovery needs the automated backups: `--backup=false` switches it off too, with a note, and `--point-in-time-recovery` on an instance without backups needs `--backup`. It needs at least as many backups kept as days of logs (more backups than days on Enterprise Plus). `--backup-start-time` and `--retained-backups` set the automated backups, `--log-retention-days` point-in-time recovery, `--disk-auto-resize-limit` the growth of the disk and `--final-backup-retention-days` the final backup: on an instance that has that off they need the flag that switches it on. Each of these is exit code 2 and names the flag to add.
- The command shows what changes (`<setting> <old> -> <new>`) and asks for confirmation; scripts pass `--yes` (exit code 2 without it). `--dry-run` prints the same rows as `would_update` and asks and writes nothing. A setting that is as asked already is `unchanged`; when nothing differs nothing is asked or sent.
- The changes are sent as one request and the command waits until Cloud SQL has applied it (`--timeout`, default `30m`; `--no-wait` returns once it is requested). An operation that fails is exit code 1 with the reason Cloud SQL gives.
- On a terminal, without a flag, the settings are listed with their current values; the one chosen is then switched or typed in.

### sql instance resize

```sh
polyctl gcp sql instance resize db-1 4H16G --dry-run   # the size it has and the one it gets
polyctl gcp sql instance resize db-1 4H16G
polyctl gcp sql instance resize db-2 db-perf-optimized-N-8 --yes
polyctl gcp sql instance resize db-1 4H16G --yes --no-wait
```

- `instance resize <instance> <size>` changes the vCPUs and the memory of an instance. The data, the addresses, the disk and the other settings stay. The report has one row, `sql-instance/<name>/tier`, with both sizes: `db-custom-2-8192 (2 vCPUs, 8GB) -> db-custom-4-16384 (4 vCPUs, 16GB); restarts the instance`. In JSON and YAML its `attrs` say the same to a script, in a dry run too: `{"from": "db-custom-2-8192", "to": "db-custom-4-16384", "restart": "true", "downtime": "several minutes"}` (`restart` is `false` for a stopped instance, which then has no `downtime` and has `"stopped": "true"`: it stays stopped, and a note says so). A move to a C4D tier, which has no data cache, turns the cache off: a note says so, and the row has `"data_cache_off": "true"`. The command that goes back to the size of before does not turn it on again, which the note says too: gcloud or the console does. An instance with read replicas has two more: `"replicas": "db-1-replica"` (their names, with commas between them) and `"replicas_restart"`, which is `possible` when some of them may restart too and `false` otherwise; `"replicas_may_restart"` then names those, and `"replicas_own_memory"` the ones that keep their default of `max_connections` because they have the most memory themselves. The size it has already is `unchanged`, with its tier as `from` and as `to`, and nothing is asked; its row has `"stopped": "true"` on a stopped instance too.
- **A restart.** Cloud SQL restarts the instance: the connections to the database are closed and must be opened again. The command says so before it asks, in a dry run too, and for how long the database is away as Google documents it:
  - MySQL: several minutes;
  - PostgreSQL and SQL Server: less than a minute;
  - a primary of the Enterprise Plus edition with PostgreSQL, or with MySQL and point-in-time recovery on: less than a second as a rule, longer when it is made smaller twice within three hours. When a flag keeps Google from doing it that fast (`sync_binlog=0`, or a `max_wal_senders` that leaves no replication slot free), the command names the longer time.
- **The size.** `<size>` is `4H16G` for 4 vCPUs and 16GB, or the exact name of a tier. A tier copied whole from a report or a message, with its size in brackets, `'db-custom-4-16384 (4 vCPUs, 16GB)'`, is that tier, here and for `--tier` of `sql instance create`; brackets that say another size than the tier has are exit code 2. A size keeps the kind of machine the instance has: `db-custom-<vCPUs>-<MB>`, the N4 machines, or a family of Enterprise Plus. When that family has no such size, another one with the same type of disk is taken. An instance with a shared vCPU (`db-f1-micro`, `db-g1-small`) gets a `db-custom` tier from a size such as `1H3.75G`, with vCPUs of its own; the name of one of the two shared tiers is a size too, and takes an instance of Enterprise to a shared vCPU, or back to it. The sizes a terminal lists are a choice of usual ones, not all there are: a script holds a size against the instance and its database flags with `--dry-run -o json`, which changes nothing. A size there is not is exit code 2 and says which there are ([`sql instance create`](#sql-instance-create) has the rules); for a custom tier the message names the nearest size with that many vCPUs, `6H5.5G` for `6H5G`, and says so when that is the size the instance has already. For a number of vCPUs no tier has, it names the sizes with the numbers next to it: `2H12G and 4H12G` for `3H12G`. A custom tier written by its name gets the same, as names: `db-custom-2-12288 and db-custom-4-12288` for `db-custom-3-12288`. A memory is not rounded to one there is: `4H15.24999G` is none, and the message names `4H15.25G`; nor is one beside the size the instance has, `4H15.0001G` on an instance of `4H15G`, read as that size and reported `unchanged`. So is a name that is not that of a tier: a custom one that is not written `db-custom-<vCPUs>-<MB>` (`db-custom-04-16384` is none), or one of a fixed size that Cloud SQL does not list (when its list cannot be read, Cloud SQL says so as the change is made). On a terminal, without `<size>`, the sizes are listed, starting at the next one up from the size it has.
- The instance keeps its edition and the type of its disk: a tier of the other edition, or one for another type of disk, is exit code 2. Cloud SQL can move the data to another type of disk with a change of the tier; this command does not do that.
- **What goes with the memory.** Unless you set them, Cloud SQL works out flags of the database server such as `max_connections` and `innodb_buffer_pool_size` from the memory. The command names the ones that are not set, before it asks: the database may have another value of them with the new size, which Cloud SQL does not tell and a SQL client shows, so that an application that counts on a number of connections is checked against it. They are the flags whose default Google documents by the memory: `max_connections`, `innodb_buffer_pool_size` and, from MySQL 8.0 on, `performance_schema` with MySQL; `max_connections`, `shared_buffers`, `effective_cache_size` and `max_wal_size` with PostgreSQL. The report has their names in `"flags_default_by_memory"`, with commas between them; a new size with the same memory has none. Every flag set by hand keeps its value. Of them, the command names the ones that hold memory or go by it, a buffer, a cache, a work memory or `max_connections`, as their values may not suit the new size; [`sql flag set`](#sql-flag) changes them. The report has the names of these in `"flags_kept"`, with commas between them, and not those of the other flags set by hand, a `sql_mode` or a timeout, which no size is held against. Cloud SQL allows `innodb_buffer_pool_size` of MySQL, and `shared_buffers`, `effective_cache_size` and `wal_buffers` of PostgreSQL, a share of the memory only (see [what a value asks of the memory](#sql-flag)). One of them that asks for as much memory as the instance would get, or more, 5GB on the way to 4GB or to 5GB, is exit code 2, before anything is asked and in a dry run too: the flag is changed or removed first, and the message has both commands, with what Google documents for the flag with the new memory. The flag is changed while the instance has the memory of now: where Google documents a higher least for that, the message has it too (`with the 15GB it has now, 1.5GB or more`), and says so when every value for the new memory is below it, which the change of the flag then warns about. For `innodb_buffer_pool_size`, whose share Google gives as about, the warning begins further down than that least, and the message names an amount below which it does: `about 1.5GB or more: the change of the flag warns about a value below 1.27GB`. A flag that takes a restart is changed with a restart of its own on an instance that runs, before the one of the new size: the message says so. Several such flags are named at once, and with them the flags that the new size is still warned about once they are changed. So is an `innodb_buffer_pool_size` on the way to less than 3.75GB, which Cloud SQL does not take the flag with. One that is outside the share Google documents for the new memory is warned of before the question, with the amount it may have, since Cloud SQL may refuse the new size: above it, the report has its name in `"flags_over_memory"`; below it, after a move to more memory, in `"flags_under_memory"`. Another flag that asks for the whole memory the instance gets or more, a `tmp_table_size` or a `work_mem`, is warned of too, and is in `"flags_over_memory"`. The report has the value of every flag in `"flags_kept"`, one that fits the new memory too, in `"flags_values"`, each as `name:number` with commas between. For the flags in the two lists of those outside the memory, it has what a script needs to put them right before the change, the same way: the last value that is not warned of with the memory the instance gets in `"flags_memory_warned_above"`, the first one in `"flags_memory_warned_below"`. All are numbers of the unit of the flag as [`sql flag list`](#sql-flag) has them. The size the instance has already is held against its flags the same way: an `unchanged` report has the warnings and these fields, `"flags_kept"` among them. On a terminal, the list of sizes marks the ones a flag rules out (`needs a flag changed`) and the ones that come with such a warning (`warns about a flag`), and notes above it name the flags; a size that is ruled out, chosen all the same, says what to do first, and the list comes again. With PostgreSQL a new amount of memory of the primary can restart its read replicas too: where `max_connections` is not set, Google documents that its default goes by the most memory among a replica and its primaries, and a replica takes a new one over when that changes. The command names the replicas that may restart for it, and those that do not because they have the most memory themselves, before the change and after it, and no `max_connections` of their own. A read replica of PostgreSQL does not have its `max_connections` from its own memory: it has the value of its primary when its own is lower or not set, and where neither has one, Google documents that the default goes by the most memory among a replica and its primaries. A new amount of memory of such a replica says which of the two holds, and the report has the one that does: `"flags_from_primary": "max_connections=600"` with the value of the primary, or `"flags_by_most_memory": "max_connections"` for the default, which is from no one instance. Both come with the name of the primary in `"primary"`. A value of its own that is lower stays as it is set, and is not the one the replica has: the note of the flags that keep their values has it as the lists do, `max_connections=400 (its primary has 500)`, and a second one says that the replica has the 500, before the change and after it. That is said for a new size with the same memory too, and for the size the replica has already, whose `unchanged` row has `"flags_from_primary"` beside the 400 in `"flags_values"`. A value of its own that is not lower stays the one the replica has. While the primary has its default, which Cloud SQL does not tell, the replica has that default when it is higher than its own value: the command says so, with the `SHOW` that reads what the replica has, and the report has the flag in `"flags_primary_default"`, with `"primary"`.
- **Read replicas** have sizes of their own. Before it asks, and in a dry run, the command names each one of a primary, with the command that gives it the same size. That is a change of its own, with a restart of its own: the new size of the primary does not change a replica, and the note says so (`to change that one too, in a restart of its own`). It reads the replica for that: one that has the size already is said to have it, one whose own flags rule the size out is named with those flags, which are changed or removed first, one that gets the size with a warning about flags of its own is named with those, and for one that cannot get the size, a replica of another edition for one, the note says why and names no command. The report has the same, as names with commas between them: `"replicas_same_size"` for the replicas that have the size already, `"replicas_blocked"` for those that cannot get it as they are, and `"replicas_unread"` for those that could not be read. `"replicas_blocked_by"` says what is in the way of each blocked one, as `<replica>:<what>`: `db-1-replica:shared_buffers+effective_cache_size` for flags of its own, with `+` between them, or `db-1-replica:tier` when there is no such tier for it. `"replicas_warned"` has the flags that the command of a replica warns about, written the same way: `db-1-replica:shared_buffers+work_mem`. A replica with flags of both kinds is named with both at once, and is in `"replicas_blocked_by"` and in `"replicas_warned"`: the warning comes once the flags in the way are changed. A replica in none of the first three can be given the size with the command of its note.
- **Going back.** After the change the command prints the one that gives the instance the size it had, which restarts it once more. In the report that size is `from`.
- It asks for confirmation (`--yes` in scripts) and waits until Cloud SQL has applied the change (`--timeout`, default `30m`; `--no-wait` returns once it is requested, and [`sql operation list`](#sql-operation) shows how it goes). Cloud SQL can refuse the change of a stopped instance: the command then names `sql instance start`.
- **What was shown holds.** Right before the change is sent, the instance is read again. When it was stopped or started since it was shown, or got another size, or another value of a flag that goes with the memory or has its default by it, nothing is changed (exit code 1), and the message has the size or the value there is by then. So it is when it got other read replicas, when settings changed by which Google gives another time for the restart (the recovery to a point in time, a flag such as `sync_binlog`), and, for a move to a C4D tier, when its data cache was turned on or off: what the command said before the question, it said of the instance as it was. Run again, it says it of the instance as it is. What a new amount of memory of a read replica of PostgreSQL says about `max_connections`, it says of the value its primary had: the primary is read again too, and when it has another value by then, the replica keeps its size (exit code 1), and the message names the primary and the value it has by then. Where the default goes by the memory of the two, the command names the memory the primary has (`"primary_tier"` in the report), and a primary that got another size by then leaves the replica as it is the same way. What a new size of a primary says of its read replicas, it says of the sizes and the flags they had: each one is read again, and one that got another size, or another value of a flag that goes with the memory, leaves the primary as it is (exit code 1), with the name of the replica and what it has by then.

### sql instance stop, start

```sh
polyctl gcp sql instance stop db-1
polyctl gcp sql instance start db-1 --yes
```

- `instance stop <instance>` stops an instance (its activation policy becomes `NEVER`): the connections are closed and nothing can connect until `instance start` (`ALWAYS`). The data, the addresses, the settings and the backups stay. Google Cloud goes on charging for the disk, the backups and the addresses, not for the CPUs and the memory.
- An instance that is in that state already is `unchanged`, and nothing is asked. A read replica cannot be stopped (exit code 1).
- The API calls a stopped instance `RUNNABLE`: `instance list` and `get` show `STOPPED`, and the JSON has `stopped`.
- Google says that most settings can be changed only while an instance runs. For one that is stopped now and deleted later, set what is kept of its backups first: `sql instance update <instance> --keep-backups-on-delete`; `stop` says so when they would go with the instance.
- Both ask for confirmation (`--yes` in scripts) and wait until Cloud SQL has applied the change (`--timeout`, default `30m`; `--no-wait`).

### sql instance restore

A restore drill: a backup, or the instance as it was at one moment, becomes a new instance, which is deleted when the drill is done.

```sh
polyctl gcp sql instance restore db-1 --backup latest --yes
polyctl gcp sql instance restore db-1 db-1-drill --backup 1767290700000
polyctl gcp sql instance restore db-1 --point-in-time 2026-01-02T03:04:05Z
polyctl gcp sql instance restore db-0 --backup latest --deleted
polyctl gcp sql instance delete db-1-drill
```

- `instance restore <instance> [<new-instance>]` always makes a new instance. The instance the data comes from is not touched, and no instance is ever overwritten: a `<new-instance>` that exists in the project, the source included, is exit code 2 before anything is sent. The name is looked up again right before the request, after the question.
- **What to restore.** `--backup <id>` takes a backup of [`backup list`](#backups); `--backup latest` the newest `SUCCESSFUL` one, for a drill that runs on a schedule. `--point-in-time <time>` takes a moment within the logs kept, as RFC 3339 (`2026-01-02T03:04:05Z`, or with an offset such as `+09:00`); the instance needs point-in-time recovery (exit code 2 without it). A backup that did not succeed is exit code 1, one that does not exist exit code 4. One of the two flags is required in scripts; a terminal lists the successful backups, newest first, and offers a moment when the instance can recover to one.
- **A deleted instance** comes back from a [backup it left](#backups), under any free name, its old one included: `instance restore db-0 db-0 --backup latest`. Its logs went with it, so that `--point-in-time` is exit code 2. When the name has an instance again, `--deleted` means the deleted one.
- **The new instance** gets the settings of the instance (tier, region, network), a private address of its own, and the databases and users. Made from a backup, it has neither the database flags of the instance nor its backup settings: Cloud SQL sets both to its defaults, and the command prints the `sql flag set` that sets the flags on it. Made from a moment it is a clone, which has the flags. Without `<new-instance>` it is named `<instance>-restore-<yyyymmdd>-<hhmm>` (UTC). It is billed like the instance until it is deleted.
- The command says what it makes and from what, asks for confirmation (`--yes` in scripts), and waits until the instance is there (`--timeout`, default `1h`; `--no-wait` returns once the restore is requested). It then prints the state and the private address of the new instance, and the command that deletes it. `--dry-run` prints the row as `would_create` and creates nothing.
- A backup is restored with `instances.restoreBackup` into a new instance (the backup by its name in the project and empty instance settings); a moment with `instances.clone`.

### sql instance delete

- `instance delete <instance>` deletes an instance with its data: the instance of a restore drill, once it is done. It refuses an instance with deletion protection (exit code 1, naming `sql instance update <instance> --deletion-protection=false`; the instance of a drill may have the protection of its source) and one that has read replicas.
- It shows the instance (version, tier, disk, state, private address, creation time) and what becomes of its backups: kept or deleted with it, and whether a final backup is taken, with a warning when nothing of its data is left. Enhanced backups stay in their vault for as long as the backup plan keeps them. When they would go with the instance, it names the command that keeps them. Then it asks for confirmation (`--yes` in scripts; `--dry-run` prints `would_delete`). It reads the instance again before it deletes it: when the name is another instance's by then, or its backups would not be kept as shown, nothing is deleted (exit code 1). Afterwards it says how the [backups that are left](#backups) are listed. On a terminal, without `<instance>`, the instances without deletion protection are offered.
- The command waits until the instance is gone (`--timeout`, default `1h`; `--no-wait`).

### sql database

```sh
polyctl gcp sql database list db-1
polyctl gcp sql database create db-1 shop --charset utf8mb4 --collation utf8mb4_0900_ai_ci --yes
polyctl gcp sql database delete db-1 shop_old shop_test --yes
```

- `database list <instance>` shows the databases of an instance: `NAME`, `CHARSET`, `COLLATION` and `SYSTEM`, which marks the databases of the server itself (`mysql`, `sys`, `postgres`, `template0`, ...); they come last. The API does not say how large a database is. JSON and YAML: a list of `{"name", "instance", "profile", "project", "charset", "collation", "system"}`.
- `database create <instance> <database>` creates an empty database. Without `--charset` and `--collation` it gets the defaults of Cloud SQL for the version (MySQL 8.0 and later: `utf8mb4` and `utf8mb4_0900_ai_ci`; MySQL 5.7: `utf8` and `utf8_general_ci`; PostgreSQL: `UTF8` and `en_US.UTF8`). Cloud SQL takes no others for PostgreSQL than its defaults: exit code 2, and `CREATE DATABASE` in a SQL client does it. A name the instance has already is exit code 2.
- `database delete <instance> <database>...` deletes one or more databases with their data, one after the other; the instance and its other databases stay. A database of the server is refused (exit code 2), and one that does not exist is exit code 4: in both cases none of them is deleted. The command names the newest successful backup of the instance first, or warns that there is none: a deleted database comes back only by a restore of the whole instance into a new one. On a terminal, without `<database>`, you tick the databases in a list.
- `create` and `delete` ask for confirmation (`--yes` in scripts, `--dry-run` for the report alone) and wait until Cloud SQL is done. When one of several databases cannot be deleted, the others still are: the report has a row for each, and the exit code is 1.
- Deleting databases does not make the disk of the instance smaller: [`sql disk shrink`](#sql-disk) does.
- The instance has to run: a stopped one is exit code 1 with the command that starts it.

### sql user

```sh
polyctl gcp sql user create db-1 app
polyctl gcp sql user create db-1 app --host '10.0.0.%' --password-file app.pw --yes
printf '%s\n' "$PW" | polyctl gcp sql user set-password db-1 app --password-stdin --yes
polyctl gcp sql user set-password db-2 postgres
```

- **The password** comes from a file with one line (`--password-file <path>`), from stdin (`--password-stdin`) or from an environment variable (`--password-env <VAR>`), or is typed twice on a terminal, hidden. It is never an argument, never printed and never in a report. The end of its line is left out; a password that starts or ends with a space is exit code 2. Rules of the instance for passwords are checked by Cloud SQL.
- `user create <instance> <user>` creates a user of the database server. One that exists is refused (exit code 2) and keeps its password. Cloud SQL lets the new user do nearly everything on the instance: it has the role `cloudsqlsuperuser`, on MySQL 5.7 the privileges of `root`. `GRANT` and `REVOKE` in a SQL client change that.
- `user set-password <instance> <user>` gives a user a new password. New connections need it at once; open ones stay. A user that does not exist is exit code 4, and none is created. A user that logs in with an IAM account has no password (exit code 1).
- **MySQL** has a user for each host it may connect from: `--host` takes an address, a pattern such as `10.0.0.%`, or `%` for anywhere, which `create` takes when it is left out. `set-password` takes the only host the user has; for several it is a pick on a terminal and exit code 5 otherwise. PostgreSQL and SQL Server take no `--host`.
- Both ask for confirmation (`--yes` in scripts). `--dry-run` prints the row as `would_create` or `would_update` and needs no password. polyctl does not list the users of an instance: on a terminal the name is typed.
- The instance has to run: a stopped one is exit code 1 with the command that starts it.

### sql flag

The database flags of an instance are the settings of its MySQL, PostgreSQL or SQL Server: how many connections it takes, when it closes one that is idle, what it logs. They hold for every program that connects, unless the program sets its own for its connection.

```sh
polyctl gcp sql flag list db-1                          # what is set
polyctl gcp sql flag list db-1 timeout                  # every flag with "timeout" in the name
polyctl gcp sql flag set db-1 max_connections=500 wait_timeout=10m interactive_timeout=10m
polyctl gcp sql flag set db-2 idle_in_transaction_session_timeout=5m --dry-run
polyctl gcp sql flag remove db-1 wait_timeout interactive_timeout
```

- `flag list <instance>` lists the flags that are set. With `<text>` it lists every flag of the version of the instance whose name contains the text, set or not; with `--all` every one (300 to 400 for MySQL and PostgreSQL); `<text>` with `--all` lists what `<text>` alone does. The flag whose whole name is the `<text>` comes first, before those that have it in their names. Nothing found is exit code 0.
  - `VALUE`: what the flag is set to, a time or a size with its unit (`28800s (8h)`, `5368709120B (5GB)`), or `default` for one that is not set. What is in the brackets can be typed as the value and is then the same number, `344064 x 8KB (2.625GB)` and `192000 x 8KB (1500MB)`; a size that is no such short number says `about`: `123457 x 8KB (about 964.5MB)`. A text that is empty, or that reads `default` itself, is in quotes (`''`, `'default'`), here and in the reports of `flag set` and `flag remove`, so that it is told from a flag that is not set. So is a text that a shell would not take as it is, one with spaces, quotes, a `$` or the like in it: it is written as a shell takes it between single quotes, `' %m $zone '`, and `'""'` for one that is two quotes, which is not the empty one. Copied into an argument as it is shown, `log_line_prefix=' %m $zone '`, it is that text again. JSON and YAML have the value itself. A flag that takes a text takes it as it is written, with the spaces at its ends, in an argument and typed at a question on a terminal alike; a secret typed there is taken without them, as it is shown nowhere. Cloud SQL does not say what a default is. A SQL client shows the value in effect: `SHOW GLOBAL VARIABLES LIKE 'max_connections'` with MySQL, `SHOW max_connections` with PostgreSQL, `SELECT name, value_in_use FROM sys.configurations` with SQL Server. A list with one such flag ends with the statement for it; with several, with the one that shows them all (`SHOW GLOBAL VARIABLES LIKE '%timeout%'`, `SELECT name, setting, unit FROM pg_settings WHERE name LIKE '%timeout%'`).
  - `RESTART`: whether a change restarts the instance. A stopped instance restarts for none, and has the change from its next start: a flag that restarts an instance that runs has `not now` there, a note says so, and in JSON each flag then has `"stopped": true` beside its `"requires_restart"`. The lists of flags to choose from on a terminal mark the ones that restart the instance, and none on a stopped one.
  - `TAKES`: what it can be set to: `1 to 100000`, `on or off`, `one of FILE, TABLE, NONE`. A least of `-1`, which as a rule stands for no limit or for off, is a value of its own and no number of the unit: `-1, or 0 to 2147483647ms`. A flag that Cloud SQL allows a share of the memory has what that is on this instance too, first what Cloud SQL refuses and then what Google documents: `16 to 1073741823 x 8KB; less than the 15GB of memory here; Google documents 1.5GB to 9GB for it`. A share without a least, that of `wal_buffers`, reads `Google documents up to 768MB for it`. Both ends can be typed as the value, so that they are whole MB where a tenth of a GB is no whole number of the unit: `384MB to 2304MB` with 3.75GB of memory. A value outside them is the one that is warned about. A flag that holds memory without a share of it, a `work_mem` or a `sort_buffer_size`, ends with from where on it is warned of: `64 to 2147483647KB; the 15GB of memory here or more is warned of`. A flag that takes a decimal number has `a number (Cloud SQL lists no range)`: Google lists the least and the most of whole numbers only. A flag that takes a text which Google lists no values of has `a text (Cloud SQL lists no values)`. Those two kinds are held against nothing before a change: whether the server takes the value shows when the change is made, so that a preview which passes says nothing about it. `optimizer_switch=no_such_option=on` is such a value. The command says so in a note before it asks, with the names of the flags, and the rows of those flags have `"unchecked": "true"` in JSON. On a read replica of PostgreSQL, a flag that its primary has set ends with the lowest value the replica takes: `; 500 or more on this read replica`. One that the primary has its default of ends with `; the default of its primary or more on this read replica`. One of the three `max_parallel_...` flags, which the replica takes no value of before its primary has one, ends with `; on this read replica once its primary has a value`, whether the replica has a value of it or not, and a note names the command that sets it there. A long list of values is cut short (`...`) among other flags; it is whole for a flag that is listed alone or whose whole name is the `<text>`, and in JSON and YAML.
  - JSON and YAML: a list of `{"name", "instance", "profile", "project", "value", "type", "unit", "minimum", "maximum", "allowed_values", "requires_restart"}`; `value` is `null` for a flag that is not set. The whole numbers are what `TAKES` has: a value that stands apart from the range there, the `-1` before a range of amounts or one Cloud SQL lists by itself (`0, or 10 to 32767`), is in `"other_values"`, and `"minimum"` is where the range starts (`"other_values": [-1], "minimum": 0` for `wal_buffers`). Such a value is no amount: the memory does not bound it, and the row of a change to it has none of the `memory_...` fields below. A flag that Cloud SQL allows a share of the memory has what `TAKES` says about this instance: `"memory_minimum"` (`0` for a share without a least) and `"memory_maximum"`, as numbers of the `unit`, which are the first and the last value that is not warned about, with `"memory_about": true` when Google gives them as about (a value is then warned about three points of the memory further out: `"memory_warned_below"` and `"memory_warned_above"` are the first and the last value that is not warned about then), and `"memory_below"`, the whole memory as a number of the `unit`, which a value has to be less than (an amount that is more than the flag takes at all bounds nothing, and is in neither the table nor the JSON: with 64GB of memory the 5% of `wal_buffers` are more than its 262143 blocks); or `"memory_too_small": true` for a flag Cloud SQL does not take with the memory there is. Such a flag has the memory an instance needs for it in `"instance_memory_minimum_mb"`, in MB as the name of a tier has them (`3840` for `innodb_buffer_pool_size`, the 3.75GB of `db-custom-1-3840`), on an instance that has enough of it too. A flag that holds memory without a share of it, a `work_mem` or a `sort_buffer_size`, is warned of from the whole memory on, and has `"memory_warned_above"` alone: the last value that is less than that. A flag a read replica of PostgreSQL gets from its primary has `"primary_value"` too, when the primary has it set, and `"from_primary": true` when that is the value the replica gets (its own is lower, or not set). When the primary has its default, the flag has `"primary_default": true`, or `"primary_first": true` for one that Cloud SQL leaves as it is on the replica until its primary has a value. A flag with one of these has the name of the primary in `"primary"`. The value of `anon.salt`, which is a secret, is `(hidden)`, and the flag has `"secret": true`.
- `flag set <instance> <name>=<value>...` sets one or more flags with one request. The report has a row for each, `sql-instance/<name>/flag/<flag>`, with both values: `28800s (8h) -> 600s (10m)`, and `; restarts the instance` for a flag that does. In JSON and YAML the `attrs` of the row say the same to a script, in a dry run too: `{"from": "28800", "to": "600", "restart": "false", "unit": "s"}`, with the values as Cloud SQL has them, which are numbers of the `unit` for a flag that holds a time or a size (`s`, `ms`, `B`, `KB`, `8KB`, `MB`); a flag that is not set has no `from`, one that is taken off no `to`. `"restart"` is about the flag of the row, and `"request_restart"`, which every row has when the command changes a flag, about the request as a whole: `"true"` when one of its flags restarts the instance, on the rows of the others too, and on the row of a flag that is `unchanged`, which has `"stopped": "true"` on a stopped instance like the others, so that a script reads from any row whether the command restarts it. On an instance with read replicas, `"replicas_restart"` is about the flag of the row in the same way, and `"request_replicas_restart"` about the request: the replicas restart with the instance. A command that finds every flag as asked sends nothing, and its rows have neither. What the notes say is there too: `"reconnect": "true"` for a flag of MySQL that the open connections take only when they connect again, `"stopped": "true"` on a stopped instance, which stays stopped, `"secret": "true"` for `anon.salt`, whose `from` and `to` are `(hidden)` and whose value, once it is replaced or taken off, no command here sets again (a note says so before the question, and after the change there is no way back for it), `"from_lost": "true"` for a value that cannot be set again once the change is made, that secret and a value of a read replica below that of its primary, `"replicas_follow"`, `"replicas_own_value"`, `"replicas_own_or_default"`, `"replicas_locked"` and `"replicas_unread"` with the names of the read replicas that take a flag of PostgreSQL over from the instance, that keep a value of their own of it, that keep it unless the default of the primary is higher, that can then change that value no more, and that could not be read (see the read replicas below), and `"primary_default": "true"` on a read replica for a flag its primary has the default of, which the value is then not held against. A flag that has the value already is `unchanged`, with the value Cloud SQL has as `from` and as `to`. On an instance with read replicas each row has `"replicas"` too (their names, with commas between them) and `"replicas_restart"`: `true` for a flag that restarts them with the instance. The others keep their values: Cloud SQL replaces the whole list each time, so the command reads it again right before it sends it. When someone else has changed one of the flags of the command since it was shown, one that is reported as `unchanged` too, or the settings while the change is sent, nothing is changed (exit code 1), and the message has the value the flag has by then; nor is it when the instance has other read replicas by then than the ones that were named, or when it got another size since and one of the flags holds memory, as its value was held against the memory that was shown. A flag that a read replica gets from its primary was held against the value of the primary: that one is read again too, and when the primary has another value of the flag by then, nothing is changed (exit code 1) and the message names the primary and the value it has by then.
- `flag remove <instance> <name>...` gives flags their defaults again; on a read replica, a flag it gets from its primary then has the value of the primary. One that is not set is `unchanged`. `flag set <instance> <name>=<value>... --remove <name>,<name>` does both with one request, and so with one restart at most; with `--remove`, `flag set` needs no `<name>=<value>`. A flag that is set and removed by the same command is exit code 2.
- **Names and values** are checked against the flags Google lists for the version, before anything is asked: an unknown name or a value a flag does not take is exit code 2, with what it takes. Upper and lower case make no difference in a name, nor do `-` and `_`. The flags of SQL Server have spaces: `'max server memory (mb)=4096'`. Switches take `on` and `off`.
- **Times and sizes** have the unit of the flag: `wait_timeout` of MySQL is in seconds, `idle_in_transaction_session_timeout` of PostgreSQL in milliseconds, `work_mem` in KB, `shared_buffers` in pages of 8KB. They are the units the manuals of the database servers have: the `Unit` of a system variable of MySQL, what PostgreSQL takes a value without a unit as, what the manual of an extension says for its flags (`plv8.memory_limit` is in MB), and what Google's page says for a flag of Cloud SQL's own. A flag that counts in microseconds, minutes or days has none here, and takes its number alone. A value such as `30s`, `10m`, `512MB` or `5GB` is taken too, and the report shows both: `default -> 300000ms (5m)`. A time is written with the units `ns`, `us`, `ms`, `s`, `m`, `h`, one after another where it has several (`1h30m`), and as PostgreSQL writes minutes and days as well: `5min`, `2d`. One that is no whole number of the unit, `1500ms` for a flag in seconds or `2.3GB` for one in blocks of 8KB, is exit code 2, and the message names the whole numbers around it, as values to type (`1s or 2s`; `301465 or 301466` for the blocks): the rounding is yours. Times and sizes are reckoned exactly, so that one that is too small for the unit is never a `0`: `lock_timeout=0.1ns` is exit code 2 like `1ns`, where a `0` would have meant no limit. It names those of the two that the flag takes, `64KB` alone for a `work_mem=63.5KB`, and what the flag takes when it takes neither. A `0` is none of the two, as it stands for off or for no limit as a rule: below `1` the message names the `1`, and says that the flag takes `0` too when it does. A number without a unit is one of the unit of the flag: `shared_buffers=1` is one block of 8KB, which is less than the flag takes. A number of blocks is taken the way the lists show it, too: `shared_buffers='301465 x 8KB'`. So is a value copied whole from a list, a report or a warning, with its amount in brackets, `shared_buffers='196608 x 8KB (1.5GB)'`, in whatever unit the brackets have it, `(1536MB)`, and rounded after `about`, `'98305 x 8KB (about 768.01MB)'`; brackets that say another amount than the number before them are exit code 2. A value copied from the list of a read replica with what its primary has, `max_connections='1100 (its primary has 1200)'`, is the one before the brackets; on another instance, and for a flag a replica does not get from its primary, such brackets are exit code 2. So are brackets that say another value than the primary has now, or a value while it has its default: the list they are from is out of date, the message names what the primary has, and nothing changes, in a preview and for a value the replica has already either. Typed at the question on a terminal, such a value is asked for again. A primary that cannot be read leaves the brackets unchecked. `default`, which the lists have for a flag that is not set, is no value of a flag: the message names `flag remove`, which gives a flag its default again. A flag in bytes takes any size, `1.7GB` too: what that has beyond whole bytes is dropped. A size written in bytes is a whole number of them, and one of less than a byte is no `0`: `0.5B` and `0.0001KB` are exit code 2, as above. A number with a decimal point and no unit, `204800.0`, is no size, and exit code 2 for a flag that counts in whole numbers. Where a message or a question gives examples of a time or a size, they are values that flag takes: `4MB or 32MB` for a `tmp_table_size`, which holds 64MB at most. For a flag that is held against the memory they are ones the instance holds as well, and a flag with a share of the memory has what that is there: `shared_buffers=1KB` with 15GB of memory is answered with `the flag takes 16 to 1073741823 x 8KB, or a size such as 2GB or 5GB; less than the 15GB of memory here; Google documents 1.5GB to 9GB for it`. A flag that takes a number takes a decimal one such as `0.25` or `2.5e-1`; `NaN` and `Infinity` are exit code 2. Google lists no range for such a flag, so that a number outside the one it has passes here, and Cloud SQL refuses it when the change is made. `long_query_time` of MySQL is such a number, of seconds: it takes a time too, and `1500ms` is sent as `1.5`; with the same time in brackets after it, `'1.5s (1500ms)'`, it is the `1.5` as well. A number with the `s` after it is that number as it is written, which is how the lists and the reports show one: `2.5e-1s` is sent as `2.5e-1`. The number a flag already has, written another way (`1.50` for `1.5`), is `unchanged`. So are the members a set of MySQL has, in another order: `sql_mode=STRICT_TRANS_TABLES,ANSI` where the instance has `ANSI,STRICT_TRANS_TABLES` changes nothing, as the server keeps the same modes for both. The sets are the flags the MySQL manual gives the type `Set`: `sql_mode`, `optimizer_switch`, `binlog_row_value_options` and the two `..._type_conversions`. `log_output` is a set in that manual too, but Cloud SQL takes one of the values it lists for it, `FILE`, `TABLE` or `NONE`, and no two of them with a comma.
- **What a value asks of the memory.** Cloud SQL allows four flags a share of the memory of the instance, which Google documents: `shared_buffers` 10% to 60% of it, `effective_cache_size` 10% to 70%, `wal_buffers` up to 5%, and `innodb_buffer_pool_size` about 20% to about 34% (below 7.5GB of memory), 52% (below 12GB), 67% (below 24GB) or 72%. A value of one of them that is as much as the whole memory, or more, is exit code 2, before anything is asked and in a dry run too, with the range in the message; so is an `innodb_buffer_pool_size` on an instance with less than 3.75GB of memory, where Cloud SQL does not take the flag. A value outside the range is warned of, since Cloud SQL may refuse the change (one of `innodb_buffer_pool_size`, whose shares Google gives as about, when it is more than three points outside). The warning has an amount that can be typed, in the unit of the end of the range where it is a short number of that, `shared_buffers=192000 x 8KB (1500MB) is below the 1536MB`, or one that says `about`, as the report of the change has it: `(about 964.5MB) is below the 1.5GB`. Warned of too is any other flag that holds memory and asks for the whole of it or more: the buffers, the caches, the work memory and the temporary tables of either server, `work_mem`, `temp_buffers` and `tmp_table_size` among them, and less usual ones such as `bulk_insert_buffer_size`, `thread_stack`, `wal_decode_buffer_size` and the blocks of memory a statement gets, `query_prealloc_size` among them. A limit that stands for none once it is above the memory, as `connection_memory_limit` or `plv8.memory_limit`, is not held against it, nor is room on the disk, a size from which the server does something, as `log_temp_files`, or the most one value or one packet may be long, as `max_allowed_packet`. Google's page gives the most of some flags of PostgreSQL that count, `max_connections` and `max_worker_processes` among them, by the memory in tables: a number above that passes here, and Cloud SQL refuses it when the change is made. Each flag is held against the memory by itself: what the connections take together, a `work_mem` or a `sort_buffer_size` times the `max_connections`, is not added up. The `attrs` of the row then have `"over_memory": "true"`, or `"under_memory": "true"` for one below its range. Warned of or not, the row of a value of such a flag has what it is held against as well, under the names and with the numbers `flag list` has for the flag (`"memory_minimum"`, `"memory_maximum"`, `"memory_about"`, `"memory_warned_below"`, `"memory_warned_above"`, `"memory_below"`), written as text the way `"from"` and `"to"` are. A warning does not stop a run with `--yes`: a script that wants to stop at it reads these from a dry run. A value the instance has already is held against its memory the same way: a change that leaves it as it is, an `unchanged` row, has the warning and the two `attrs` too, and `flag list` warns below its table and has `"over_memory": true` or `"under_memory": true` in the row. On a terminal, the question for the value of one of the four flags has what `TAKES` has for this instance, and its examples of a size are ones the instance holds; the message about a value the flag does not take has both too. [`sql instance create`](#sql-instance-create) holds its `--database-flag` values against the memory of the tier the same way, and [`sql instance resize`](#sql-instance-resize) the flags that are set against the new memory.
- **A restart.** Some flags take effect only once Cloud SQL has restarted the instance. The command says so before it asks, in a dry run too, and the question then begins with `Restart`: the connections are closed and must be opened again. The read replicas of an instance that restarts do so as well.
- **The question.** One flag is asked about in a sentence, with the value it has and the one it gets. Several are listed first, a line each, and asked about together.
- **Going back.** After a change the command prints the one that takes it back: `flag set` with the values the flags had and `--remove` for those that were not set, or `flag remove` when none was. When the change restarted the instance, the way back restarts it again, and the line says so: `to go back, with a restart like this one: ...`. The value of `anon.salt` is not printed. The report has the same for a script: `from` is the value a flag had, and a flag without it was not set. Run later, it sets what was there before this change, whatever was changed since; like every change it asks first, and shows what it changes by then.
- **Read replicas** have flags of their own. With PostgreSQL, a replica takes some of them over from its primary when its own value is lower or not set, `max_connections` and `max_worker_processes` among them: the command says so. `flag list` of the replica lists such a flag that its primary has set along with the replica's own. When the replica gets the value of its primary, `VALUE` has both, `450 (its primary has 500)`, or `default (its primary has 500)` when the replica has not set the flag itself; the lists to choose from on a terminal have them the same way, and the list ends with the values the replica gets from the primary. On the replica, Cloud SQL takes a value of such a flag that is that of the primary or higher: a lower one is exit code 2, before anything is asked, and on a terminal the question for the value names the lowest one and asks again; the value the flag has already is taken, and is `unchanged`. The report of a change on the replica has the value of the primary beside one of the replica that is lower or not set, since that is the one in effect: `default (its primary has 500) -> 500` changes nothing the database does, and a flag that is taken off is that of the primary again, `600 -> default (its primary has 500)`. A change that leaves the replica with the value of its primary, before it and after it, says so in a note ahead of the question, and that the restart is for the value set on the replica alone; its row has `"in_effect_unchanged": "true"`. The `attrs` of a row of such a flag have `"primary_value"` whenever the primary has it set, and with it or with `"primary_default"` the name of the primary in `"primary"`. A value of the replica that is below that of its primary cannot be set again once it is changed or taken off: a note says so before the question and in a dry run, and the row has `"from_lost": "true"`, which a script that wants a person to decide then reads from a dry run. The replica has the value of its primary all the while: the command that takes a new value back takes the flag off, which gives the replica that one again. When the primary has its default, which Cloud SQL does not tell, a value set on the replica is what is set there, and not what the replica has when that default is higher: `flag list` of the replica says so under the table, with the `SHOW` that reads what it has, and its row has `"primary_default": true`. A new value is not held against that default: the command says where to read it, and on a terminal the question for the value says that it is the least the replica takes. The row has `"primary_default": "true"` then, one that is `unchanged` too, as the replica has that default when it is higher than its own value. Taking the flag off such a replica leaves it with its default, or that of its primary when that is higher: a note says so before the question and in a dry run, with the `SHOW` that reads what the replica has, and that Cloud SQL takes the old value again while it is that of the primary or higher. While the primary has its default of one of the three `max_parallel_...` flags, Cloud SQL leaves that of a replica as it is: to set it on the replica, or to take it off, is exit code 2 then, with the command that sets it on the primary first. Taking such a flag off a primary leaves a replica with a value of its own in that state: before it asks, and in a dry run, the command names each such replica with its value and the two commands that change it first, and the row has their names in `"replicas_own_value"` and in `"replicas_locked"`, which a script that wants to stop before a replica is left so reads from a dry run. A change of a flag that replicas take over reads each replica of the primary, and a note says of each what it does with the change: `its read replica app-pg-replica gets max_connections=800 from it too: its own value of 700 is lower` (`it has not set the flag` for one without a value), or that it `keeps max_connections=700 of its own, which is not lower`. Taken off the primary, the flag has its default again on a replica that has not set it; a value of its own stays, unless the default the primary then has is higher. The row has the names, with commas between them: `"replicas_follow"` for the replicas that take the change over, `"replicas_own_value"` for the ones that keep a value of their own whatever the primary has then, `"replicas_own_or_default"` for the ones that keep it unless the default the primary then has is higher, which Cloud SQL does not tell, so that what such a replica has after the change is not known here, and `"replicas_unread"` for the ones that could not be read, which the note gives the rule for instead. `"replicas_values"` has the value each replica has of its own, after its name: `app-pg-replica:700`, a number of the `unit` as `from` and `to` are. A replica in `"replicas_follow"` that is in it too has set a lower value itself, which the change takes the place of. The replicas are read again right before the change is sent: when one of them has another value of the flag by then, nothing is changed (exit code 1), and the message names the replica and the value it has by then.
- Both ask for confirmation (`--yes` in scripts), and wait until Cloud SQL has applied the change (`--timeout`, default `30m`; `--no-wait`). On a terminal, without `<name>=<value>`, you choose the flag from a list and are asked for its value; without `<name>`, you tick the flags to remove. The list marks a flag the instance takes no value of: `needs more memory` for an `innodb_buffer_pool_size` on an instance with less than 3.75GB, `set on its primary first` for a `max_parallel_...` flag of a read replica, in the list of flags to remove too. Chosen all the same, it says why, and the list comes again.

**Connections: how many, and for how long**

| | MySQL | PostgreSQL |
| --- | --- | --- |
| Connections at once | `max_connections`, without a restart | `max_connections`, restarts the instance |
| Close an idle connection | `wait_timeout`, and `interactive_timeout` for SQL clients | no flag: `ALTER ROLE app SET idle_session_timeout = '10min'` |
| End a transaction that waits idle | the same two | `idle_in_transaction_session_timeout` |

With MySQL a connection takes the timeouts when it is opened, and with them every other flag it has a value of its own of, `long_query_time`, `sql_mode` and `sort_buffer_size` among them: the connections that are open keep the old values until they connect again, a pool of them until its connections are replaced. The command says so before it asks (`"reconnect": "true"` in the row of such a flag), unless the change restarts the instance, which closes them all. With PostgreSQL, `idle_session_timeout` and `statement_timeout` are no flags of Cloud SQL: `flag list <instance> timeout` and the list of `flag set` on a terminal name them, with the `ALTER ROLE` and `ALTER DATABASE` statements that set them. Chosen in that list, one of them says so, and the list is shown again. Unless `max_connections` is set, Cloud SQL works it out from the memory of the instance: [`sql instance resize`](#sql-instance-resize) changes it too.

### sql disk

```sh
polyctl gcp sql disk get db-1
polyctl gcp sql disk shrink db-1 200
polyctl gcp sql disk shrink db-1 200 --yes --no-wait
polyctl gcp sql operation list db-1
```

- `disk get <instance>` shows the disk of an instance: its size and type, how large it may grow by itself, the smallest size it can be shrunk to now, and how long Google Cloud expects that to take. Cloud SQL works the smallest size out from what the disk holds. JSON and YAML: `{"instance", "profile", "project", "size_gb", "type", "auto_resize", "auto_resize_limit_gb", "minimum_size_gb", "estimated_time", "note"}`; `minimum_size_gb` is `null` when it is not known, and `note` says why: for a read replica, a stopped instance and one with a shared-core tier.
- `disk shrink <instance> <GB>` makes the disk smaller, in place: the name, the addresses and the data of the instance stay. **The instance is down until the disk is shrunk**, restarts at the end, and takes no other operation meanwhile, a backup for one. A size below the smallest one, or above the one the disk has, is exit code 2; the size it has is `unchanged`.
- Before it asks (`--yes` in scripts, `--dry-run` for the report alone), the command says that the instance goes down and for how long Google Cloud expects it to, names the newest successful backup or warns that there is none, and says so when the size leaves little room: Google recommends 100GB or 20 percent more than the data takes, whichever is more. On a terminal, without `<GB>`, it asks for the size and proposes one with that room.
- **How it goes.** The command waits until the disk is shrunk (`--timeout`, default `6h`); on a terminal a line shows for how long it has been running. `--no-wait` returns once the shrink is requested. `operation list <instance>` shows it from anywhere.
- **Read replicas.** Shrinking a primary leaves the disks of its replicas as they are, and the command names them. Shrink each one afterwards, without `<GB>`: it gets the size of its primary. Cloud SQL makes the replica again for this, with the version of the primary, and the command says so when the two differ. A replica of a replica and a read pool cannot be shrunk (exit code 1).
- Cloud SQL shrinks the disk of a running instance only (exit code 1 otherwise, with the command that starts it), and not with a shared-core tier. It can grow again as before: `sql instance update <instance> --disk-auto-resize-limit <GB>` sets how far.

### A disk that grew too large

Cloud SQL lets a disk grow and never makes it smaller. There are two ways back to the size the data needs. Both begin with a look at the databases: one nobody uses any more takes room too (`sql database list`, `sql database delete`).

**In place**: the instance keeps its name and its addresses, and is down for as long as the shrink takes.

```sh
polyctl gcp sql disk get db-1                 # the smallest size, and the time it takes
polyctl gcp sql backup create db-1 --description "before the shrink"
# stop the services that use the database; the instance has to run
polyctl gcp sql disk shrink db-1 200
polyctl gcp sql operation list db-1           # how it goes, from another terminal
polyctl gcp sql instance update db-1 --disk-auto-resize-limit 400
```

**A new instance**: the old one stays as it is until the new one has proved itself.

```sh
polyctl gcp sql instance create db-2 --database-version MYSQL_8_0 --tier 4H16G --region us-central1 --disk-size 200 --disk-auto-resize-limit 400 --network prod --root-password-file root.pw
polyctl gcp sql database list db-1            # the character sets to repeat
polyctl gcp sql database create db-2 shop --charset utf8mb4 --collation utf8mb4_0900_ai_ci
polyctl gcp sql user create db-2 app --password-file app.pw
# stop the services, export from db-1, import into db-2, start the services on db-2

# what is left of db-1 once it is deleted: set it while it runs; Cloud SQL restarts it
polyctl gcp sql instance update db-1 --keep-backups-on-delete --final-backup --final-backup-retention-days 90
polyctl gcp sql instance stop db-1

# some days later
polyctl gcp sql instance update db-1 --deletion-protection=false   # when it is on
polyctl gcp sql instance delete db-1

# months later
polyctl gcp sql backup list db-1 --deleted
polyctl gcp sql backup delete db-1 1767290700000 --deleted
```

When Cloud SQL refuses to change a setting because the instance is stopped, the command says so and names `sql instance start`. Until its backups are gone, `sql instance restore db-1 --backup latest --deleted` brings the old instance back.

### sql operation

Every change of a Cloud SQL instance is an operation. `operation list <instance>` shows the newest 20 (`--limit <count>`, up to 500), newest first: `TYPE` (`UPDATE` for a change of settings and for a disk that is shrunk, `BACKUP_VOLUME`, `CREATE_DATABASE`, ...), `STATUS` (`PENDING`, `RUNNING`, `DONE`), `STARTED`, `ENDED`, `TOOK` (so far, for one that is running), `ID`, and `ERROR` for one that failed. Cloud SQL gives no percentage. JSON and YAML: a list of `{"id", "instance", "profile", "project", "type", "status", "error", "insert_time", "start_time", "end_time"}`; who asked for an operation is left out. A command that stops waiting (`--no-wait`, a `--timeout` that passed) leaves its operation running, and this is where to look after it. The report of a write run with `--no-wait` says so: its action is `update requested` (`create requested`, `delete requested`) where a write that was waited for has `updated`, with `operation <id>` at the end of `DETAIL`; in JSON and YAML each of its changes has `"action": "update_requested"` and `"attrs": {"operation": "<id>"}`. That is the `id` this list shows. A script that goes on only once the change is done waits for it, or looks for the operation here.

### Backups

```sh
polyctl gcp sql backup list db-1
polyctl gcp sql backup list db-1 -o json
polyctl gcp sql backup create db-1 --description "before release 2.4" --yes
polyctl gcp sql backup delete db-1 1767290700000 --yes
polyctl gcp sql backup list --deleted
polyctl gcp sql backup delete db-0 1767290700000 --deleted --yes
```

- `backup list <instance>` shows the backups of an instance, newest first: `ID`, `TYPE` (`AUTOMATED`, `ON_DEMAND`, or `FINAL` for the one taken as the instance was deleted), `STATUS` (`SUCCESSFUL`, `FAILED`, `RUNNING`, ...), `STARTED`, `SIZE`, `EXPIRES`, `LOCATION` and `NOTE` (the description of an on-demand backup, or why a backup failed).
- `EXPIRES` is the day Cloud SQL deletes the backup. Without one, an automated backup goes when newer ones take its place (`backups kept`), and an on-demand backup stays until you delete it. Backups of both types are deleted with the instance unless it keeps them (`backups after deletion`).
- JSON and YAML: a list of `{"id", "instance", "profile", "project", "type", "status", "error", "start_time", "end_time", "size_bytes", "location", "expiry_time", "description", "name", "instance_deleted_at"}`. `name` is the backup as the project lists it (`projects/<project>/backups/<id>`); it and `expiry_time` are left out when the project's backups cannot be read. `instance_deleted_at` is there for a backup whose instance is deleted.
- `backup create <instance>` takes an on-demand backup now, for one before a release that changes the schema. An on-demand backup does not count among the automated backups kept: it stays until you delete it (`backup delete`), or until the instance is deleted without keeping its backups. The command waits until the backup has ended (`--timeout`, default `30m`) and reports its id and status; a backup that ends `FAILED` is exit code 1 with the reason. `--no-wait` returns once the backup is requested, and the row then reads `create requested` (`create_requested` in JSON and YAML, with the operation in `attrs`). `--description` is shown in `backup list` (`NOTE`). It asks for confirmation (`--yes` in scripts); `--dry-run` prints the row as `would_create` and takes no backup.
- `backup delete <instance> <backup-id>...` deletes backups by their id; this cannot be undone. Of an instance that exists, the on-demand ones: an automated backup is refused (exit code 2), because point-in-time recovery starts from those and Cloud SQL deletes them as newer ones take their place (`sql instance update <instance> --retained-backups`). Of a deleted instance, any. An id that does not exist is exit code 4; in both cases none is deleted. The command shows the backups, warns when no successful one is left, asks for confirmation (`--yes` in scripts, `--dry-run` for the report alone) and waits until they are gone. On a terminal, without `<backup-id>`, you tick them in a list.
- **Backups of a deleted instance** are there when the instance kept its backups (`--keep-backups-on-delete`) or took a final one (`--final-backup`). `backup list --deleted` lists them for every enabled project, with `INSTANCE` and `DELETED`, the day the instance was deleted. `backup list <instance>`, `backup delete` and [`instance restore`](#sql-instance-restore) find a deleted instance by its name as well and say so in a note. When a new instance has taken the name, they mean the new one, and `--deleted` the old one. When several instances of one name were deleted, the backups of all of them are listed, `DELETED` tells them apart, and a note says so. A region Cloud SQL cannot reach is a warning, and `--backup latest` is refused then: the newest backup may be missing from the list.

## Backup check

One command says whether every disk and every Cloud SQL instance of the enabled projects is backed up. It fails when one is not, so that a scheduled run raises the alarm.

```sh
polyctl gcp backup check
polyctl gcp backup check --exclude 'tmp-*' --exclude build-1
polyctl gcp backup check --max-age 192h
polyctl gcp backup check --project acme-prod -o json
```

From cron, every day after the backups. The login has to be readable there: see [cron and the credential store](../commands.md#deploying-certificates).

```cron
0 9 * * *  /usr/local/bin/polyctl gcp backup check >> /var/log/polyctl-backup.log 2>&1
```

- Each row is a disk (zonal or regional) or a Cloud SQL instance: `NEWEST` is when its newest good snapshot or backup was taken and `AGE` how long ago, `SCHEDULE` the snapshot schedules of a disk or the daily backup of a database, `KEPT` how long backups are kept, `PROTECTED` the deletion protection, and `RESULT` is `ok` or names what is missing. The rows with a gap come first.
- **What is a gap:**
  - a disk that no snapshot schedule is on (a snapshot taken by hand does not make up for it), or a database whose automated backups are off;
  - no snapshot or backup at all, or the newest one older than `--max-age` (default `26h`);
  - a newest snapshot or backup that failed, even when an older one is good;
  - a database with [enhanced backups](#cloud-sql): the Backup and DR Service takes them, and polyctl does not read that service, so whether they succeed is not known. Leave the database out with `--exclude` when something else watches them.

  Every kind counts: a snapshot or a backup taken by hand is as good as a scheduled one, and one that failed is a gap too.
- **What is not:** a disk or database younger than `--max-age` that a schedule covers and that has no backup yet (`ok: new, no snapshot yet`), and a read replica, which its primary stands for.
- `PROTECTED` is shown and takes no part in the result. A disk has no deletion protection of its own: `yes` says that every instance it is attached to has it, `no: deleted with <instance>` that deleting that instance deletes the disk too (`disk update --auto-delete=false` and `instance update --deletion-protection` change that).
- **Exit code** 0 without a gap, 1 with one. It is also 1 when something could not be read (a zone with its disks or its instances, the snapshots of a project, an account), after a warning that names it: the rest is still checked and shown. A project in which the Compute Engine API or the Cloud SQL Admin API is not enabled holds none of its resources: a note says so. The API off in the project of the service account you log in with is a failure, since it hides the databases of [every project](#cloud-sql). No disk and no database at all is exit code 0.
- **An alarm.** A failed check is sent to [`hooks.on_failure`](../configuration.md) as `gcp.backup.check.failed`, naming in `error` every gap and what could not be read (the first 20), or the reason the check could not run.
- **When to run it.** Cloud SQL starts a daily backup at any time of its 4-hour window, so that two backups can lie more than 26 hours apart: run the check after the window, or give it a longer `--max-age`. For disks on a weekly schedule, `--max-age 192h` is eight days.
- `--exclude` leaves out the disks and databases of a name or a pattern (`*`, `?`, `[a-z]`), in every project; repeat it for several. The backups of a database left out are not read, so that a login that may not read them does not fail the check. Quote a pattern, so that the shell does not expand it.
- A stopped Cloud SQL instance gets no automated backups, and its row says so. Snapshots that are kept in one region only (regionally scoped snapshots, a preview of Compute Engine) are not read: a disk with no other snapshot counts as a gap.
- JSON and YAML: a list of `{"name", "profile", "project", "location", "kind", "schedule", "retention", "newest", "age_hours", "deletion_protection", "deleted_with", "ok", "problems", "note"}`. `kind` is `disk` or `database`, `age_hours` is `null` without a backup, `deletion_protection` is `null` when the instances could not be read, and `problems` lists the gaps.
- IAM: `compute.disks.list`, `compute.snapshots.list`, `compute.resourcePolicies.list` and `compute.instances.list`, in `roles/compute.viewer`; `cloudsql.instances.list` and `cloudsql.backupRuns.list`, in `roles/cloudsql.viewer`.

## Memorystore for Redis

The managed Redis servers of the enabled projects: the instances of Memorystore for Redis and the clusters of Memorystore for Redis Cluster. They are shown, not changed, and always read live: they are not in the inventory.

```sh
polyctl gcp redis instance list
polyctl gcp redis instance get cache-1
polyctl gcp redis instance list --region asia-east2 -o json
```

- Only the configuration and the state are shown: polyctl never reads the AUTH string.
- `instance list` shows the instances and clusters of every enabled project, in every region or in the region of `--region`: `KIND` (`instance` or `cluster`), `VERSION` (instances), `STATE`, `PRIVATE_IP`, `HA` (a replica takes over when the primary fails: the Standard tier, or a cluster whose shards have replicas; `one zone` for such a cluster whose nodes all run in one zone, which stops when that zone fails), `PERSISTENCE` (`RDB every 6h`, `AOF` or `off`) and `MEMORY`. A project in which the Memorystore for Redis API is not enabled is skipped with a note. A region that cannot be read, or the clusters when the login may read instances only, is a warning; the rest is listed.
- `instance get <instance>` adds the zones of the nodes, the tier (instances) or the node type and the number of shards (clusters), the port, the address that serves reads from the replicas, the network, the number of replicas, the time of the next snapshot, whether clients log in (`client login`) and whether connections are encrypted (`tls`). For a cluster it also shows the automated backups, with their time and how long they are kept, and the deletion protection; an instance has neither. A cluster has two addresses: clients connect to the one `PRIVATE_IP` shows (the discovery endpoint), and the cluster sends them on to the other (`data endpoint`), which `get` shows so that you can recognize it.
- **Persistence** brings the data back after a failure, as it was at the last snapshot (RDB, every 1 to 24 hours) or when the log was last synced (AOF, clusters only: every second unless the cluster says otherwise). What was written after that is lost. The snapshots of an instance are for that recovery only: Memorystore keeps the last one, and nobody can open it or restore it by hand.
- JSON and YAML: `list` prints a list of `{"name", "profile", "project", "region", "zone", "zones", "kind", "version", "tier", "state", "private_ips", "data_ips", "port", "read_ip", "network", "memory_gb", "shards", "replicas", "high_availability", "persistence", "backup", "deletion_protection", "auth_enabled", "tls", "labels", "create_time"}`; `persistence` is `{"enabled", "mode", "every_hours", "next_snapshot_time", "fsync"}`, and `backup` `{"enabled", "start_time", "retention_days"}`. `backup` and `deletion_protection` are `null` for an instance. `get` prints one such object.
- **Finding an instance.** `<instance>` is the name of an instance or a cluster. polyctl finds it in every region of every enabled project of every selected account; `--region` pins the region and `--project` the project. One name in several places is a pick on a terminal and exit code 5 otherwise; none is exit code 4 (0 for `get`), naming where it was searched. Without `<instance>` a terminal lists them.
- Requests are counted against a project as for [Cloud SQL](#cloud-sql). Memorystore for Valkey is a service of its own with another API (`memorystore.googleapis.com`), and its instances are not listed.
- IAM: `redis.instances.list` and `redis.clusters.list`, in `roles/redis.viewer`.
