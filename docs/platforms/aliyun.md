# Alibaba Cloud

Commands under `polyctl aliyun`: Alidns, the domain registrar, ECS, VPC, EIP, ALB and CAS.

- [Login and permissions](#login-and-permissions)
- [Common behaviour](#common-behaviour)
- [Accounts](#accounts)
- [Command reference](#command-reference)
- [DNS and domains](#dns-and-domains)
- [ECS instances](#ecs-instances)
- [Instance sizes](#instance-sizes)
- [Security groups](#security-groups)
- [Key pairs](#key-pairs)
- [Images](#images)
- [VPCs and vSwitches](#vpcs-and-vswitches)
- [Elastic IP addresses](#elastic-ip-addresses)
- [Application Load Balancer (ALB)](#application-load-balancer-alb)
- [Certificates (CAS)](#certificates-cas)
- [Inventory types](#inventory-types)

## Login and permissions

```sh
polyctl auth login aliyun --profile acme --set region=cn-hangzhou
printf '%s\n' "$AK_SECRET" | polyctl auth login aliyun --profile ci --set site=intl --set access_key_id=LTAI... --set access_key_secret=-
polyctl auth login aliyun --profile acme --set site=cn --set method=aliyun_profile   # every account the aliyun CLI reaches
```

polyctl uses a RAM AccessKey pair (`--set method=access_key`, one account) or the profiles of the aliyun CLI (`--set method=aliyun_profile`, every account they reach: see [Accounts](#accounts)); on a terminal the login asks which. Either way it needs the account's site (`cn` or `intl`). The full login flow is in [Accounts](../accounts.md#alibaba-cloud).

Grant the RAM user what the commands you use need:

| Commands | Permissions |
| --- | --- |
| `dns` | `AliyunDNSFullAccess` |
| `domain` | `AliyunDomainFullAccess` |
| `ecs` reads | `AliyunECSReadOnlyAccess` |
| `ecs` writes (instances, security groups, key pairs, `ssh-key` through Cloud Assistant) | `AliyunECSFullAccess` |
| `vpc` reads, VPC lookups of `ecs security-group` | `AliyunVPCReadOnlyAccess` |
| `vpc` and `eip` writes | `AliyunVPCFullAccess`, plus `AliyunResourceManagerReadOnlyAccess` to look up a resource group by name |
| `alb` | `AliyunSLBFullAccess` or the `alb:*` actions |
| `alb load-balancer ensure` | also `AliyunVPCFullAccess`, `AliyunECSReadOnlyAccess`, `yundun-cert:ListUserCertificateOrder`, `AliyunResourceManagerReadOnlyAccess` |
| `cas` | the `yundun-cert:*` actions |
| `cas certificate delete` (listener check) | `alb:ListLoadBalancers`, `alb:ListListeners`, `alb:GetListenerAttribute`, `alb:ListListenerCertificates`, `alb:DescribeRegions`, `ecs:DescribeRegions` |

A RAM denial (`Forbidden.RAM`) exits with code 3. The RAM actions of `ecs instance ssh-key` are listed under [SSH keys](#ssh-keys).

## Common behaviour

- **Profile.** `--profile` (it must have an Alibaba Cloud account, else exit code 3), else the only profile with one; otherwise [the rule of profiles](../accounts.md#profiles): a list covers every profile, a command on something that exists goes to the profile holding it, and a create asks or exits 5.
- **Region.** `--region`, default the profile's region. Alidns is region-independent.
- **Names.** Alibaba Cloud does not keep names unique. Every resource can be given by its id (`i-`, `sg-`, `vpc-`, `vsw-`, `eip-`, `alb-`, `sgp-`, `acl-`) or by its name. A name several resources share exits with code 5 (pass the id); a missing resource exits with code 4.
- **Cache.** List commands read the local inventory and honour `--refresh` and `--offline`; writes always go to the platform. Commands that are always read live exit with code 6 under `--offline`.
- **Waiting.** `--wait`, `--no-wait` and `--timeout` work as described in [Platform-specific commands](../commands.md#platform-specific-commands). `ensure` commands wait by default.
- **Confirmations.** Destructive commands ask first (default no). `--yes` skips the question; the non-interactive flow needs `--yes` or exits with code 2. See [Interactive use](../interactive.md).
- **`ensure`** is idempotent: it changes only what differs, reports `unchanged` for the rest, never deletes anything and never rolls back. If a step fails, run it again to continue. `--dry-run` reads everything and reports what would change, with `(pending)` for ids that do not exist yet.
- Errors carry the Alibaba Cloud code and message.
- **Resent requests.** A request whose answer is lost (timeout, connection error, HTTP 5xx) is sent again up to twice. A write that Alibaba Cloud makes idempotent with a client token (creates, security group rules, Cloud Assistant commands, type changes, ALB, EIP, VPC) is resent with the same token, so it never acts twice. A write without one (DNS records, deletes, start, stop, reboot, key pair imports, joining a group, certificate uploads and deletes, nameserver changes) is sent once: a lost answer is an error (exit code 1) although the platform may have carried it out; check with the matching list or get command, or run an `ensure` again.

## Accounts

A login made with the aliyun CLI (`--set method=aliyun_profile`) works on **every Alibaba Cloud account** that the profiles of the aliyun CLI config reach (`~/.aliyun/config.json`, or the file `ALIBABA_CLOUD_CLI_CONFIG` names), and none of them is a default. The config is read when it is used, so a profile added later is covered without a new login, and the login copies no key. The login asks nothing more than the site: it says how many profiles and accounts it covers, and which profiles it leaves out and why. A login made with an AccessKey works on its one account. The model is the one of AWS profile logins: [AWS: Accounts](aws.md#accounts).

| | Covers |
| --- | --- |
| Inventory sync (`polyctl sync`, automatic refreshes), `find`, `inventory list` | every enabled account |
| Domain routing of the platform-neutral `dns`, `domain` and `cert` commands, `cert deploy` | every enabled account |
| The `list` of `dns`, `domain`, `ecs`, `vpc`, `eip`, `alb` and `cas` | every enabled account, named in the `ACCOUNT` column |
| Looking a resource up by name or id (a DNS zone, a registered domain, an instance, a security group, a key pair, an EIP, a VPC, a vSwitch, a load balancer, an ALB server group, ACL or listener, a certificate) | every enabled account (several that hold it: a list on a terminal, exit code 5 in scripts) |
| The public images (`ecs image latest`), the same in every account | the account of `--account`, else an enabled account of any profile, the next when the credentials of one are refused; nothing is asked |
| Choosing from a list on a terminal what a command works on when it is not named (a security group, a VPC, a vSwitch, a load balancer, an ALB server group, ACL or listener) | every enabled account of every profile (or the account of `--account`), in one list whose options name their account; no account is asked first |
| Creating something | the account of `--account`, else the account settled earlier in the run, else the only enabled one; with several, a list on a terminal and exit code 5 in scripts |

`--account <cli-profile|account-id>` replaces either column for one call: that account alone.

- **Profile modes.** polyctl uses the profiles of mode `AK`, `StsToken`, `RamRoleArn`, `ChainableRamRoleArn` (up to 5 profiles in a chain), `EcsRamRole` and `OIDC`. A `CloudSSO` profile signs in with a browser, which polyctl does not do, and other modes (`External`, `CredentialsURI`, …) are not supported: `account list` shows such a profile without an account, with the reason in `UNUSABLE`.
- **Which account a profile reaches** is asked of Alibaba Cloud (`sts:GetCallerIdentity`) and remembered for a day in the local inventory. Several profiles that reach one account count once: the account is worked on with the credentials of the first of them by name whose last check worked. A profile whose credentials fail is left out with a note and asked again at the next command, so it is taken in again as soon as it works. `polyctl aliyun account list --refresh` asks again.
- **Region.** Each account works in the region of the profile used for it (`region_id`), else `cn-hangzhou`; `--set region=<id>` at the login replaces it for every account, and `--region` for one call.
- **Disabled accounts**: `aliyun account disable <cli-profile|account-id>...` leaves accounts out of every sync, list and lookup, and drops what the inventory cached of them; `aliyun account enable` takes them back (on a terminal, without arguments, it lists every account with the enabled ones ticked). They are stored as `disabled_accounts` in the login, which `auth login --set disabled_accounts=<id>,<id>` also sets; a re-login keeps them. Disabling every account is exit code 2, and naming an account id no profile reaches is exit code 4 (`enable` too).
- **`--account <cli-profile|account-id>`** on a `dns`, `domain`, `ecs`, `vpc`, `eip`, `alb` or `cas` command works on that one account for that call, a disabled one too. Another profile of the account than the one polyctl uses is accepted, and its credentials are then used. A name that is neither a profile that reaches an account nor an account id is exit code 4; for a profile polyctl cannot use, the error says why.
- **Syncs** read every enabled account, several at a time. An account that fails keeps what the inventory held for it and is reported with the command that disables it; a sync fails only when every account failed.
- **Lists** show the rows of every enabled account with an `ACCOUNT` column naming the profile used for the account. In JSON a row carries its polyctl `profile` and the account id (`account` on instances, security groups, key pairs, EIPs, VPCs, vSwitches, load balancers, ALB server groups and ACLs, and certificates, `account_id` in the `extra` of zones and domains, whose rows also have `account` and `account_name`). An account that cannot be read, its credentials included, is a warning, and a list fails only when no account answers.
- `account list` needs the network (exit code 6 with `--offline`). Columns: `ACCOUNT_ID`, `CLI_PROFILE` (the profile used for the account), `OTHER_PROFILES`, `REGION`, `ENABLED` (`yes` / `no`) and `UNUSABLE`; JSON is a list of `{"profile", "account_id", "cli_profile", "cli_profiles", "region", "enabled"}`, with `"unusable"` (the reason) on a profile polyctl cannot use. A disabled account no profile reaches any more is listed without a profile, with a note naming `polyctl aliyun account enable <id>`, which forgets it.
- With `--offline`, `enable` and `disable` work on the remembered accounts. Both support `--dry-run`.
- **Earlier logins.** A login of an earlier release that copied the key of one aliyun CLI profile (`--set aliyun_profile=<name>`) keeps working on that one account until you log in again. Logging in again with the aliyun CLI, or moving a login of the aliyun CLI to an AccessKey, drops what the inventory cached of the profile; the next command or sync reads it again. `--set aliyun_profile=<name>` is still accepted as `--set method=aliyun_profile`; the name is not used.
- With an AccessKey login, `aliyun account enable` and `disable` are exit code 7 (`list` shows the one account).

## Command reference

```text
aliyun whoami                                     # account, ARN, identity type
aliyun dns domain list
aliyun dns record list <domain> [--type] [--name]
aliyun dns record create <domain> <name> <type> <value> [--ttl 600] [--priority] [--line default|telecom|unicom|mobile|oversea]
aliyun dns record update <domain> (<name> [<type> [<value>]] [--current-line <line>] | --id <record-id>) [--name] [--type] [--value] [--ttl] [--priority] [--line]
aliyun dns record delete <domain> (<name> [<type> [<value>]] [--line <line>] | --id <record-id>) [-y]
aliyun domain list | get <domain>
aliyun domain ns get <domain> | ns set <domain> <nameserver>...

aliyun ecs instance list [--region <r>|all]
aliyun ecs instance get <name|id> [--region <r>]
aliyun ecs instance create <name> --type <type|size> --security-group <name|id> [--vswitch <id|name>] [--image <id> | --os alibaba-cloud-linux|windows] [--disk 20] [--disk-category cloud_essd_entry] [--key-pair <name>] [--ssh-key <public key> | --ssh-key-file <path>] [--eip] [--access[=false]] [--no-wait] [--timeout 10m] [--region <r>]
aliyun ecs instance ensure <name> [--type <type|size>] [--disk 20] [--disk-category <c>] [--image <id> | --os ...] [--vswitch <id|name>] [--security-group <name|id>] [--rule <rule>]... [--key-pair <name>] [--ssh-key ... | --ssh-key-file ...] [--eip[=false]] [--access[=false]] [--no-wait] [--timeout 10m] [--region <r>]
aliyun ecs instance delete <name|id> [--force] [--yes] [--wait] [--timeout 10m] [--region <r>]   # alias: terminate
aliyun ecs instance reboot <name|id> [--force [--yes]] [--wait] [--timeout 10m] [--region <r>]
aliyun ecs instance resize <name|id> --type <type|size> [--start[=false]] [--yes] [--wait] [--wait-port <n>] [--timeout 10m] [--region <r>]
aliyun ecs instance start <name|id> [--wait] [--timeout 10m] [--region <r>]
aliyun ecs instance stop <name|id> [--force] [--yes] [--wait] [--timeout 10m] [--region <r>]
aliyun ecs instance password <name|id> [--region <r>]
aliyun ecs instance access <name|id> [--ip <addr>] [--region <r>]
aliyun ecs instance ssh-key list <name|id> [--user <name>] [--region <r>]
aliyun ecs instance ssh-key add <name|id> (--ssh-key <public key> | --ssh-key-file <path>) [--user <name>] [--region <r>]
aliyun ecs instance ssh-key remove <name|id> (--fingerprint SHA256:... | --ssh-key <key> | --ssh-key-file <path>) [--user <name>] [--yes] [--region <r>]
    # ssh-key also: [--address <ip>] [--port 22] [--identity-file <private key>] [--login-user <name>] [--accept-new-host-key]
aliyun ecs security-group list [--vpc <vpc-id>] [--region <r>]
aliyun ecs security-group get <name|id> [--vpc <id|name>] [--region <r>]
aliyun ecs security-group create <name> --vpc <id|name> [--description <text>] [--region <r>]
aliyun ecs security-group delete <name|id> [--vpc <id|name>] [--yes] [--region <r>]
aliyun ecs security-group ensure <name> [--vpc <id|name>] [--description <text>] [--instance <name|id>] [--rule <rule>]... [--priority 1-100] [--region <r>]
aliyun ecs security-group rule add <sg> --rule <rule>... [--description <text>] [--priority 1-100] [--vpc <id|name>] [--region <r>]
aliyun ecs security-group rule remove <sg> (--rule <rule>... | --rule-id <sgr-id>...) [--yes] [--vpc <id|name>] [--region <r>]
aliyun ecs key-pair list [--region <r>]
aliyun ecs key-pair import <name> (--ssh-key <public key> | --ssh-key-file <path>) [--region <r>]
aliyun ecs key-pair ensure [<name>] [--ssh-key <public key> | --ssh-key-file <path>] [--region <r>]
aliyun ecs image latest [--os alibaba-cloud-linux|windows] [--arch x86_64|arm64] [--region <r>]

aliyun vpc vpc list [--all] [--region <r>]
aliyun vpc vpc get <name|id> [--region <r>]
aliyun vpc vpc create <name> [--cidr 172.16.0.0/12] [--wait] [--timeout 60s] [--region <r>]
aliyun vpc vpc ensure [<name>] [--cidr 172.16.0.0/12] [--zones b,c] [--netmask 22] [--no-wait] [--timeout 60s] [--region <r>]
aliyun vpc vswitch list [--vpc <id|name>] [--region <r>]
aliyun vpc vswitch get <name|id> [--vpc <id|name>] [--region <r>]
aliyun vpc vswitch create <name> --vpc <id|name> --zone <zone-id|suffix> [--cidr <cidr>] [--region <r>]
aliyun vpc vswitch ensure [--vpc <id|name>] [--zones b,c] [--prefix <name-prefix>] [--netmask 22] [--region <r>]

aliyun eip address list [--unused | --bound] [--region <r>|all]
aliyun eip address allocate [--bandwidth 200] [--isp BGP_PRO] [--resource-group default] [--region <r>]
aliyun eip address associate <allocation-id|ip> --instance <name|id> [--region <r>]
aliyun eip address ensure [--count 1] [--instance <name|id>] [--exclude <allocation-id>]... [--bandwidth 200] [--isp BGP_PRO] [--resource-group default] [--region <r>]

aliyun alb load-balancer list [--region <r>] [--name <text>]
aliyun alb load-balancer get <name|id> [--region <r>]
aliyun alb load-balancer create <name> --vpc <vpc-id> --zone-mapping <zone:vswitch-id:eip-allocation-id>... [--resource-group default] [--wait] [--timeout 10m] [--region <r>]
aliyun alb load-balancer update <name|id> [--name <new-name>] [--deletion-protection[=false]] [--no-wait] [--timeout 10m] [--region <r>]
aliyun alb load-balancer delete <name|id> [--force] [--yes] [--wait] [--timeout 10m] [--region <r>]
aliyun alb load-balancer ensure <domain> --service <ecs-name|id> [--listener http:80 --listener https:443] [--https-backend] [--cert <cas-cert-id>] [--server-group <name>] [--zones b,c] [--vpc <id|name>] [--no-wait] [--timeout 10m] [--region <r>]
aliyun alb listener list --lb <name|id> [--protocol HTTP|HTTPS|QUIC] [--region <r>]
aliyun alb listener get <listener-id> [--region <r>]
aliyun alb listener create --lb <name|id> --listener <proto:port> --server-group <name|id> [--cert <cas-cert-id>] [--region <r>]
aliyun alb listener update <listener-id> [--server-group <name|id>] [--cert <cas-cert-id>] [--region <r>]
aliyun alb listener delete <listener-id> [--yes] [--region <r>]
aliyun alb listener cert set <listener-id> --cert <cas-cert-id> [--region <r>]
aliyun alb server-group list [--name <name>] [--region <r>]
aliyun alb server-group get <name|id> [--region <r>]
aliyun alb server-group create <name> --vpc <id|name> --protocol HTTP|HTTPS [--resource-group default] [--region <r>]
aliyun alb server-group update <name|id> [--name <new-name>] [--scheduler Wrr|Wlc|Sch] [--health-check[=false]] [--health-check-path <path>] [--sticky-session[=false]] [--region <r>]
aliyun alb server-group delete <name|id> [--yes] [--region <r>]
aliyun alb server-group server add <server-group> --instance <ecs-name|id> --port <n> [--region <r>]
aliyun alb acl list [--name <name>] [--region <r>]
aliyun alb acl get <name|id> [--region <r>]
aliyun alb acl create <name> [--resource-group default] [--region <r>]
aliyun alb acl delete <name|id> [--yes] [--region <r>]
aliyun alb acl entry add <acl> <cidr>... [--description <text>] [--region <r>]
aliyun alb acl entry remove <acl> <cidr>... [--region <r>]

aliyun cas certificate list [--name <text>] [--expired] [--expires-within <days>]
aliyun cas certificate upload <name> --cert <fullchain.pem> --key <privkey.pem>
aliyun cas certificate delete (<cert-id> | --expired) [--force] [--region <r>]... [--yes]
```

`whoami` checks the credentials and prints `profile`, `platform` and `identity` (`account`, `user`, `extra`). It needs the network; credentials that no longer work exit with code 3.

## DNS and domains

- `create` takes the record as arguments, like a zone file line: `polyctl aliyun dns record create example.com www A 203.0.113.10`. `<name>` is relative to the domain (`www`, `a.b`), `@` for the apex, or a full name inside the domain; `<type>` is case-insensitive; the value is one argument (quote one that contains spaces; one that starts with `-` goes after `--`). A wrong number of arguments is exit code 2, and the message shows the usage. On a terminal, what is left out is asked in the order domain, name, type, value: the record may stop after the domain, the name or the type. The name is chosen from the names the domain already has, `@` for the apex, or typed in (it is never taken to be the apex without asking); the type from the types the platform writes, the one the name already has preselected.
- Former form (0.5.x): `create` still reads the record from `--name`, `--type` and `--value` (without `--name`, the apex; on a terminal the name is asked instead). These flags are no longer listed in the help. A positional record together with one of them is exit code 2.
- Alidns calls the relative record name `RR`; polyctl shows the full name. `--ttl 0` uses the Alidns default (600). `--priority` is for MX records (1-50). The types Alidns writes and their value forms: [Record types](../commands.md#record-types).
- Records carry a resolution line (`--line`, shown in the `LINE` column).
- `record update` and `record delete` find their record by `<name>`. `<type>` and `<value>` are needed only to tell records apart; `--id <record-id>` names one record exactly and cannot be combined with a positional record; an empty `--id` is exit code 2. The records of the domain are read live. With only `<domain>`, a terminal lists the records to choose from (a record that is not on the default line shows its line).
- A record can exist once per resolution line. The line is one more way to tell records apart, needed only when records of the name differ in nothing else: `--line <line>` of `record delete`, `--current-line <line>` of `record update` (where `--line` is the line the record is moved to). Neither can be combined with `--id` (exit code 2), and beside the former `<domain> <record-id>` the record must be on that line (exit code 4 otherwise, nothing changed). The hint of an ambiguous selection names the line only when the candidates differ in it.
- `record delete`: a name whose records have one type needs no `<type>`. A single match is deleted at once. Several matches are listed with their ids and the way to delete one of them only (`<value>`, `--line` or `--id`), then confirmed (`--yes` in the non-interactive flow; see [Confirmations](../interactive.md#confirmations)). A name with records of several types is never deleted as a whole: a terminal lists its records to tick, scripts get exit code 5 naming the types, also with `--yes`. JSON: `{"profile", "account", "account_name", "zone", "records": [...]}`, plus `"deleted": "<record-id>"` when one record was deleted.
- `record update` changes exactly one record, the fields given with `--name` (relative to the domain, `@`, or a full name), `--type`, `--value`, `--ttl`, `--priority` and `--line`; the positional `<type>` and `<value>` say which record is meant, the flags what it becomes. Several matches are a list to choose one from on a terminal, and exit code 5 with the candidates and their ids on stderr otherwise (also with `--yes`). Without a flag that changes something a terminal asks for the new value (the current one is the default; the same value changes nothing, exit code 0), and the non-interactive flow is exit code 2.
- Former form: `record update|delete <domain> <record-id>` still works. A single argument after the domain that is the id of a record of the domain, and not the name of one, is taken for that id; one that is both is exit code 5 and names `--id` and the full record name as the two ways to say which.
- `domain ns set` writes the nameservers at the registrar. The registrar API used depends on the account's site.

## ECS instances

Instances are given by id (`i-...`) or name. Names are compared case-sensitively.

**List.** `list` shows the region of your login (of each account), and a note says how many instances the inventory holds in other regions; `--region all` lists every region.

**Lookup.** Without `--region`, `get`, `start`, `stop`, `delete`, `reboot`, `resize`, `ssh-key` and `access` find the instance in the local inventory of every selected account (synced once if it is not there) and then read it live. With `--region` every enabled account of every profile (or of `--profile`, or the account of `--account`) is asked in that region directly; several that hold it are a list on a terminal and exit code 5 in scripts.

**`get`** shows `NAME`, `ID`, `REGION`, `TYPE`, `STATUS`, `PUBLIC_IP`, `PRIVATE_IP` and `EIP`. JSON: `{"name", "id", "profile", "account", "account_name", "region", "zone", "type", "status", "public_ip", "private_ip", "eip": {"allocation_id", "ip"} | null, "vpc_id", "vswitch_id", "security_group_ids", "key_pair", "created_at", "cached"}`. The public address is the instance's own one, else that of its EIP; the private address is the primary address of its network interface. With `--offline` it shows the inventory (exit code 6 if the instance is not there).

**`create <name>`** creates one pay-as-you-go instance from existing network resources. It has no public address of its own; use `--eip` (or `ensure`) for one.

- `--type` (or `defaults.aliyun.ecs_instance_type`) is required: a type id or a [size](#instance-sizes) such as `2H4G`.
- **Region**: `--region`, else `defaults.aliyun.region`; the region of the login is not used. A terminal asks for it among the enabled regions (the region most of the profile's instances are in preselected, else the login's); the non-interactive flow is exit code 2.
- `--vswitch` decides the zone. Default: the vSwitch `naming.aliyun_vswitch` names for zone `b` in the VPC `naming.aliyun_vpc` names; it must exist (else exit code 2).
- `--security-group` (required) must be in that vSwitch's VPC (another VPC is exit code 1).
- **Image:** `--image <id>` (any image, e.g. Ubuntu or Debian; a missing or deprecated image is exit code 4), else the newest public image of `--os` for the type's architecture (see [Images](#images)). `--image` and `--os` together are exit code 2. An `--image` is read before anything is written: only then is it known to be Linux or Windows.
- **Disk:** `--disk` GiB (default 20, at least the image size) of `--disk-category` (default `cloud_essd_entry`).
- **Linux login is key-only.** The key pair is `--key-pair`, or the one holding `--ssh-key` / `--ssh-key-file` (imported under `--key-pair` if missing), or `defaults.aliyun.ecs_key_pair` if it exists in the region. Without any of these, a terminal offers the region's key pairs or a new import; the non-interactive flow exits with code 2.
- **Windows** (`--os windows`, or an `--image` whose OS type is `windows`): no key pair (key flags are exit code 2). polyctl generates the `Administrator` password and stores it encrypted; read it with `ecs instance password` (see [Instances](../instances.md)). `--disk` defaults to 40 and may not be smaller than the image. `--os windows` is Windows Server Datacenter (Chinese edition), x86_64 only (an arm64 type is exit code 2); an English Windows Server image is used through `--image`. The host name holds no dots and is cut to 15 characters. An interactive create prints the login at the end; a non-interactive one never prints the password and names `ecs instance password` on stderr.
- A RunInstances whose result is unknown (the connection failed after every SDK retry, a server-side error) is asked again a few times with the same client token, which ECS answers with the instance an earlier attempt created. If the result stays unknown the command fails (exit code 1) saying the instance may already exist; for Windows the generated password is stored under the instance name, so `ecs instance password <name>` shows it. A later create of the name that succeeds removes that stored password (the uncertain request created nothing that lasted, or the create would have found it).
- Names: 2 to 128 characters, no `*`, not starting with `i-`. The host name is derived from the name (every character other than letters, digits, hyphens and dots becomes `-`; cut to 64 characters). An instance of the same name in the region is exit code 1 (use `ensure`).
- Waits until `Running` (polled every 2 seconds, bounded by `--timeout`; not with `--no-wait`; `--eip` always waits), then binds an EIP if `--eip`: an idle EIP of the region, else a new one.
- **On a terminal**, what is missing is asked for: the name (checked as it is typed); the size, from the sizes of the x86 types in stock in the instance's zones (`2H4G` preselected); the vSwitch, from the `Available` vSwitches of the region, when the default one does not exist; the security group, from the groups of the vSwitch's VPC (the one `naming.aliyun_ecs_security_group` names preselected) or `Create a new security group...`, which creates the group with the rules of `ensure` before the instance; the key pair, from the key pairs of the region (the one holding a `~/.ssh/*.pub` key preselected) or an import from a public key file or a pasted key. No key pair name is ever chosen for you.
- Retries are safe: a repeated request never creates a second instance.
- The client token is derived from the request, so ECS may answer an instance an earlier identical request created. When that instance was deleted or renamed since (it no longer holds the name), polyctl notes it on stderr and asks once more under a new token; the old instance is never reported, waited for or given the EIP as the new one.
- No stock of the type in the zone is exit code 1: pass `--vswitch` in another zone or another `--type`.
- **Login port**: unless `--access=false` (or `defaults.aliyun.access: false`), SSH (Windows: RDP) is opened to this machine's public IP through the security group `polyctl-bastion-ssh` (`-rdp`) of the vSwitch's VPC, tagged `polyctl:managed=true`, created once per VPC; the instance is launched in it next to `--security-group` (`SecurityGroupIds`). A `--security-group` that already lets the address in on that port needs no entry (`skipped`). See [Opening the login port](../instances.md#opening-the-login-port).

**`delete <name|id>`** (alias `terminate`) shows the instance and asks first. A `Running` instance is stopped, then deleted; `--force` deletes it at once. An instance that is `Pending`, `Starting` or `Stopping` is waited for until it is `Running` or `Stopped` (`--timeout` bounds every wait). A new instance cannot be deleted for about 45 seconds (`IncorrectInstanceStatus.Initializing`); polyctl retries for up to 2 minutes. Deletion protection is exit code 1 (polyctl never turns it off). `--wait` waits until the instance is gone. A bound EIP is not released: it stays billed and the next `ensure` reuses it. Stored Windows credentials are removed after the delete.

**`reboot <name|id>`** reboots a `Running` instance (any other status is exit code 1). `--force` is a forced stop (unsaved data is lost) and asks first. `--wait` waits until it is `Running` again: a `Running` read counts only after the instance was seen leaving `Running`, or 30 seconds after the reboot, so a read taken before the reboot began does not end the wait.

**`resize <name|id> --type <type|size>`** changes the type. A `Running` instance is stopped (after a confirmation), changed and started again; a `Stopped` one stays stopped unless `--start`. `--start=false` leaves a running instance stopped. `--wait` waits until it runs; `--wait-port <n>` (implies `--wait`) also waits until that TCP port accepts connections. The same type is `unchanged`. An instance that is `Pending`, `Starting` or `Stopping` is waited for first, and the stop is always waited for. `--wait-port` tries the public IP, the EIP or the private IP. A type the zone has no stock of, or that the instance cannot change to, leaves the instance `Stopped` with its old type (exit code 1, with the Alibaba Cloud message): start it, or run the command again with another type. A size picks the cheapest x86 type in stock that the instance can change to in its zone; an instance of that size already is `unchanged`, and no match is exit code 4. On a terminal a missing `--type` is chosen from a list.

**`start` / `stop`** report `unchanged` when the instance is already `Running` / `Stopped`. `stop` asks first; `--force` forces the stop. `--wait` waits for the target state (polled every 2 seconds, bounded by `--timeout`). On a terminal, `start` without an instance offers the stopped ones, `stop` the running ones.

**`ensure <name>`** makes sure the instance exists, is `Running` and holds an EIP.

- The instance is looked for in every profile and enabled account, in `--region`, else in the region of each account; an existing one is worked on there, and a new one goes to the account of `--account`, chosen on a terminal when there are several (exit code 5 in scripts).
- An existing instance is used as it is: nothing it depends on is checked or repaired. A different `--type` or `--disk` is reported `skipped` (use `resize`; a size is compared with the vCPUs and memory of the instance); a `Stopped` instance is `skipped` (start it); one that is `Pending` or `Starting` is waited for. An instance of the name in another account or region of the inventory is a note, not an error.
- A missing instance is created with everything it needs, in order: the key pair; the VPC (`naming.aliyun_vpc`, `172.16.0.0/12`); vSwitches in zones `b` and `c` (`naming.aliyun_vswitch`, first free `/22`); the security group (`--security-group`, else `naming.aliyun_ecs_security_group`, `sg-common`) with the `--rule` rules (else `defaults.aliyun.ecs_security_group_rules`, else `icmp:all:0.0.0.0/0`, `tcp:80:0.0.0.0/0`, `tcp:443:0.0.0.0/0`); then the instance in zone `b` (or the zone a size resolved to). With `--vswitch`, that vSwitch is used and no VPC or vSwitch is ensured. A new VPC is waited for until it is `Available`. Missing rules are added to an existing group, none is removed. On a terminal a missing name is chosen from the instances of every enabled account or typed, and a missing key pair is asked for as in `create`. Without `--region` (or `defaults.aliyun.region`) an instance of the name in the login's region is the one ensured; a new one needs a region, asked for on a terminal as in `create` and exit code 2 in scripts.
- The default type is `defaults.aliyun.ecs_instance_type`, else `ecs.u1-c1m1.large`. Image, disk and login work as in `create`.
- `--eip` (default) binds an idle EIP of the region, else a new one; `--eip=false` skips it. `--no-wait` returns at once and skips the EIP.
- The login port is opened as in `create` (`--access=false` turns it off): a new instance is launched in the bastion group of the VPC (created in a VPC this run creates too); an existing instance gets it through `JoinSecurityGroup`, keeping its other groups.
- Rows: `key-pair/<name>`, `vpc/<name>`, `vswitch/<name>`, `security-group/<name>`, `security-group/<name>/rule`, `security-group/polyctl-bastion-ssh` (`-rdp`) and its `/rule` rows, `instance/<name>`, `instance/<name> status`, `eip/<name>`. `-o json` adds `"result": {"instance_id", "public_ip"}`.
- The default group name `sg-common` looks like an id: in the `ecs security-group` commands, address it by its id.

**`access <name|id>` `[--ip <addr>]`** (shared behaviour in [Instances](../instances.md#opening-the-login-port)) opens SSH (Windows: RDP) of an existing instance to this machine's public IP: the bastion group of the instance's VPC gets this machine's entry and joins the instance next to its other groups (`JoinSecurityGroup`; the instance must be Running or Stopped: one in another status is exit code 1 before anything changes, and `ensure` skips the login port of such an instance, also a Pending or Starting one under `--no-wait`). An instance at its quota of security groups (5 by default, adjustable in Quota Center) is exit code 1 when it joins the group; an instance outside a VPC is exit code 7. RAM actions: `ecs:DescribeInstances`, `ecs:DescribeSecurityGroups`, `ecs:DescribeSecurityGroupAttribute`, `ecs:CreateSecurityGroup`, `ecs:TagResources`, `ecs:AuthorizeSecurityGroup`, `ecs:RevokeSecurityGroup`, `ecs:JoinSecurityGroup` (all in `AliyunECSFullAccess`); `create` and `ensure` need the same ones unless `--access=false`.

### SSH keys

`ecs instance ssh-key list|add|remove` (shared behaviour in [Instances](../instances.md#managing-ssh-keys)) edits `~/.ssh/authorized_keys` over SSH or Cloud Assistant; the instance must be running.

- **Login users**: `ecs-user` for an instance created to log in as `ecs-user` (it cannot log in as `root`), otherwise `root`, then `ecs-user`. A user you added by hand needs `--login-user`.
- **Key pair**: the one bound to the instance, matched by its public key; it is never changed (only `authorized_keys` is edited, no restart needed). Without a local private key of it, no other local key is tried. No key pair, or one that cannot be read, goes to Cloud Assistant.
- **Cloud Assistant**: used when its agent is online (preinstalled on public images released since 2017-12-01). No network path to the instance is needed. The command is a shell script run as root; the keys are edited as the target user. An invocation that does not finish is exit code 1 with its error code; a RAM denial of `ecs:RunCommand` is exit code 3. A command whose result cannot be read was sent and may have run.
- **RAM actions**: `ecs:DescribeInstances`, `ecs:DescribeKeyPairs`; for Cloud Assistant `ecs:DescribeCloudAssistantStatus`, `ecs:RunCommand` (with `ecs:CommandRunAs`) and `ecs:DescribeInvocationResults`.

### Windows password

`ecs instance password <name|id> [--region <r>]` reads the login polyctl stored when it created the instance (see [Instances](../instances.md#windows-passwords)). Alibaba Cloud never shows an instance password: for an instance polyctl did not create (exit code 4), reset it in the ECS console. `ensure` on an existing instance never changes its password.

## Instance sizes

`--type` of `create`, `ensure` and `resize` (and `defaults.aliyun.ecs_instance_type`) accepts a size `<cores>H<memory>G`, e.g. `2H2G`, `2H4G`, `4H8G`, `1H0.5G`. Anything else is a type id.

- A size is resolved on every run (also in `--dry-run`) to the cheapest x86 pay-as-you-go type in stock with exactly that many vCPUs and GiB, in the zones the instance may use (the zone of `--vswitch`, else the zones of the default vSwitches, `b` and `c`). Each candidate is priced by the hour with the image and the system disk the instance gets; ties go to the type name, then the zone, and the zone of the choice places the instance. Nothing is remembered between runs: stock and prices change.
- The choice is printed on stderr, e.g. `2H4G -> ecs.e-c1m2.large (cn-hongkong-b, 0.0123 CNY/hour)`.
- Memory must match exactly: some types have 3.5 or 7.5 GiB, so write `2H3.5G` for those.
- If the type does not offer `--disk-category`, the first offered of `cloud_essd_entry`, `cloud_essd`, `cloud_auto`, `cloud_efficiency`, `cloud_ssd` is used (with a note), unless you gave `--disk-category` explicitly.
- Nothing in stock is exit code 4 (the message lists zones that have it). A size of 0 is exit code 2.

## Security groups

Groups belong to one region and one VPC. polyctl only creates VPC groups and never sends a create without a VPC.

- **Rules** use the common firewall format `<protocol>:<port|from-to|alias|all>:<source>`, e.g. `icmp:all:0.0.0.0/0`, `tcp:http:0.0.0.0/0`, `tcp:8000-8999:10.0.0.0/8`, `tcp:1-65535:203.0.113.7`. They are written as `accept` rules on the `intranet` NIC with `--priority` (1-100, default 1). The port is a port, a range, an alias (`ssh`, `http`, `https`, `mysql`, `postgres`, ...) or `all` (every port: `icmp:all`, `all:all`, and `tcp:all` / `udp:all` for 1-65535). The source is an IPv4 or IPv6 CIDR (a single address is sent as `/32` or `/128`) or the id of a security group of the same account. Malformed rules are exit code 2.
- Rules are compared by protocol, ports, source and policy (priority and description never count). Only ingress rules are managed.
- `list` shows `NAME`, `ID`, `VPC`, `RULES`, `DESCRIPTION`; `--vpc` takes a VPC id.
- `get` shows the group and its ingress rules. JSON: `{"name", "id", "vpc_id", "region", "type", "description", "profile", "account", "account_name", "rules": [{"id", "direction", "protocol", "port", "source", "policy", "priority", "description"}]}`.
- `create <name>` needs `--vpc` (Alibaba Cloud would otherwise create a default VPC on its own). The group goes to the account of its VPC. On a terminal a missing `--vpc` is chosen from the `Available` VPCs of every enabled account (the one `naming.aliyun_vpc` names preselected) and a missing name is asked for, checked as it is typed. A group of that name in the VPC is exit code 1. Names: up to 128 characters, not starting with `sg-`.
- `ensure <name>` creates the group if missing and adds missing `--rule` rules (never removes any). The VPC is the instance's with `--instance`, else `--vpc`, else `naming.aliyun_vpc` (must exist, else exit code 2; on a terminal it is chosen from the `Available` VPCs of every enabled account instead). The group is looked for, and created, in the account of that VPC; without `--instance` or `--vpc`, in the account whose `naming.aliyun_vpc` VPC holds the group, else the one that has that VPC. A group given by id is found in the account that holds it. On a terminal a missing name is chosen from the groups of every enabled account, or typed for a new group. `--instance` joins the instance to the group, keeping its other groups. A group in another VPC is exit code 1.
- `rule add <sg>` adds rules to an existing group, in one call, with `--priority` and `--description`. On a terminal, without `--rule`, the common rules the group lacks (ssh, http, https, icmp from anywhere) are offered, and rules can be typed. `rule remove <sg>` removes rules given by `--rule` (every stored rule equal to it) or `--rule-id <sgr-...>` (not both) and asks first; nothing to remove asks nothing. On a terminal, without either, the rules of the group are offered to tick.
- `delete` asks first. A group still used by instances or referenced by another group's rule is exit code 1; one that is gone by the time it is deleted is `unchanged`.

## Key pairs

Key pairs are regional: a key used in several regions is imported in each. ECS accepts RSA, ECDSA and ED25519 keys and compares them by MD5 fingerprint.

- `--ssh-key` takes the public key line, `--ssh-key-file` a file (`~` expanded). Both together, a private key, a DSA key or non-key text are exit code 2. Only the key, not its comment, is sent.
- Names: 2 to 128 characters, no `*`.
- `list` shows `NAME`, `FINGERPRINT`, `CREATED`. JSON: a list of `{"profile", "name", "fingerprint", "created", "region"}`.
- `import <name>` imports a key. A taken name is exit code 2 (never replaced). On a terminal a missing key is picked from `~/.ssh/*.pub`, a path or typed in.
- `ensure [<name>]` reuses a key pair that already holds the key (`unchanged`, `matched by fingerprint`); otherwise imports it as `<name>`. No name is ever chosen for you: without `<name>` a terminal asks, the non-interactive flow exits with code 2. If several key pairs hold the key and no `<name>` is given, the non-interactive flow exits with code 5. A `<name>` that holds another key is exit code 2. The key pair is looked for in every profile and enabled account (the one that holds `<name>`, else the key); a new one goes to the account of `--account`, chosen on a terminal when there are several (exit code 5 in scripts).
- There is no `key-pair delete`.

## Images

`ecs image latest` prints the id of the newest public image of `--os` for `--arch` (default `x86_64`) in the region.

- `alibaba-cloud-linux` (default): the standard Alibaba Cloud Linux LTS images, of the image family `acs:alibaba_cloud_linux_<version>[_<release>]_lts_x64` (or `_lts_arm64`); the pro, container optimized, agentic, GPU and compliance variants are never picked.
- `windows`: Windows Server Datacenter, Chinese edition, of the image family `acs:win_<version>_datacenter_x64_zh`; the English, Core, UEFI and container editions are never picked. There is no arm64 image (exit code 2).
- Other systems are not supported by `--os` (exit code 2): pass their image id to `--image`.
- The available public images are listed and filtered by the pattern of their image family, whose number is the version; the highest version wins, then the newest creation time. No family name or image id is written into polyctl, so new versions are picked up as soon as Alibaba Cloud publishes them.
- Table output is the id alone, for `$(polyctl aliyun ecs image latest)`. JSON: `{"image_id", "image_name", "os_name", "architecture", "creation_time", "region"}`.
- No match is exit code 4. `--offline` is exit code 6.

## VPCs and vSwitches

Always read live. Names: up to 128 characters, not starting with `vpc-` / `vsw-`, `http://` or `https://`.

- `vpc list` shows `NAME`, `ID`, `CIDR`, `STATUS`. The default VPC is hidden unless `--all`, which adds the `DEFAULT` column. `vpc get` adds its vSwitches.
- `vpc create <name>` uses `--cidr` (default `172.16.0.0/12`; cannot be changed later). An existing name is exit code 1. `--wait` returns once the VPC is `Available` (about 3 seconds). On a terminal a missing name is asked for, with the `naming.aliyun_vpc` name proposed when it is free.
- `vpc ensure [<name>]` (default `naming.aliyun_vpc`, `{region}-vpc`) creates the VPC if missing, waits until it is `Available` (`--timeout`, default 60s) and ensures a vSwitch in each of `--zones`. An existing VPC is used as it is (its CIDR is not compared; a `Pending` one is waited for, since it refuses vSwitches). With `--no-wait`, vSwitches of a VPC that is not ready yet are `skipped`. A VPC that exists is looked for in every enabled account of every profile, each with the name of its region, and ensured where it is; a new one goes to the account a create goes to. An account that cannot be asked while no other holds the VPC stops the command: whether it exists is not known.
- `vswitch list` shows `NAME`, `ID`, `VPC`, `ZONE`, `CIDR`, `STATUS`, `AVAILABLE IPS`.
- `vswitch create <name>` needs `--vpc` and `--zone` (a suffix such as `b` or a zone id). Without `--cidr` the first free `/22` is used. A vSwitch of that name in the same zone of the VPC is exit code 1. The command waits up to 30 seconds for the vSwitch to be `Available`; running out of time is only a warning. The vSwitch goes to the account of its VPC. On a terminal a missing `--vpc` is chosen from the `Available` VPCs of every enabled account (the `naming.aliyun_vpc` one preselected), a missing `--zone` from the zones that offer instances, and a missing name is asked for, with the `naming.aliyun_vswitch` name of the zone proposed.
- `vswitch ensure` makes sure the VPC (`--vpc`, default `naming.aliyun_vpc`, must exist) has a vSwitch in each of `--zones` (default `b,c`). Names are `<prefix>-<suffix>` with `--prefix`, else `naming.aliyun_vswitch` (`{region}-switch-{zone}`). They are looked up by name in that VPC only. An existing vSwitch is `unchanged` whatever its zone or block (a warning says when its zone differs). New ones get the first free `/--netmask` block (default 22, range 16-29), scanned from the start of the VPC's block, so `--dry-run` shows the real blocks, and are waited for up to 30 seconds. The VPC is looked for in every enabled account of every profile (the default one with the name of each account's region), and the vSwitches go to its account. On a terminal, when the default VPC does not exist, the `Available` VPCs of every enabled account are offered.
- An overlapping, out-of-range or misaligned CIDR is exit code 1. A zone the region does not have is exit code 7.

## Elastic IP addresses

EIPs are given by allocation id (`eip-...`) or address. **An EIP is billed while it exists, bound or not.** polyctl has no release command; `list --unused` shows idle ones.

- New EIPs: `--bandwidth` Mbps (`defaults.aliyun.eip.bandwidth`, else 200), `--isp` (`defaults.aliyun.eip.isp`, else `BGP_PRO`), pay by traffic, in `--resource-group` (a name or `rg-` id; default `defaults.aliyun.resource_group`, else `default`). A missing resource group is exit code 4; an ISP the region does not offer is exit code 7.
- `list` shows `ALLOCATION_ID`, `IP`, `STATUS`, `BOUND_TO`, `NAME / DESC`, `BANDWIDTH`, `ISP` of the EIPs of one region, or of every region with `--region all` (`REGION`). `--unused` and `--bound` filter (not both). JSON: a list of `{"profile", "allocation_id", "ip", "status", "instance_id", "instance_type", "name", "description", "bandwidth", "isp", "charge_type", "internet_charge_type", "service_managed", "resource_group_id", "region"}`.
- `allocate` allocates one EIP.
- `associate <eip> --instance <name|id>` binds an EIP to an instance in the instance's region. An EIP bound elsewhere, or an instance that already has an EIP or is not in a VPC, is exit code 1; an EIP already bound to the instance is `unchanged`. The command waits up to 30 seconds for the EIP to be `InUse`. On a terminal a missing `--instance` is chosen from the instances without a public address or EIP, and a missing EIP from the idle EIPs of the instance's region or `Allocate a new EIP...`.
- `ensure` makes sure `--count` EIPs exist (default 1), reusing idle EIPs of the account first (any idle one of the right ISP: bound to nothing, `Available` and not managed by a cloud product; a load balancer keeps its EIPs managed for up to a minute after letting them go), then allocating. The EIPs picked by one run are never picked twice. `--exclude` skips allocation ids. `--instance` (with `--count 1`) binds the EIP; an instance that already has one is `unchanged`. JSON adds `"result": {"eips": [{"allocation_id", "ip"}]}`.

## Application Load Balancer (ALB)

Always read live, except `load-balancer list` (inventory, every region). A listener or ACL still changing, or a full ACL, is exit code 1. Missing ALB permissions are exit code 3 (in `sync`, a warning).

**Load balancers**

- `list` shows `ID`, `NAME`, `STATUS`, `VPC`, `REGION`, `DNS_NAME`; `--name` matches a substring.
- `get` finds the load balancer through the inventory (or `--region` directly). JSON: `{"id", "name", "status", "region", "vpc_id", "dns_name", "address_type", "edition", "resource_group_id", "deletion_protection", "addresses": [{"zone", "vswitch_id", "allocation_id", "ip"}], "profile", "account", "account_name", "listeners": [{"id", "protocol", "port", "status", "certificate_id"}]}`.
- `create <name>` creates an Internet-facing IPv4 Standard load balancer in `--vpc` with exactly two `--zone-mapping <zone-id>:<vswitch-id>:<eip-allocation-id>`. It creates nothing else (use `ensure`). The EIPs must share one ISP. A load balancer of the name in the region is exit code 1. `--wait` waits until it is `Active` (about 45 seconds). The load balancer goes to the account of its VPC. On a terminal a missing `--vpc` is chosen from the `Available` VPCs of every enabled account, a missing name is asked for, and each missing `--zone-mapping` is chosen: an `Available` vSwitch of the VPC in a zone that offers ALB (another zone than the first mapping's), then an idle EIP (of the first EIP's ISP for the second). Nothing to choose from is exit code 2, naming the flag.
- `update` renames (`--name`; a name another load balancer of the region holds is exit code 1) or toggles `--deletion-protection`. It asks for no confirmation; on a terminal, without either flag, it asks what to change. After a rename it waits until the load balancer is `Active` again (not with `--no-wait`).
- `delete` asks first. One with listeners needs `--force` (exit code 2 without it); ALB deletes the listeners with the load balancer. Deletion protection is exit code 1 (turn it off with `update --deletion-protection=false`). Server groups are kept; EIPs are unbound but stay billed.

**`load-balancer ensure <domain> --service <ecs>`** makes sure a dual-zone load balancer with HTTP and HTTPS listeners serves the instance.

- The instance and (for HTTPS) the certificate are checked first; a missing one is exit code 4 and nothing is created. The load balancer is in the profile and account of the instance (found in `--region`, else in the region of each account); on a terminal a missing `--service` is chosen from the running instances of every enabled account.
- Name: `naming.aliyun_alb_load_balancer` (`lb-{name}`, dots of the domain become hyphens; a wildcard domain is exit code 2). An existing one is used as it is (its VPC, zones and EIPs are not touched); one that is not `Active` yet is waited for, an `Inactive` one is exit code 1.
- A new one goes into the instance's VPC (`--vpc` has to be that VPC), in two zones (`--zones`, else the first two offering ALB; fewer than two is exit code 7), each with a `naming.aliyun_vswitch` vSwitch (created if missing) and an EIP (an idle unnamed EIP of `defaults.aliyun.eip.isp` is reused, else one is allocated). A new EIP is `BGP_PRO`, 200 Mbps, pay by traffic unless `defaults.aliyun.eip` says otherwise. The load balancer is waited for until it is `Active` (polled every 5 seconds, bounded by `--timeout`); `--no-wait` skips the wait and every later step. Nothing created is rolled back when a later step fails: run `ensure` again. EIPs allocated for a load balancer whose creation failed are named on stderr; they stay idle and billed until the next run reuses them.
- Server group `naming.aliyun_alb_server_group` (`{service}-http`, or `--server-group`) is created when missing (health check and session persistence off) and gets the instance on port 80 if it has no servers; a group that has servers is left as it is. With `--https-backend` the HTTPS listener forwards to its own HTTPS group on port 443 (`{service}-https`: the name of the HTTP group without a trailing `-http`, plus `-https`).
- Listeners: `--listener <protocol>:<port>` (default `http:80` and `https:443`). A missing listener is created and waited for until it is `Running`. A listener matches by protocol and port; `http:80` and `https:443` otherwise take an existing listener of their protocol whatever its port. Of an existing listener only the default certificate of an HTTPS one is compared, and replaced if it differs.
- Certificate: `--cert`, else the latest valid certificate uploaded for the domain's root (named `upload_<root>_<date>`, or whose common name matches). `ensure` never issues one: run `polyctl cert ensure` and `aliyun cas certificate upload` first.
- DNS is not written: the last row `dns/addresses  skipped` names the addresses to point the domain to (use `polyctl dns ensure`).
- JSON adds `"load_balancer": {"id", "name", "dns_name"}` and `"addresses"`.

**Listeners**

- Certificate ids: in `cn-hongkong` listeners need `<id>-ap-southeast-1`; elsewhere polyctl uses the bare id. `--cert` takes either form. `defaults.aliyun.cas_region` overrides the store. Only the `cn-hongkong` rule is verified: in another region outside the Chinese mainland (such as `ap-southeast-1` or `us-east-1`), if a listener reports the certificate not found or refuses it, set `defaults.aliyun.cas_region` to `ap-southeast-1`.
- `list --lb` (required) shows `ID`, `PROTOCOL`, `PORT`, `STATUS`, `SERVER_GROUPS`; `get` adds certificates.
- `create` needs `--lb`, `--listener` and `--server-group`; HTTPS needs `--cert`, HTTP takes none. A port already in use is exit code 1. `create`, `update` and `cert set` wait up to a minute for the listener to be `Running` (a listener that is still `Configuring` refuses the next write). The listener goes to the account of the load balancer. On a terminal what is missing is chosen from the load balancers of every enabled account, the `Available` server groups of the load balancer's VPC and the uploaded certificates.
- `update` changes `--server-group` and/or `--cert`. `cert set` sets the default certificate of an HTTPS listener; a value the listener holds already is `unchanged`. `delete` asks first.

**Server groups**

- `create <name> --vpc --protocol HTTP|HTTPS` creates a group of type `Instance` (health check and session persistence off), in the account of its VPC. On a terminal a missing `--vpc` is chosen from the `Available` VPCs of every enabled account. A second group of one name in the same VPC is exit code 1. `delete` asks first; a group a listener uses is exit code 1.
- `server add <group> --instance <ecs> --port <n>`: the instance must be in the group's VPC (exit code 1 otherwise); one already in the group on that port is `unchanged`.
- `update` changes `--name`, `--scheduler` (`Wrr`, `Wlc`, `Sch`), `--health-check[=false]`, `--health-check-path` (starts with `/`; needs the health check on) and `--sticky-session[=false]`. A name another group of the VPC holds is exit code 1. After a change the command waits up to a minute for the group to be `Available` again. On a terminal, without any of these flags, it asks what to change, with the current value of each. Other settings are left to the console.

**ACLs**

- `create`, `delete` (asks first), `entry add <acl> <cidr>...`, `entry remove <acl> <cidr>...`. Entries are IPv4 addresses or CIDR blocks (a bare address becomes `/32`; IPv6 or host bits set is exit code 2). Entries the ACL holds already are `unchanged` (ALB refuses a whole batch that repeats one); the others are added or removed 20 per call, waiting for the ACL to be `Available` after each. A full ACL refuses the batch as a whole; the message quotes the account's limit (500 entries by default). `create` refuses a second ACL of one name (exit code 1).
- polyctl does not bind an ACL to a listener; it takes effect only once bound.

## Certificates (CAS)

An account has two separate certificate stores. polyctl uses the Singapore store (`cas.ap-southeast-1.aliyuncs.com`) for a `cn-hongkong` profile and the central store otherwise; override with `defaults.aliyun.cas_region` / `defaults.aliyun.cas_endpoint`. The Singapore store is verified for `cn-hongkong` only; Alibaba Cloud documents it as the store of certificates outside the Chinese mainland, so a profile of another region outside the mainland whose listeners cannot find its certificates should set `defaults.aliyun.cas_region: ap-southeast-1`. An endpoint that refuses every call is exit code 7. Only uploaded certificates are handled.

- `list` shows `ID`, `NAME`, `COMMON_NAME`, `START`, `END`, `DAYS` (UTC). Only uploaded certificates are listed, neither the free nor the bought certificate orders. A certificate counts as expired from 00:00 UTC of its end date on (CAS keeps dates only), and so does one without an end date. `--expired`, `--expires-within <days>` (includes expired) and `--name` filter. No certificate is `[]`, a note on stderr and exit code 0; a RAM user without CAS permissions is exit code 3. JSON: a list of `{"profile", "id", "name", "common_name", "start_date", "end_date", "days_to_expire", "expired", "fingerprint_sha1", "sans"}`.
- `upload <name> --cert <fullchain.pem> --key <privkey.pem>` (`-` reads stdin). The files are checked before anything is sent: unreadable PEM, an encrypted or mismatched key, or an expired certificate, is exit code 2. The upload is synchronous: ALB listeners can use the id at once. CAS does not refuse the same certificate under another name. On a terminal missing files are asked for as paths, each checked as it is typed, and a missing name with the name below proposed. A certificate of the same name is reused as it is (`unchanged`), in the profile and account that hold it; a new one goes to the account of `--profile` and `--account`, chosen on a terminal when there are several (exit code 5 in scripts). Name certificates `upload_<root domain>_<YYYY-MM-DD of expiry>` so a renewal is a new upload.
- `delete <cert-id>` or `delete --expired` asks first. polyctl refuses to delete a certificate an ALB HTTPS/QUIC listener uses (exit code 1, naming the listener); with `--expired` such ones are `skipped`. A missing certificate is exit code 4; a deletion of `--expired` that fails is reported, the others go on, and the command ends with exit code 1. A permission denial while reading listeners is exit code 3. On a terminal, without an id or `--expired`, `All expired certificates (N)` and the uploaded certificates are offered. `--dry-run` runs the check and reports what would be deleted, skipped or refused. Without `--region` every region of the account that ALB offers (ALB's own region list) is checked, and one of them that cannot be read, a DNS failure of its endpoint included, fails the check (exit code 1) instead of being taken as unused; `cert deploy --prune-expired` checks the same way and then deletes nothing. `--region` limits the regions checked; `--force` skips the check. Only ALB listeners are checked, not other products.

## Inventory types

`zone` (Alidns domains), `dns_record`, `domain`, `instance`, `security_group`, `key_pair`, `eip`, `load_balancer` (ALB), `certificate` (uploaded CAS certificates).
